"""FamilyLedger home server (v0.4.9).

FastAPI + SQLite (WAL). LAN-only by deployment (HA add-on / docker-compose
binds the LAN port; never port-forward). Amounts are integer cents.
Auth: per-device Bearer token, stored as sha256 hash. Web UI / admin use
ADMIN_PASSWORD env var (cookie session). Private records: detail only for
the owner; everyone else sees an aggregated 私密支出 amount (design D3).
v0.4 adds: budgets / shopping / consumables / utility bills sync
(/api/phase2/*), PDF bill parsing, bank CSV/PDF statement import with
auto-reconciliation, computed subscriptions, and a dark dashboard.
Only account last-4 digits are ever stored; full account/card numbers
found in uploads are stripped before storage.
v0.4.2 adds a persistent server_id (settings table, generated once per
database) returned by /health and /pair so clients can detect they are
talking to a different server/database than the one they paired with;
unauthenticated /health no longer leaks the record count.
v0.4.4 fixes Direct Energy combined electricity+gas and EPCOR water
bill parsing (amount/due/bill dates, per-fuel charges and usages,
reading-date period) and PDF extraction for RC4-encrypted bills with
an empty user password (decrypt("") + strict/non-strict retry).
v0.4.9 (includes the 0.4.8 add-on-only fixes, backported to this source):
pairing/login rate limiting, stale-push rejection by updatedAt, receipt
image/OCR changes included in the idempotency hash, image hashes in pull
payloads, and a locked restore that removes images absent from the backup.
v0.4.5 adds a column-aware TD deposit-account PDF statement parser
(layout-preserved extraction so Withdrawals/Deposits columns decide
the sign; bare NOV30 dates with year from the statement period).
"""
import base64
import csv
import hashlib
import hmac
import html
import io
import json
import os
import re
import secrets
import sqlite3
import statistics
import threading
import time
import shutil
import tempfile
import uuid
import zipfile
from datetime import date, datetime, timedelta, timezone

from fastapi import FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.responses import (FileResponse, HTMLResponse, JSONResponse,
                               RedirectResponse, Response)
from pydantic import BaseModel

DATA_DIR = os.environ.get("FAMILY_LEDGER_DATA", os.path.join(os.path.dirname(__file__), "data"))
DB_PATH = os.path.join(DATA_DIR, "ledger.db")
IMAGE_DIR = os.path.join(DATA_DIR, "images")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
os.makedirs(IMAGE_DIR, exist_ok=True)

VERSION = "0.4.9"

app = FastAPI(title="FamilyLedger", docs_url=None, redoc_url=None)


@app.middleware("http")
async def private_responses(request: Request, call_next):
    try:
        response = await call_next(request)
    except Exception as exc:
        # Avoid logging request data, financial details or exception messages.
        print(f"[FamilyLedger] request failed: {type(exc).__name__}", flush=True)
        response = JSONResponse(status_code=500, content={
            "detail": "服务器内部错误，请查看服务器日志后重试"})
    response.headers["Cache-Control"] = "no-store"
    return response


# Only the signed-in admin generates a code. A successful pair consumes it.
_pairing = {"hash": "", "expires": 0.0}
_pair_lock = threading.RLock()

# Brute-force guard for /pair and /login. Failures are counted per source
# IP (plus a global counter for the single shared pairing code); after a
# few failures the source is locked out with exponential backoff. A
# success (or the admin generating a fresh pairing code) clears it.
_auth_lock = threading.Lock()
_auth_failures: dict = {}  # (scope, ip) -> {"fails": [ts], "locked_until": ts}
_AUTH_WINDOW = 600.0


def _client_ip(request: Request | None) -> str:
    return request.client.host if request is not None and request.client else "?"


def _auth_check(scope: str, ip: str) -> None:
    now = time.time()
    with _auth_lock:
        state = _auth_failures.get((scope, ip))
        if state and state["locked_until"] > now:
            wait = int(state["locked_until"] - now) + 1
            raise HTTPException(
                429, f"尝试次数过多，请 {wait} 秒后再试",
                headers={"Retry-After": str(wait)})


def _auth_failed(scope: str, ip: str, limit: int = 5) -> None:
    now = time.time()
    with _auth_lock:
        state = _auth_failures.setdefault(
            (scope, ip), {"fails": [], "locked_until": 0.0})
        state["fails"] = [t for t in state["fails"]
                          if now - t < _AUTH_WINDOW] + [now]
        if len(state["fails"]) >= limit:
            backoff = min(900.0, 60.0 * 2 ** (len(state["fails"]) - limit))
            state["locked_until"] = now + backoff


def _auth_ok(scope: str, ip: str) -> None:
    with _auth_lock:
        _auth_failures.pop((scope, ip), None)


# Set while /admin/restore swaps the database/images; sync writes get a
# retryable 503 instead of writing into a half-restored ledger.
_restoring = threading.Event()
_restore_lock = threading.Lock()


def _require_not_restoring() -> None:
    if _restoring.is_set():
        raise HTTPException(503, "服务器正在恢复备份，请稍后重试同步")


def _new_pairing_code() -> str:
    code = f"{secrets.randbelow(1000000):06d}"
    with _pair_lock:
        _pairing["hash"] = hashlib.sha256(code.encode()).hexdigest()
        _pairing["expires"] = time.time() + 30 * 60
    with _auth_lock:
        for key in [k for k in _auth_failures if k[0] == "pair"]:
            del _auth_failures[key]
    return code


def db() -> sqlite3.Connection:
    # timeout: wait up to 10s for a concurrent writer instead of failing
    # instantly with 'database is locked' (WAL still allows readers).
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


SCHEMA = """
CREATE TABLE IF NOT EXISTS settings(
  key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS devices(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
  name TEXT NOT NULL, token_hash TEXT UNIQUE NOT NULL,
  created_at TEXT NOT NULL, revoked_at TEXT);
CREATE TABLE IF NOT EXISTS merchants(
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, default_category TEXT);
CREATE TABLE IF NOT EXISTS categories(
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, monthly_budget_cents INTEGER);
CREATE TABLE IF NOT EXISTS transactions(
  id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
  type TEXT NOT NULL, merchant TEXT NOT NULL, date TEXT NOT NULL,
  total_cents INTEGER NOT NULL, tax_cents INTEGER NOT NULL DEFAULT 0,
  subtotal_cents INTEGER, category TEXT NOT NULL DEFAULT '其他',
  is_private INTEGER NOT NULL DEFAULT 0, source TEXT NOT NULL DEFAULT '手动',
  card_last4 TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '',
  ocr_text TEXT NOT NULL DEFAULT '', raw_merchant TEXT,
  confidence REAL NOT NULL DEFAULT 0, currency TEXT NOT NULL DEFAULT 'CAD',
  content_hash TEXT NOT NULL, payload_json TEXT NOT NULL,
  duplicate_suspect INTEGER NOT NULL DEFAULT 0,
  deleted INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL, server_updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS line_items(
  id TEXT PRIMARY KEY, transaction_id TEXT NOT NULL REFERENCES transactions(id),
  name TEXT NOT NULL, amount_cents INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS receipts(
  id INTEGER PRIMARY KEY, transaction_id TEXT NOT NULL REFERENCES transactions(id),
  image_file TEXT NOT NULL, ocr_text TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS transfers(
  id TEXT PRIMARY KEY, transaction_id TEXT NOT NULL REFERENCES transactions(id),
  amount_cents INTEGER NOT NULL, date TEXT NOT NULL, note TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY, user_id INTEGER, action TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '', at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS budgets(
  category TEXT PRIMARY KEY, amount_cents INTEGER NOT NULL,
  updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS shopping_items(
  id TEXT PRIMARY KEY, name TEXT NOT NULL, checked INTEGER NOT NULL DEFAULT 0,
  deleted INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS consumables(
  id TEXT PRIMARY KEY, name TEXT NOT NULL, last_purchase_date TEXT NOT NULL DEFAULT '',
  qty REAL NOT NULL DEFAULT 1, cycle_days INTEGER NOT NULL DEFAULT 30,
  expected_runout TEXT NOT NULL DEFAULT '',
  deleted INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS utility_bills(
  id TEXT PRIMARY KEY, provider TEXT NOT NULL, utility_type TEXT NOT NULL DEFAULT '其他',
  period_start TEXT NOT NULL DEFAULT '', period_end TEXT NOT NULL DEFAULT '',
  usage REAL, usage_unit TEXT NOT NULL DEFAULT '',
  amount_cents INTEGER NOT NULL, due_date TEXT NOT NULL DEFAULT '',
  account_last4 TEXT NOT NULL DEFAULT '', breakdown TEXT NOT NULL DEFAULT '',
  deleted INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL,
  dedup_hash TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS statement_lines(
  id TEXT PRIMARY KEY, account_label TEXT NOT NULL DEFAULT '',
  account_last4 TEXT NOT NULL DEFAULT '', date TEXT NOT NULL,
  description TEXT NOT NULL, amount_cents INTEGER NOT NULL,
  balance_cents INTEGER, hash TEXT UNIQUE NOT NULL,
  matched_record_id TEXT, status TEXT NOT NULL DEFAULT 'unmatched');
"""

DEFAULT_CATEGORIES = ["食品杂货", "外食", "住房", "水电气网", "交通", "医疗健康",
                      "家居用品", "衣物", "娱乐", "宠物", "人情礼物", "工作相关", "其他",
                      "工资", "接单收入", "兼职收入", "政府补贴", "退款返现", "其他收入",
                      "信用卡还款", "账户互转", "其他转账"]


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def server_id() -> str:
    """Persistent identity of this database, generated once (uuid4).

    Stored in the settings table, so it is stable across restarts and
    travels with ledger.db backups/restores; a fresh database gets a
    fresh id. init_db seeds it on startup and after restore. Health checks
    must stay read-only even while another connection is importing data.
    """
    conn = db()
    try:
        row = conn.execute(
            "SELECT value FROM settings WHERE key='server_id'").fetchone()
        return row["value"]
    finally:
        conn.close()


def init_db() -> None:
    conn = db()
    conn.executescript(SCHEMA)
    conn.execute("INSERT OR IGNORE INTO settings(key,value)"
                 " VALUES('server_id',?)", (str(uuid.uuid4()),))
    for name in DEFAULT_CATEGORIES:
        conn.execute("INSERT OR IGNORE INTO categories(name) VALUES(?)", (name,))
    conn.commit()
    conn.close()


init_db()  # also at import: tables exist even before startup event (tests)


def audit(conn, user_id, action, detail=""):
    conn.execute("INSERT INTO audit_log(user_id,action,detail,at) VALUES(?,?,?,?)",
                 (user_id, action, detail, now_iso()))


@app.on_event("startup")
def startup() -> None:
    init_db()
    threading.Thread(target=_nightly_backup_loop, daemon=True).start()


def _nightly_backup_loop() -> None:
    last_day = ""
    while True:
        time.sleep(600)
        now = datetime.now()
        if now.hour == 3 and last_day != now.strftime("%Y-%m-%d"):
            last_day = now.strftime("%Y-%m-%d")
            try:
                from backup import run_backup
                run_backup(DATA_DIR)
            except Exception as exc:  # keep server alive
                print(f"[FamilyLedger] backup failed: {type(exc).__name__}", flush=True)


# ---------------------------------------------------------------- auth
def device_from_header(authorization: str | None) -> sqlite3.Row:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "missing token")
    token_hash = hashlib.sha256(authorization[7:].strip().encode()).hexdigest()
    conn = db()
    row = conn.execute(
        "SELECT d.*, u.name AS user_name FROM devices d JOIN users u ON u.id=d.user_id"
        " WHERE d.token_hash=? AND d.revoked_at IS NULL", (token_hash,)).fetchone()
    conn.close()
    if row is None:
        raise HTTPException(401, "invalid or revoked token")
    return row


def _admin_cookie_value() -> str:
    return hmac.new(ADMIN_PASSWORD.encode(), b"family-ledger-admin",
                    hashlib.sha256).hexdigest()


def require_admin(request: Request) -> None:
    if not ADMIN_PASSWORD:
        raise HTTPException(503, "ADMIN_PASSWORD not set on server")
    cookie = request.cookies.get("fl_admin", "")
    if not hmac.compare_digest(cookie.encode(), _admin_cookie_value().encode()):
        raise HTTPException(401, "admin login required")


# ---------------------------------------------------------------- models
class PairRequest(BaseModel):
    code: str
    user_name: str
    device_name: str = "iPhone"


class SyncPush(BaseModel):
    records: list[dict] = []
    deleted_ids: list[str] = []


# ---------------------------------------------------------------- API
@app.get("/health")
def health():
    # Unauthenticated: identity + version only, never ledger contents
    # or size (no record count).
    return {"ok": True, "server_id": server_id(), "version": VERSION,
            "time": now_iso()}


@app.post("/pair")
def pair(req: PairRequest, request: Request):
    _require_not_restoring()
    ip = _client_ip(request)
    _auth_check("pair", ip)
    _auth_check("pair", "*")
    with _pair_lock:
        return _pair_locked(req, ip)


def _pair_locked(req: PairRequest, ip: str = "?"):
    # Tolerate codes typed/copied as "123 456" or "123-456".
    code = re.sub(r"[\s\-–—－]+", "", req.code or "")
    code_hash = hashlib.sha256(code.encode()).hexdigest()
    if (not _pairing["hash"] or time.time() > _pairing["expires"]
            or not hmac.compare_digest(code_hash, _pairing["hash"])):
        _auth_failed("pair", ip)
        _auth_failed("pair", "*", limit=20)
        raise HTTPException(403, "配对码无效或已过期，请在网页管理页生成新码")
    name = req.user_name.strip()
    if not name:
        raise HTTPException(422, "user_name required")
    token = secrets.token_urlsafe(32)
    conn = db()
    try:
        # Re-pairing the same user_name after a revoke is supported: the
        # users row is reused (INSERT OR IGNORE) and a fresh device/token
        # is added; the revoked device row stays revoked.
        conn.execute("INSERT OR IGNORE INTO users(name,created_at) VALUES(?,?)",
                     (name, now_iso()))
        user = conn.execute("SELECT * FROM users WHERE name=?", (name,)).fetchone()
        conn.execute(
            "INSERT INTO devices(user_id,name,token_hash,created_at) VALUES(?,?,?,?)",
            (user["id"], req.device_name.strip() or "iPhone",
             hashlib.sha256(token.encode()).hexdigest(), now_iso()))
        audit(conn, user["id"], "pair", req.device_name)
        conn.commit()
    finally:
        conn.close()  # never leak a write transaction on error (db lock)
    _pairing.update(hash="", expires=0.0)
    _auth_ok("pair", ip)
    _auth_ok("pair", "*")
    return {"token": token, "user_name": name,
            "server_id": server_id(), "version": VERSION}


def _image_hashes(record: dict) -> list:
    """sha256 of each pushed receipt image (empty list = no image update)."""
    hashes = []
    for b64 in record.get("imagesBase64") or []:
        try:
            hashes.append(hashlib.sha256(base64.b64decode(b64)).hexdigest())
        except Exception:
            hashes.append("invalid")
    return hashes


def _content_hash(record: dict) -> str:
    # Everything a re-push could legitimately change, including OCR text
    # and receipt image bytes: a same-amount record with a replaced photo
    # or corrected OCR must not be swallowed as an idempotent re-push.
    keys = ["type", "merchant", "date", "totalCents", "taxCents",
            "subtotalCents", "category", "isPrivate", "source", "cardLast4",
            "note", "items", "ocrText", "rawMerchant"]
    canonical = json.dumps(
        {**{k: record.get(k) for k in keys},
         "imageHashes": _image_hashes(record)},
        sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


def _parse_ts(value) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


@app.post("/sync/push")
def sync_push(payload: SyncPush, authorization: str | None = Header(default=None)):
    _require_not_restoring()
    device = device_from_header(authorization)
    user_id = device["user_id"]
    conn = db()
    try:
        # Serialize validation with writes. Reject the entire batch before
        # creating an image or mutating any existing record.
        conn.execute("BEGIN IMMEDIATE")
        return _sync_push_validated(conn, user_id, payload)
    finally:
        conn.close()


def _stored_id(conn, rid):
    # Swift UUIDs are uppercase, web UUIDs lowercase. Preserve legacy keys.
    try:
        value = str(uuid.UUID(rid))
    except (ValueError, TypeError, AttributeError):
        return rid
    if rid.lower() != value:
        return rid
    row = conn.execute("SELECT id FROM transactions WHERE id IN (?,?)"
                       " ORDER BY id=? DESC LIMIT 1", (value, value.upper(), rid)).fetchone()
    return row["id"] if row else rid



def _sync_push_validated(conn, user_id, payload):
    accepted, suspects, stale = [], [], []
    item_owners = {}
    for record in payload.records:
        rid = record.get("id")
        # Record IDs are used in receipt filenames. Existing UUIDs and
        # simple legacy IDs are supported, but separators are never allowed.
        if not isinstance(rid, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", rid):
            raise HTTPException(422, "invalid record id")
        rid = record["id"] = _stored_id(conn, rid)
        existing = conn.execute(
            "SELECT user_id,is_private FROM transactions WHERE id=?", (rid,)).fetchone()
        if existing and existing["user_id"] != user_id and (
                existing["is_private"] or record.get("isPrivate")):
            raise HTTPException(403, "cannot modify another user's private record")
        for item in record.get("items", []) or []:
            iid = str(item.get("id") or "")
            if not iid:
                continue
            before = conn.execute(
                "SELECT transaction_id FROM line_items WHERE id=?", (iid,)).fetchone()
            if (before and before["transaction_id"] != rid) or (
                    iid in item_owners and item_owners[iid] != rid):
                raise HTTPException(409, "line item id belongs to another record")
            item_owners[iid] = rid
    for record in payload.records:
        rid = str(record.get("id", ""))
        if not rid:
            continue
        content_hash = _content_hash(record)
        existing = conn.execute("SELECT * FROM transactions WHERE id=?", (rid,)).fetchone()
        if existing is not None and existing["content_hash"] == content_hash \
                and not existing["deleted"]:
            accepted.append(rid)  # idempotent re-push
            continue
        if existing is not None:
            # Last-writer-wins by the client's updatedAt: an older edit
            # must not overwrite a newer one (or resurrect a record
            # deleted after it). Report it as stale instead of accepted
            # so the client pulls the server copy instead of marking its
            # older edit synced and silently losing the newer one.
            incoming_ts = _parse_ts(record.get("updatedAt")
                                    or record.get("createdAt"))
            existing_ts = _parse_ts(
                existing["server_updated_at"] if existing["deleted"]
                else existing["updated_at"])
            if incoming_ts and existing_ts and incoming_ts < existing_ts:
                stale.append({"id": rid,
                              "serverUpdatedAt": existing["updated_at"]})
                continue
        # Duplicate suspect: same merchant/date/total from another user.
        date_day = str(record.get("date", ""))[:10]
        dup = conn.execute(
            "SELECT id FROM transactions WHERE id!=? AND user_id!=? AND deleted=0 AND is_private=0"
            " AND merchant=? AND substr(date,1,10)=? AND total_cents=? LIMIT 1",
            (rid, user_id, record.get("merchant", ""), date_day,
             int(record.get("totalCents", 0)))).fetchone()
        suspect = 1 if dup else 0
        if suspect:
            suspects.append({"id": rid, "matches": dup["id"]})
        stored = {k: v for k, v in record.items() if k != "imagesBase64"}
        values = (
            rid, user_id, record.get("type", "支出"), record.get("merchant", ""),
            record.get("date", now_iso()), int(record.get("totalCents", 0)),
            int(record.get("taxCents", 0)), record.get("subtotalCents"),
            record.get("category", "其他"), 1 if record.get("isPrivate") else 0,
            record.get("source", "手动"), record.get("cardLast4", ""),
            record.get("note", ""), record.get("ocrText", ""),
            record.get("rawMerchant"), float(record.get("confidence", 0)),
            content_hash, json.dumps(stored, ensure_ascii=False), suspect,
            record.get("createdAt", now_iso()),
            record.get("updatedAt", record.get("createdAt", now_iso())), now_iso())
        conn.execute(
            "INSERT INTO transactions(id,user_id,type,merchant,date,total_cents,tax_cents,"
            "subtotal_cents,category,is_private,source,card_last4,note,ocr_text,raw_merchant,"
            "confidence,content_hash,payload_json,duplicate_suspect,created_at,updated_at,"
            "server_updated_at,deleted) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0)"
            " ON CONFLICT(id) DO UPDATE SET type=excluded.type,merchant=excluded.merchant,"
            "date=excluded.date,total_cents=excluded.total_cents,tax_cents=excluded.tax_cents,"
            "subtotal_cents=excluded.subtotal_cents,category=excluded.category,"
            "is_private=excluded.is_private,source=excluded.source,"
            "card_last4=excluded.card_last4,note=excluded.note,ocr_text=excluded.ocr_text,"
            "raw_merchant=excluded.raw_merchant,confidence=excluded.confidence,"
            "content_hash=excluded.content_hash,payload_json=excluded.payload_json,"
            "duplicate_suspect=excluded.duplicate_suspect,updated_at=excluded.updated_at,"
            "server_updated_at=excluded.server_updated_at,deleted=0", values)
        conn.execute("DELETE FROM line_items WHERE transaction_id=?", (rid,))
        for item in record.get("items", []) or []:
            conn.execute(
                "INSERT OR REPLACE INTO line_items(id,transaction_id,name,amount_cents)"
                " VALUES(?,?,?,?)",
                (str(item.get("id") or secrets.token_hex(8)), rid,
                 item.get("name", ""), int(item.get("amountCents", 0))))
        if record.get("merchant"):
            conn.execute(
                "INSERT INTO merchants(name,default_category) VALUES(?,?)"
                " ON CONFLICT(name) DO UPDATE SET default_category=excluded.default_category",
                (record["merchant"], record.get("category", "其他")))
        if record.get("type") == "转账":
            conn.execute(
                "INSERT OR REPLACE INTO transfers(id,transaction_id,amount_cents,date,note)"
                " VALUES(?,?,?,?,?)",
                (rid, rid, int(record.get("totalCents", 0)),
                 record.get("date", now_iso()), record.get("note", "")))
        images = record.get("imagesBase64") or []
        if images:
            old_files = [r["image_file"] for r in conn.execute(
                "SELECT image_file FROM receipts WHERE transaction_id=?",
                (rid,)).fetchall()]
            conn.execute("DELETE FROM receipts WHERE transaction_id=?", (rid,))
            new_files = []
            for i, b64 in enumerate(images):
                try:
                    data = base64.b64decode(b64)
                except Exception:
                    continue
                fname = f"{rid}_{i}.jpg"
                with open(os.path.join(IMAGE_DIR, fname), "wb") as fh:
                    fh.write(data)
                new_files.append(fname)
                conn.execute(
                    "INSERT INTO receipts(transaction_id,image_file,ocr_text) VALUES(?,?,?)",
                    (rid, fname, record.get("ocrText", "")))
            for fname in old_files:
                if fname not in new_files:
                    try:
                        os.remove(os.path.join(IMAGE_DIR, fname))
                    except FileNotFoundError:
                        pass
        audit(conn, user_id, "push", rid)
        accepted.append(rid)
    for rid in payload.deleted_ids:
        rid = _stored_id(conn, rid)
        conn.execute(
            "UPDATE transactions SET deleted=1,server_updated_at=? WHERE id=? AND user_id=?",
            (now_iso(), rid, user_id))
        audit(conn, user_id, "delete", rid)
    conn.commit()
    return {"accepted": accepted, "duplicate_suspects": suspects,
            "stale": stale, "server_time": now_iso()}


def _visible_records(conn, user_id: int, since: str | None):
    sql = ("SELECT t.*, u.name AS owner_name FROM transactions t"
           " JOIN users u ON u.id=t.user_id WHERE t.deleted=0"
           " AND (t.is_private=0 OR t.user_id=?)")
    params: list = [user_id]
    if since:
        sql += " AND t.server_updated_at>?"
        params.append(since)
    sql += " ORDER BY t.date DESC"
    return conn.execute(sql, params).fetchall()


def _private_aggregates(conn, user_id: int):
    rows = conn.execute(
        "SELECT substr(date,1,7) AS month, type, SUM(total_cents) AS total"
        " FROM transactions WHERE deleted=0 AND is_private=1 AND user_id!=?"
        " GROUP BY month,type", (user_id,)).fetchall()
    return [{"month": r["month"], "type": r["type"], "totalCents": r["total"]}
            for r in rows]


def _record_payload(conn, row) -> dict:
    payload = json.loads(row["payload_json"])
    payload["ownerName"] = row["owner_name"]
    payload["duplicateSuspect"] = bool(row["duplicate_suspect"])
    payload["serverUpdatedAt"] = row["server_updated_at"]
    payload["imageFiles"] = [r["image_file"] for r in conn.execute(
        "SELECT image_file FROM receipts WHERE transaction_id=? ORDER BY id",
        (row["id"],)).fetchall()]
    # Parallel content hashes so phones can tell a replaced receipt photo
    # from the one they already downloaded (same filename, new bytes).
    payload["imageHashes"] = []
    for fname in payload["imageFiles"]:
        try:
            with open(os.path.join(IMAGE_DIR, fname), "rb") as fh:
                payload["imageHashes"].append(
                    hashlib.sha256(fh.read()).hexdigest())
        except FileNotFoundError:
            payload["imageHashes"].append("")
    return payload


@app.get("/sync/pull")
def sync_pull(since: str | None = None, authorization: str | None = Header(default=None)):
    device = device_from_header(authorization)
    conn = db()
    watermark = now_iso()
    rows = _visible_records(conn, device["user_id"], since)
    records = [_record_payload(conn, r) for r in rows]
    deleted_sql = "SELECT id FROM transactions WHERE deleted=1 AND (user_id=? OR is_private=0)"
    params: list = [device["user_id"]]
    if since:
        deleted_sql += " AND server_updated_at>?"
        params.append(since)
    deleted = [r["id"] for r in conn.execute(deleted_sql, params).fetchall()]
    aggregates = _private_aggregates(conn, device["user_id"])
    conn.close()
    return {"records": records, "deleted_ids": deleted,
            "private_aggregates": aggregates, "server_time": watermark}


@app.get("/records")
def records(authorization: str | None = Header(default=None)):
    device = device_from_header(authorization)
    conn = db()
    rows = _visible_records(conn, device["user_id"], None)
    result = [_record_payload(conn, r) for r in rows]
    aggregates = _private_aggregates(conn, device["user_id"])
    conn.close()
    return {"records": result, "private_aggregates": aggregates}


@app.get("/images/{name}")
def image(name: str, authorization: str | None = Header(default=None)):
    device = device_from_header(authorization)
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}_[0-9]+\.jpg", name):
        raise HTTPException(404, "not found")
    conn = db()
    try:
        visible = conn.execute(
            "SELECT 1 FROM receipts r JOIN transactions t ON t.id=r.transaction_id"
            " WHERE r.image_file=? AND t.deleted=0 AND (t.is_private=0 OR t.user_id=?)",
            (name, device["user_id"])).fetchone()
    finally:
        conn.close()
    path = os.path.join(IMAGE_DIR, name)
    if not visible or not os.path.isfile(path):
        raise HTTPException(404, "not found")
    with open(path, "rb") as fh:
        return Response(fh.read(), media_type="image/jpeg")


# ---------------------------------------------------------------- web UI
def _money(cents: int) -> str:
    sign = "-" if cents < 0 else ""
    return f"{sign}${abs(cents) / 100:.2f}"


@app.get("/login", response_class=HTMLResponse)
def login_page():
    return ("<html lang='zh'><meta charset='utf-8'><title>家庭账本</title>"
            "<body style='font-family:sans-serif;max-width:360px;margin:80px auto'>"
            "<h2>家庭账本</h2><form method='post' action='/login'>"
            "<input type='password' name='password' placeholder='管理员密码' "
            "style='width:100%;padding:10px'><br><br>"
            "<button style='width:100%;padding:10px'>登录</button></form></body></html>")


@app.post("/login")
async def login(request: Request):
    ip = _client_ip(request)
    _auth_check("login", ip)
    form = await request.form()
    if not ADMIN_PASSWORD or not hmac.compare_digest(
            str(form.get("password", "")).encode(), ADMIN_PASSWORD.encode()):
        _auth_failed("login", ip)
        return HTMLResponse("密码错误 <a href='/login'>重试</a>", status_code=401)
    _auth_ok("login", ip)
    resp = RedirectResponse("/", status_code=303)
    resp.set_cookie("fl_admin", _admin_cookie_value(), httponly=True,
                    samesite="lax", max_age=30 * 24 * 3600)
    return resp


@app.get("/", response_class=HTMLResponse)
def web_home(request: Request, month: str | None = None):
    try:
        require_admin(request)
    except HTTPException:
        return RedirectResponse("/login", status_code=303)
    month = month or datetime.now().strftime("%Y-%m")
    try:
        datetime.strptime(month, "%Y-%m")
    except ValueError:
        month = datetime.now().strftime("%Y-%m")
    conn = db()
    try:
        return _render_dashboard(conn, month)
    finally:
        conn.close()


@app.get("/admin", response_class=HTMLResponse)
def admin_page(request: Request):
    try:
        require_admin(request)
    except HTTPException:
        return RedirectResponse("/login", status_code=303)
    conn = db()
    devices = conn.execute(
        "SELECT d.id,d.name,d.created_at,d.revoked_at,u.name AS user_name"
        " FROM devices d JOIN users u ON u.id=d.user_id ORDER BY d.id").fetchall()
    conn.close()
    rows = ""
    for d in devices:
        state = "已吊销" if d["revoked_at"] else "有效"
        action = "" if d["revoked_at"] else (
            f"<form method='post' action='/admin/revoke/{d['id']}'"
            " onsubmit=\"return confirm('吊销这台设备？')\">"
            "<button>吊销</button></form>")
        rows += (f"<tr><td>{html.escape(d['user_name'])}</td><td>{html.escape(d['name'])}</td>"
                 f"<td>{html.escape(d['created_at'][:10])}</td><td>{state}</td><td>{action}</td></tr>")
    return f"""<html lang='zh'><meta charset='utf-8'><title>管理</title>
<body style='font-family:sans-serif;max-width:720px;margin:24px auto;padding:0 12px'>
<h2>管理</h2><p><a href='/'>← 返回账本</a></p>
<h3>配对新手机</h3>
<p>配对码只在生成时显示一次。点下面生成新码，30 分钟内在手机 App 设置里输入，配对成功后旧码立即失效。</p>
<form method='post' action='/admin/pair-code'><button>生成新配对码</button></form>
<h3>设备</h3><table border='1' cellspacing='0' cellpadding='6' width='100%'>
<tr><th>用户</th><th>设备</th><th>配对日期</th><th>状态</th><th></th></tr>{rows}</table>
<h3>备份与恢复</h3>
<form method='post' action='/admin/backup'><button>立即备份（存服务器）</button></form>
<p><a href='/admin/backup/download'><button type='button'>下载完整备份 zip</button></a>
（账本数据库 + 小票图片，含配对设备与服务器身份；迁移/换机时用）</p>
<form method='post' action='/admin/restore' enctype='multipart/form-data'
 onsubmit="return confirm('恢复将覆盖当前账本数据（恢复前会自动备份当前数据）。确定？')">
<input type='file' name='file' accept='.zip' required>
<button>上传备份 zip 并恢复</button></form>
</body></html>"""


@app.post("/admin/pair-code", response_class=HTMLResponse)
def admin_pair_code(request: Request):
    require_admin(request)
    code = _new_pairing_code()
    return (f"<html lang='zh'><meta charset='utf-8'><body style='font-family:sans-serif;"
            f"text-align:center;margin-top:80px'><h2>配对码</h2>"
            f"<div style='font-size:48px;letter-spacing:8px'>{code}</div>"
            f"<p>30 分钟内有效，用一次即失效。</p><a href='/admin'>返回</a></body></html>")


@app.post("/admin/revoke/{device_id}")
def admin_revoke(device_id: int, request: Request):
    require_admin(request)
    conn = db()
    try:
        conn.execute("UPDATE devices SET revoked_at=? WHERE id=?",
                     (now_iso(), device_id))
        # audit_log.user_id is nullable with no FK: admin actions log None.
        audit(conn, None, "revoke_device", str(device_id))
        conn.commit()
    finally:
        conn.close()
    return RedirectResponse("/admin", status_code=303)


@app.post("/admin/backup", response_class=HTMLResponse)
def admin_backup(request: Request):
    require_admin(request)
    from backup import run_backup
    path = run_backup(DATA_DIR)
    return (f"<html lang='zh'><meta charset='utf-8'><body style='font-family:sans-serif'>"
            f"<p>备份完成：{html.escape(path)}</p><a href='/admin'>返回</a></body></html>")


@app.get("/admin/backup/download")
def admin_backup_download(request: Request):
    require_admin(request)
    from backup import run_backup
    path = run_backup(DATA_DIR)
    return FileResponse(path, media_type="application/zip",
                        filename=os.path.basename(path))


@app.post("/admin/restore", response_class=HTMLResponse)
async def admin_restore(request: Request, file: UploadFile = File(...)):
    """Restore a backup zip (ledger.db + images/) over current data.

    Used for migration (e.g. local add-on -> repository add-on, whose /data
    is separate). Validates zip entries and DB integrity first, takes a
    safety backup of current data, then swaps files. Pairing tokens and
    server_id travel inside ledger.db, so phones keep working.
    """
    require_admin(request)
    raw = await file.read(500 * 1024 * 1024 + 1)
    if len(raw) > 500 * 1024 * 1024:
        raise HTTPException(413, "备份文件过大")
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw))
    except zipfile.BadZipFile:
        raise HTTPException(422, "不是有效的 zip 备份文件")
    names = zf.namelist()
    if len(names) != len(set(names)) or len(names) > 20000:
        raise HTTPException(422, "备份包含重复或过多文件")
    if sum(info.file_size for info in zf.infolist()) > 500 * 1024 * 1024:
        raise HTTPException(413, "解压后的备份文件过大")
    if "ledger.db" not in names:
        raise HTTPException(422, "备份里没有 ledger.db")
    for name in names:
        if name == "images/":
            continue
        if name != "ledger.db" and not re.fullmatch(
                r"images/[A-Za-z0-9_-]{1,128}_[0-9]+\.jpg", name):
            raise HTTPException(422, f"备份里有不允许的文件: {name}")
    if not _restore_lock.acquire(blocking=False):
        raise HTTPException(409, "已有恢复正在进行")
    try:
        with tempfile.TemporaryDirectory() as tmp:
            db_tmp = os.path.join(tmp, "ledger.db")
            with open(db_tmp, "wb") as fh:
                fh.write(zf.read("ledger.db"))
            check = sqlite3.connect(db_tmp)
            try:
                ok = check.execute("PRAGMA integrity_check").fetchone()[0]
                tables = {r[0] for r in check.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'")}
            except sqlite3.DatabaseError:
                raise HTTPException(422, "备份数据库损坏")
            finally:
                check.close()
            if ok != "ok" or not {"users", "devices", "transactions"} <= tables:
                raise HTTPException(422, "备份数据库不完整或不是家庭账本备份")
            # Extract and verify every image before touching live data.
            new_images = os.path.join(tmp, "new_images")
            os.makedirs(new_images)
            for name in names:
                if name.startswith("images/") and not name.endswith("/"):
                    with open(os.path.join(new_images, name[7:]), "wb") as fh:
                        fh.write(zf.read(name))
            # Quiesce sync writes for the whole restore, safety backup
            # included, so nothing lands between backup and swap.
            _restoring.set()
            # Safety backup of current data before overwriting.
            try:
                from backup import run_backup
                run_backup(DATA_DIR)
            except Exception as exc:
                print(f"[FamilyLedger] pre-restore backup failed: {type(exc).__name__}", flush=True)
                raise HTTPException(503, "恢复前安全备份失败，已取消恢复")
            # Quiesce sync writes, then swap DB + images as one unit.
            # Images absent from the backup (e.g. deleted private
            # receipts) are removed, not left behind for later backups.
            # Any failure rolls back to the pre-restore DB and images.
            old_db = os.path.join(tmp, "old.db")
            old_images = os.path.join(tmp, "old_images")
            had_db = os.path.isfile(DB_PATH)
            try:
                if had_db:
                    src = sqlite3.connect(DB_PATH)
                    dst = sqlite3.connect(old_db)
                    try:
                        src.backup(dst)
                    finally:
                        dst.close()
                        src.close()
                if os.path.isdir(IMAGE_DIR):
                    os.replace(IMAGE_DIR, old_images)
                os.makedirs(IMAGE_DIR, exist_ok=True)
                for fname in os.listdir(new_images):
                    shutil.copyfile(os.path.join(new_images, fname),
                                    os.path.join(IMAGE_DIR, fname))
                for suffix in ("", "-wal", "-shm"):
                    try:
                        os.remove(DB_PATH + suffix)
                    except FileNotFoundError:
                        pass
                shutil.copyfile(db_tmp, DB_PATH)
                init_db()
            except Exception:
                print("[FamilyLedger] restore failed, rolling back", flush=True)
                for suffix in ("", "-wal", "-shm"):
                    try:
                        os.remove(DB_PATH + suffix)
                    except FileNotFoundError:
                        pass
                if had_db and os.path.isfile(old_db):
                    shutil.copyfile(old_db, DB_PATH)
                shutil.rmtree(IMAGE_DIR, ignore_errors=True)
                if os.path.isdir(old_images):
                    os.replace(old_images, IMAGE_DIR)
                else:
                    os.makedirs(IMAGE_DIR, exist_ok=True)
                raise HTTPException(500, "恢复失败，已回滚到恢复前数据")
    finally:
        _restoring.clear()
        _restore_lock.release()
    return ("<html lang='zh'><meta charset='utf-8'><body style='font-family:sans-serif'>"
            "<p>恢复完成。手机配对与服务器身份已随备份迁移，可直接同步。</p>"
            "<a href='/admin'>返回</a></body></html>")


@app.get("/export.xlsx")
def export_xlsx(request: Request, month: str | None = None):
    require_admin(request)
    from openpyxl import Workbook
    conn = db()
    sql = ("SELECT t.*, u.name AS owner_name FROM transactions t"
           " JOIN users u ON u.id=t.user_id WHERE t.deleted=0")
    params: list = []
    if month:
        sql += " AND substr(t.date,1,7)=?"
        params.append(month)
    rows = conn.execute(sql + " ORDER BY t.date", params).fetchall()
    wb = Workbook()
    ws = wb.active
    ws.title = "汇总"
    ws.append(["月份", "收入", "支出", "结余"])
    months: dict[str, list[int]] = {}
    for r in rows:
        entry = months.setdefault(r["date"][:7], [0, 0])
        if r["type"] == "收入":
            entry[0] += r["total_cents"]
        elif r["type"] == "支出":
            entry[1] += r["total_cents"]
    for m in sorted(months):
        inc, exp = months[m]
        ws.append([m, inc / 100, exp / 100, (inc - exp) / 100])
    ws2 = wb.create_sheet("流水")
    ws2.append(["日期", "类型", "商家", "分类", "记账人", "总价", "GST/税", "来源", "卡尾号", "备注"])
    for r in rows:
        if r["is_private"]:
            ws2.append([r["date"][:10], r["type"], "私密支出", "私密", r["owner_name"],
                        r["total_cents"] / 100, r["tax_cents"] / 100, r["source"], "", ""])
        else:
            ws2.append([r["date"][:10], r["type"], r["merchant"], r["category"],
                        r["owner_name"], r["total_cents"] / 100, r["tax_cents"] / 100,
                        r["source"], r["card_last4"], r["note"]])
    ws3 = wb.create_sheet("商品明细")
    ws3.append(["日期", "商家", "商品", "金额"])
    for r in rows:
        if r["is_private"]:
            continue
        for item in conn.execute(
                "SELECT * FROM line_items WHERE transaction_id=?", (r["id"],)).fetchall():
            ws3.append([r["date"][:10], r["merchant"], item["name"],
                        item["amount_cents"] / 100])
    conn.close()
    buf = io.BytesIO()
    wb.save(buf)
    filename = f"family-ledger-{month or 'all'}.xlsx"
    return Response(buf.getvalue(),
                    media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": f"attachment; filename={filename}"})


# ================================================================ v0.4
# ---- shared helpers -------------------------------------------------
_DATE_FORMATS = ("%Y-%m-%d", "%Y/%m/%d", "%m/%d/%Y", "%d/%m/%Y",
                 "%m/%d/%y", "%d-%b-%y", "%d-%B-%y", "%d-%b-%Y",
                 "%m-%d-%Y", "%b %d, %Y", "%B %d, %Y", "%d %b %Y",
                 "%d %B %Y", "%b %d %Y", "%Y-%m-%dT%H:%M:%S")


def _parse_date_any(value) -> date | None:
    """Parse common CA bill/statement date formats -> date or None."""
    if value is None:
        return None
    s = str(value).strip().strip(",")
    if not s:
        return None
    s = s.replace(".", "")  # Jan. 5, 2027 -> Jan 5, 2027
    s = re.sub(r"\s+", " ", s)
    for fmt in _DATE_FORMATS:
        try:
            return datetime.strptime(s[:19] if fmt.endswith("%S") else s, fmt).date()
        except ValueError:
            continue
    m = re.search(r"\d{4}-\d{2}-\d{2}", s)
    if m:
        try:
            return date.fromisoformat(m.group(0))
        except ValueError:
            return None
    return None


def _cents_from_str(value) -> int | None:
    """'$1,234.56' / '(12.34)' / '-12.34' / '12.34 CR' -> cents.

    Thousands separators: comma (1,982.03), fullwidth comma
    (1，982.03) and dot (1.699.98, last dot is the decimal point).
    A percent amount ('5.00%') is a rate, never money -> None.
    """
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return int(round(value * 100))
    s = str(value).strip().upper()
    if not s or s in ("-", "--") or s.endswith("%"):
        return None
    negative = s.startswith("(") and s.endswith(")")
    if s.endswith("CR"):
        s = s[:-2].strip()
    elif s.endswith("DR"):
        negative = True
        s = s[:-2].strip()
    s = (s.replace("$", "").replace(",", "").replace("，", "")
         .replace("(", "").replace(")", "").strip())
    if s.count(".") > 1:  # dot-thousands: 1.699.98 -> 1699.98
        head, _, tail = s.rpartition(".")
        s = head.replace(".", "") + "." + tail
    try:
        cents = int(round(float(s) * 100))
    except ValueError:
        return None
    return -abs(cents) if negative else cents


def _strip_long_digits(text: str) -> str:
    """Remove account/card-like digit runs (>=6 digits, spaced or dashed)."""
    text = re.sub(r"\b(?:\d[ -]?){5,}\d\b", "••••", str(text))
    return re.sub(r"\d{6,}", "••••", text)


def _last4(value) -> str:
    digits = re.sub(r"\D", "", str(value or ""))
    return digits[-4:] if len(digits) >= 4 else digits


def _first_user_id(conn) -> int:
    row = conn.execute("SELECT id FROM users ORDER BY id LIMIT 1").fetchone()
    if row:
        return row["id"]
    cur = conn.execute("INSERT INTO users(name,created_at) VALUES(?,?)",
                       ("家庭", now_iso()))
    return cur.lastrowid


def _insert_transaction(conn, user_id, type_, merchant, date_str, total_cents,
                        category, source, card_last4="", note="",
                        tax_cents=0) -> str:
    rid = str(uuid.uuid4())
    tax_cents = int(tax_cents or 0)
    payload = {"id": rid, "type": type_, "merchant": merchant, "date": date_str,
               "totalCents": int(total_cents), "taxCents": tax_cents,
               "subtotalCents": int(total_cents) - tax_cents,
               "category": category,
               "isPrivate": False, "source": source,
               "cardLast4": _last4(card_last4), "note": note, "items": [],
               "ocrText": "", "rawMerchant": merchant, "confidence": 1.0,
               "createdAt": now_iso(), "updatedAt": now_iso()}
    conn.execute(
        "INSERT INTO transactions(id,user_id,type,merchant,date,total_cents,tax_cents,"
        "subtotal_cents,category,is_private,source,card_last4,note,ocr_text,raw_merchant,"
        "confidence,content_hash,payload_json,duplicate_suspect,created_at,updated_at,"
        "server_updated_at,deleted) VALUES(?,?,?,?,?,?,?,?,?,0,?,?,?,'',?,1.0,?,?,0,?,?,?,0)",
        (rid, user_id, type_, merchant, date_str, int(total_cents), tax_cents,
         int(total_cents) - tax_cents, category, source, _last4(card_last4), note,
         merchant, _content_hash(payload),
         json.dumps(payload, ensure_ascii=False),
         payload["createdAt"], payload["updatedAt"], now_iso()))
    return rid


# ---- subscriptions (computed, never stored) -------------------------
def compute_subscriptions(conn) -> list[dict]:
    """Same merchant, similar amount (+-10%), >=3 hits roughly monthly."""
    rows = conn.execute(
        "SELECT merchant,date,total_cents FROM transactions"
        " WHERE deleted=0 AND type='支出' AND is_private=0 ORDER BY date").fetchall()
    groups: dict[str, list] = {}
    for r in rows:
        key = re.sub(r"\s+", " ", r["merchant"].strip().lower())
        if key:
            groups.setdefault(key, []).append(r)
    result = []
    for rows_g in groups.values():
        if len(rows_g) < 3:
            continue
        median_amt = statistics.median(r["total_cents"] for r in rows_g)
        if median_amt <= 0:
            continue
        hits = [r for r in rows_g
                if abs(r["total_cents"] - median_amt) <= max(100, median_amt * 0.10)]
        # one hit per calendar month (latest in month wins)
        by_month = {}
        for r in hits:
            by_month[r["date"][:7]] = r
        hits = [by_month[m] for m in sorted(by_month)]
        if len(hits) < 3:
            continue
        dates = [d for d in (_parse_date_any(r["date"][:10]) for r in hits) if d]
        if len(dates) < 3:
            continue
        gaps = [(b - a).days for a, b in zip(dates, dates[1:])]
        if not (20 <= statistics.median(gaps) <= 45):
            continue
        last = hits[-1]
        result.append({"merchant": last["merchant"],
                       "amount_cents": int(statistics.median(
                           r["total_cents"] for r in hits)),
                       "count": len(hits), "last_date": last["date"][:10],
                       "next_expected": (dates[-1] + timedelta(
                           days=int(statistics.median(gaps)))).isoformat()})
    return sorted(result, key=lambda s: -s["amount_cents"])


# ---- statement <-> ledger matching ----------------------------------
_MATCH_STOPWORDS = {"pos", "debit", "credit", "payment", "purchase", "interac",
                    "transfer", "deposit", "withdrawal", "visa", "mastercard",
                    "amex", "preauthorized", "recurring", "bill", "online",
                    "banking", "fee", "charge", "transaction", "the", "and",
                    "canada", "cad", "usd", "eft", "pap", "dda"}


def _tokens(text: str) -> set:
    return {t for t in re.findall(r"[a-z]{3,}", str(text).lower())
            if t not in _MATCH_STOPWORDS}


def match_statement_lines(conn) -> int:
    """Auto-match unmatched statement lines to ledger records.

    Amount must be equal (sign-aware) and dates within +-3 days, plus
    merchant/description token overlap (or a unique amount+date candidate).
    Each ledger record matches at most one statement line. Returns the
    number of newly matched lines. Caller commits.
    """
    used = {r["matched_record_id"] for r in conn.execute(
        "SELECT matched_record_id FROM statement_lines"
        " WHERE matched_record_id IS NOT NULL").fetchall()}
    txns = conn.execute(
        "SELECT id,type,merchant,date,total_cents,note,category"
        " FROM transactions WHERE deleted=0").fetchall()
    lines = conn.execute(
        "SELECT * FROM statement_lines WHERE status='unmatched'"
        " ORDER BY date").fetchall()
    newly = 0
    for line in lines:
        line_date = _parse_date_any(line["date"])
        if line_date is None:
            continue
        desc_tokens = _tokens(line["description"])
        candidates = []
        for t in txns:
            if t["id"] in used:
                continue
            amt = line["amount_cents"]
            if amt < 0 and not (t["type"] == "支出" and t["total_cents"] == -amt):
                if not (t["type"] == "转账" and t["total_cents"] == -amt):
                    continue
            if amt > 0 and not (t["type"] == "收入" and t["total_cents"] == amt):
                if not (t["type"] == "转账" and t["total_cents"] == amt):
                    continue
            if amt == 0:
                continue
            t_date = _parse_date_any(t["date"][:10])
            if t_date is None or abs((t_date - line_date).days) > 3:
                continue
            score = len(desc_tokens & _tokens(
                f"{t['merchant']} {t['note']} {t['category']}"))
            merchant = t["merchant"].strip().lower()
            if merchant and merchant in line["description"].lower():
                score += 3
            candidates.append((score, t["id"]))
        if not candidates:
            continue
        candidates.sort(key=lambda c: -c[0])
        best_score, best_id = candidates[0]
        if (best_score == 0 and (len(candidates) > 1 or line["amount_cents"] > 0)
                or len(candidates) > 1 and candidates[1][0] == best_score):
            continue  # ambiguous: leave for manual review
        conn.execute(
            "UPDATE statement_lines SET matched_record_id=?,status='matched'"
            " WHERE id=?", (best_id, line["id"]))
        used.add(best_id)
        newly += 1
    return newly


def reconciliation_summary(conn) -> dict:
    def agg(sql):
        r = conn.execute(sql).fetchone()
        return {"count": r["c"] or 0, "amount_cents": r["signed"] or 0,
                "abs_amount_cents": r["abs_sum"] or 0}
    matched = agg("SELECT COUNT(*) c, SUM(amount_cents) signed,"
                  " SUM(ABS(amount_cents)) abs_sum FROM statement_lines"
                  " WHERE status='matched'")
    unmatched = agg("SELECT COUNT(*) c, SUM(amount_cents) signed,"
                    " SUM(ABS(amount_cents)) abs_sum FROM statement_lines"
                    " WHERE status='unmatched'")
    r = conn.execute(
        "SELECT COUNT(*) c, SUM(total_cents) s FROM transactions"
        " WHERE deleted=0 AND id NOT IN (SELECT matched_record_id"
        " FROM statement_lines WHERE matched_record_id IS NOT NULL)").fetchone()
    ledger_only = {"count": r["c"] or 0, "amount_cents": r["s"] or 0,
                   "abs_amount_cents": r["s"] or 0}
    return {"matched": matched, "unmatched": unmatched,
            "ledger_only": ledger_only}


# ---- Phase 2 sync API ------------------------------------------------
class Phase2Push(BaseModel):
    budgets: list[dict] = []
    shopping: list[dict] = []
    consumables: list[dict] = []
    utilities: list[dict] = []


def _utility_dedup_hash(provider, period_start, period_end, amount_cents) -> str:
    raw = f"{str(provider).strip().lower()}|{period_start}|{period_end}|{int(amount_cents)}"
    return hashlib.sha256(raw.encode()).hexdigest()


def _expected_runout(last_purchase_date, cycle_days, provided="") -> str:
    if provided:
        return str(provided)[:10]
    start = _parse_date_any(last_purchase_date)
    if start and cycle_days:
        return (start + timedelta(days=int(cycle_days))).isoformat()
    return ""


@app.get("/api/phase2/pull")
def phase2_pull(authorization: str | None = Header(default=None)):
    device_from_header(authorization)
    conn = db()
    match_statement_lines(conn)
    conn.commit()
    budgets = [dict(r) for r in conn.execute(
        "SELECT category,amount_cents,updated_at FROM budgets ORDER BY category")]
    shopping = [{**dict(r), "checked": bool(r["checked"]),
                 "deleted": bool(r["deleted"])} for r in conn.execute(
        "SELECT id,name,checked,deleted,updated_at FROM shopping_items"
        " ORDER BY checked,name")]
    consumables = [{**dict(r), "deleted": bool(r["deleted"])} for r in conn.execute(
        "SELECT id,name,last_purchase_date,qty,cycle_days,expected_runout,"
        "deleted,updated_at FROM consumables ORDER BY expected_runout,name")]
    utilities = [{**dict(r), "deleted": bool(r["deleted"])} for r in conn.execute(
        "SELECT id,provider,utility_type,period_start,period_end,usage,"
        "usage_unit,amount_cents,due_date,account_last4,breakdown,deleted,"
        "updated_at FROM utility_bills ORDER BY due_date DESC,period_end DESC")]
    monthly = {row["month"]: {"income": row["inc"], "expense": row["exp"]}
               for row in conn.execute(
                   "SELECT substr(date,1,7) AS month,"
                   " SUM(CASE WHEN type='收入' THEN total_cents ELSE 0 END) inc,"
                   " SUM(CASE WHEN type='支出' THEN total_cents ELSE 0 END) exp"
                   " FROM transactions WHERE deleted=0 GROUP BY substr(date,1,7)"
                   " ORDER BY month DESC LIMIT 12")}
    result = {"monthly": monthly, "budgets": budgets, "shopping": shopping,
              "consumables": consumables, "utilities": utilities,
              "subscriptions": compute_subscriptions(conn),
              "reconciliation": reconciliation_summary(conn),
              "server_time": now_iso()}
    conn.close()
    return result


@app.post("/api/phase2/push")
def phase2_push(payload: Phase2Push,
                authorization: str | None = Header(default=None)):
    _require_not_restoring()
    device = device_from_header(authorization)
    conn = db()
    applied = {"budgets": 0, "shopping": 0, "consumables": 0, "utilities": 0}
    skipped_stale = duplicates = 0

    for item in payload.budgets:
        category = str(item.get("category", "")).strip()
        if not category:
            continue
        updated = str(item.get("updated_at") or now_iso())
        existing = conn.execute("SELECT updated_at FROM budgets WHERE category=?",
                                (category,)).fetchone()
        if existing and item.get("updated_at") and updated < existing["updated_at"]:
            skipped_stale += 1
            continue
        conn.execute(
            "INSERT INTO budgets(category,amount_cents,updated_at) VALUES(?,?,?)"
            " ON CONFLICT(category) DO UPDATE SET"
            " amount_cents=excluded.amount_cents,updated_at=excluded.updated_at",
            (category, int(item.get("amount_cents", 0)), updated))
        applied["budgets"] += 1

    for item in payload.shopping:
        rid = str(item.get("id") or uuid.uuid4())
        updated = str(item.get("updated_at") or now_iso())
        existing = conn.execute(
            "SELECT updated_at FROM shopping_items WHERE id=?", (rid,)).fetchone()
        if existing and updated < existing["updated_at"]:
            skipped_stale += 1
            continue
        conn.execute(
            "INSERT INTO shopping_items(id,name,checked,deleted,updated_at)"
            " VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name,"
            "checked=excluded.checked,deleted=excluded.deleted,"
            "updated_at=excluded.updated_at",
            (rid, str(item.get("name", "")), 1 if item.get("checked") else 0,
             1 if item.get("deleted") else 0, updated))
        applied["shopping"] += 1

    for item in payload.consumables:
        rid = str(item.get("id") or uuid.uuid4())
        updated = str(item.get("updated_at") or now_iso())
        existing = conn.execute(
            "SELECT updated_at FROM consumables WHERE id=?", (rid,)).fetchone()
        if existing and updated < existing["updated_at"]:
            skipped_stale += 1
            continue
        cycle = int(item.get("cycle_days") or 30)
        conn.execute(
            "INSERT INTO consumables(id,name,last_purchase_date,qty,cycle_days,"
            "expected_runout,deleted,updated_at) VALUES(?,?,?,?,?,?,?,?)"
            " ON CONFLICT(id) DO UPDATE SET name=excluded.name,"
            "last_purchase_date=excluded.last_purchase_date,qty=excluded.qty,"
            "cycle_days=excluded.cycle_days,expected_runout=excluded.expected_runout,"
            "deleted=excluded.deleted,updated_at=excluded.updated_at",
            (rid, str(item.get("name", "")),
             str(item.get("last_purchase_date", ""))[:10],
             float(1 if item.get("qty") is None else item["qty"]), cycle,
             _expected_runout(item.get("last_purchase_date", ""), cycle,
                              item.get("expected_runout", "")),
             1 if item.get("deleted") else 0, updated))
        applied["consumables"] += 1

    for item in payload.utilities:
        provider = str(item.get("provider", "")).strip()
        if not provider:
            continue
        rid = str(item.get("id") or uuid.uuid4())
        updated = str(item.get("updated_at") or now_iso())
        period_start = str(item.get("period_start", ""))[:10]
        period_end = str(item.get("period_end", ""))[:10]
        amount = int(item.get("amount_cents", 0))
        dedup = _utility_dedup_hash(provider, period_start, period_end, amount)
        existing = conn.execute(
            "SELECT id,updated_at FROM utility_bills WHERE id=?", (rid,)).fetchone()
        if existing and updated < existing["updated_at"]:
            skipped_stale += 1
            continue
        clash = conn.execute(
            "SELECT id FROM utility_bills WHERE dedup_hash=? AND id!=?",
            (dedup, rid)).fetchone()
        if clash:
            duplicates += 1
            continue
        breakdown = item.get("breakdown", "")
        if not isinstance(breakdown, str):
            breakdown = json.dumps(breakdown, ensure_ascii=False)
        conn.execute(
            "INSERT INTO utility_bills(id,provider,utility_type,period_start,"
            "period_end,usage,usage_unit,amount_cents,due_date,account_last4,"
            "breakdown,deleted,updated_at,dedup_hash)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
            " ON CONFLICT(id) DO UPDATE SET provider=excluded.provider,"
            "utility_type=excluded.utility_type,period_start=excluded.period_start,"
            "period_end=excluded.period_end,usage=excluded.usage,"
            "usage_unit=excluded.usage_unit,amount_cents=excluded.amount_cents,"
            "due_date=excluded.due_date,account_last4=excluded.account_last4,"
            "breakdown=excluded.breakdown,deleted=excluded.deleted,"
            "updated_at=excluded.updated_at,dedup_hash=excluded.dedup_hash",
            (rid, provider, str(item.get("utility_type", "其他")),
             period_start, period_end,
             float(item["usage"]) if item.get("usage") is not None else None,
             str(item.get("usage_unit", "")), amount,
             str(item.get("due_date", ""))[:10],
             _last4(item.get("account_last4", "")),
             _strip_long_digits(breakdown),
             1 if item.get("deleted") else 0, updated, dedup))
        applied["utilities"] += 1

    audit(conn, device["user_id"], "phase2_push", json.dumps(applied))
    conn.commit()
    conn.close()
    return {"applied": applied, "skipped_stale": skipped_stale,
            "duplicates": duplicates, "server_time": now_iso()}


# ---- PDF utility-bill parsing (pure text -> dict, unit-testable) -----
_MONTHS = "Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec"
_DATE_RE = (r"(\d{4}-\d{2}-\d{2}|\d{1,2}/\d{1,2}/\d{4}|\d{1,2}/\d{1,2}/\d{2}"
            rf"|\d{{1,2}}-(?:{_MONTHS})[a-z]*-\d{{2,4}}"
            rf"|(?:{_MONTHS})[a-z]*\.?\s+\d{{1,2}},?\s+\d{{4}}"
            rf"|\d{{1,2}}\s+(?:{_MONTHS})[a-z]*\.?\s+\d{{4}})")
# Money core: thousands via comma / fullwidth comma / dot (1,982.03,
# 1，982.03, 1.699.98). (?!\d) stops '25,044.425 (MB)' matching as
# 25,044.42; (?!\s*%) stops a tax rate '5.00%' matching as money.
_MONEY_CORE = r"(?:\d{1,3}(?:[,，.]\d{3})+|\d+)\.\d{2}"
_MONEY_RE = r"\$?\s*\(?-?" + _MONEY_CORE + r"\)?(?!\d)(?!\s*%)"


# A label preceded on its line by one of these is last period's money,
# never this bill's amount: 'Previous amount due 192.30',
# 'Amount of your last bill $128.71', 'Balance forward 0.00'.
_NEGATIVE_AMOUNT_PREFIX = re.compile(
    r"\b(?:previous|prior|last|balance\s+forward|opening\s+balance)\b",
    re.IGNORECASE)


def _amount_after_label(text, labels):
    for label in labels:
        for m in re.finditer(label + r"[^$\n]{0,40}?(" + _MONEY_RE + r")",
                             text, re.IGNORECASE):
            line_start = text.rfind("\n", 0, m.start()) + 1
            prefix = text[max(line_start, m.start() - 30):m.start()]
            if _NEGATIVE_AMOUNT_PREFIX.search(prefix):
                continue
            cents = _cents_from_str(m.group(1))
            if cents is not None:
                return abs(cents)
    return None


def _line_amount(text, label_pattern):
    """Last money value on the first line matching label_pattern.

    For charge lines whose amount is the final figure, with other
    money earlier on the line: 'Total retailer electric charges
    (inc. GST 2.37) 49.69' -> 4969, not the GST part.
    """
    for line in text.splitlines():
        if not re.search(label_pattern, line, re.IGNORECASE):
            continue
        amounts = [_cents_from_str(a) for a in re.findall(_MONEY_RE, line)]
        amounts = [abs(c) for c in amounts if c is not None]
        if amounts:
            return amounts[-1]
    return None


def _date_after_label(text, labels):
    for label in labels:
        m = re.search(label + r"[^0-9A-Za-z\n]{0,20}?" + _DATE_RE,
                      text, re.IGNORECASE)
        if m:
            parsed = _parse_date_any(m.group(1))
            if parsed:
                return parsed.isoformat()
    return ""


def _find_period(text):
    patterns = [
        r"(?:billing|service|statement|usage)\s+period[^0-9A-Za-z\n]{0,20}?"
        + _DATE_RE + r"\s*(?:to|-|–|—)\s*" + _DATE_RE,
        r"from\s+" + _DATE_RE + r"\s+to\s+" + _DATE_RE,
        _DATE_RE + r"\s*(?:to|–|—)\s*" + _DATE_RE,
    ]
    for pattern in patterns:
        m = re.search(pattern, text, re.IGNORECASE)
        if m:
            start, end = _parse_date_any(m.group(1)), _parse_date_any(m.group(2))
            if start and end and end >= start:
                return start.isoformat(), end.isoformat()
    return "", ""


def _find_usages(text):
    found = {}
    for value, unit in re.findall(
            r"([\d,]+(?:\.\d+)?)\s*(kWh|GJ|m³|m3|cubic\s+metres?|cubic\s+meters?)",
            text, re.IGNORECASE):
        normalized = {"kwh": "kWh", "gj": "GJ"}.get(unit.lower(), "m³")
        try:
            number = float(value.replace(",", ""))
        except ValueError:
            continue
        # keep the largest reading per unit (totals beat per-day figures)
        if normalized not in found or number > found[normalized]:
            found[normalized] = number
    return found


def _find_billing_periods(text):
    """All 'Billing period <start>-<end>' ranges, in document order.

    Direct Energy combined bills print the electricity period first
    and the gas period second ('Billing period 10/17/26-\\n11/17/26'),
    so order matters; duplicates are dropped.
    """
    periods = []
    pattern = (r"billing\s+period[^0-9A-Za-z]{0,20}?" + _DATE_RE
               + r"\s*(?:to|-|–|—)\s*" + _DATE_RE)
    for m in re.finditer(pattern, text, re.IGNORECASE):
        start, end = _parse_date_any(m.group(1)), _parse_date_any(m.group(2))
        if start and end and end >= start:
            period = (start.isoformat(), end.isoformat())
            if period not in periods:
                periods.append(period)
    return periods


def _reading_period(text):
    """EPCOR water period from meter readings:
    'Reading on 15-Dec-26 (actual) ... Reading on 17-Nov-26 (actual)'
    -> ('2026-11-17', '2026-12-15') (earliest to latest)."""
    dates = []
    for m in re.finditer(r"reading\s+on\s+" + _DATE_RE, text, re.IGNORECASE):
        parsed = _parse_date_any(m.group(1))
        if parsed and parsed not in dates:
            dates.append(parsed)
    if len(dates) >= 2:
        return min(dates).isoformat(), max(dates).isoformat()
    return "", ""


def _preferred_usages(text):
    """This period's usage from its labelled line, first value only.

    Beats _find_usages' largest-per-unit rule, which picks historical
    chart figures: 'Electricity used (kwh) 441 502 ...' is 441 (502 is
    a previous period), 'Amount used 7.394 m³' is the water usage even
    when the chart shows larger m³ values.
    """
    patterns = {
        "kWh": [r"([\d,]+(?:\.\d+)?)\s*kwh\s+of\s+electricity",
                r"electricity\s+used\s*\(\s*kwh\s*\)\s*[:\-]?\s*"
                r"([\d,]+(?:\.\d+)?)",
                r"electricity\s+usage\s*[:\-]?\s*([\d,]+(?:\.\d+)?)\s*kwh"],
        "GJ": [r"([\d,]+(?:\.\d+)?)\s*gj\s+of\s+natural\s+gas",
               r"gas\s+used\s*\(\s*gj\s*\)\s*[:\-]?\s*([\d,]+(?:\.\d+)?)",
               r"(?:natural\s+)?gas\s+usage\s*[:\-]?\s*"
               r"([\d,]+(?:\.\d+)?)\s*gj"],
        "m³": [r"amount\s+used\s*[:\-]?\s*([\d,]+(?:\.\d+)?)\s*"
               r"(?:m³|m3\b|cubic\s+metres?|cubic\s+meters?)",
               r"water\s+usage\s*[:\-]?\s*([\d,]+(?:\.\d+)?)\s*"
               r"(?:m³|m3\b|cubic\s+metres?|cubic\s+meters?)"],
    }
    found = {}
    for unit, unit_patterns in patterns.items():
        for pattern in unit_patterns:
            m = re.search(pattern, text, re.IGNORECASE)
            if m:
                try:
                    found[unit] = float(m.group(1).replace(",", ""))
                except ValueError:
                    pass
                break
    return found


def _telus_breakdown(text):
    wanted = [("手机", r"mobile|mobility|wireless"),
              ("PureFibre 网络", r"purefibre|pure fibre|internet|fibre"),
              ("Home Security", r"home security|security")]
    breakdown = {}
    for label, keyword in wanted:
        for line in text.splitlines():
            low = line.lower()
            if not re.search(keyword, low):
                continue
            if "amount due" in low or "total due" in low or "balance" in low:
                continue
            amounts = re.findall(_MONEY_RE, line)
            amounts = [a for a in amounts if "$" in a or "." in a]
            if amounts:
                cents = _cents_from_str(amounts[-1])
                if cents:
                    breakdown[label] = abs(cents)
                    break
    return breakdown


def _telus_bill_date(text):
    """Bill date: explicit label, else the date near the
    'Your TELUS ... Bill' heading (top date line, above or below it),
    else a lone date line near the top of the bill."""
    lines = text.splitlines()
    for line in lines:  # explicit label, but not '15 days from your bill date'
        if re.search(r"days?\s+from|charged", line, re.IGNORECASE):
            continue
        labelled = _date_after_label(
            line, [r"bill\s+date", r"statement\s+date",
                   r"invoice\s+date", r"date\s+issued"])
        if labelled:
            return labelled
    for i, line in enumerate(lines):
        if re.search(r"your\s+telus\b.*\bbill\b|telus\s+(?:mobility|home)\b.*\bbill\b",
                     line, re.IGNORECASE):
            for j in (i, i + 1, i + 2, i + 3, i - 1, i - 2):
                if 0 <= j < len(lines):
                    m = re.search(_DATE_RE, lines[j], re.IGNORECASE)
                    if m:
                        parsed = _parse_date_any(m.group(1))
                        if parsed:
                            return parsed.isoformat()
            break
    for line in lines[:12]:
        low = line.lower()
        if "period" in low or "due" in low or "account" in low:
            continue
        m = re.search(_DATE_RE, line, re.IGNORECASE)
        if m and len(line.strip()) <= 40:
            parsed = _parse_date_any(m.group(1))
            if parsed:
                return parsed.isoformat()
    return ""


def _telus_tax_cents(text):
    """GST/HST amount from its own line ('GST/HST $4.55',
    'GST/HST (5%) $4.55'). Skips the registration line
    ('GST/HST# 123456789 RT0001') and bare rates ('GST/HST 5.00%')."""
    for line in text.splitlines():
        m = re.search(r"\b(?:GST(?:\s*/\s*HST)?|HST)\b", line, re.IGNORECASE)
        if not m:
            continue
        if re.search(r"GST\s*/\s*HST\s*#|registration|RT\s*\d{4,}",
                     line, re.IGNORECASE):
            continue
        for amount in re.findall(_MONEY_RE, line[m.end():]):
            cents = _cents_from_str(amount)
            if cents:
                return abs(cents)
    return 0


def _telus_usage_gb(text):
    """Actual data used -> GB. 'Total used 25,044.425 (MB)' -> 25.04.
    Plan size ('250GB plan') and included data ('1000 GB') are not
    usage and never match: only a 'used' figure counts."""
    m = re.search(r"(?:total(?:\s+data)?\s+used|data\s+used)\s*[:\-]?\s*"
                  r"([\d,，]+(?:\.\d+)?)\s*\(?\s*(KB|MB|GB)\b",
                  text, re.IGNORECASE)
    if not m:
        return None, ""
    try:
        value = float(m.group(1).replace(",", "").replace("，", ""))
    except ValueError:
        return None, ""
    gb = value / {"KB": 1_000_000, "MB": 1_000, "GB": 1}[m.group(2).upper()]
    return round(gb, 2), "GB"


def _telus_due_date(text, bill_date):
    """Pre-authorized-payment due date when no explicit due date:
    'charged ... on December 21' (year from bill date, rolling to the
    next year if that lands before the bill) or 'charged to your bank
    account 15 days from your bill date'."""
    bill = _parse_date_any(bill_date) if bill_date else None
    m = re.search(r"charged\b[^.\n]{0,80}?\bon\s+"
                  rf"((?:{_MONTHS})[a-z]*\.?\s+\d{{1,2}})"
                  r"(?:,?\s+(\d{4}))?", text, re.IGNORECASE)
    if m:
        if m.group(2):
            parsed = _parse_date_any(f"{m.group(1)}, {m.group(2)}")
            return parsed.isoformat() if parsed else ""
        if bill:
            parsed = _parse_date_any(f"{m.group(1)}, {bill.year}")
            if parsed:
                if parsed < bill:  # e.g. Dec bill charged in January
                    parsed = parsed.replace(year=bill.year + 1)
                return parsed.isoformat()
    m = re.search(r"(\d{1,3})\s+days?\s+from\s+(?:your\s+)?bill\s+date",
                  text, re.IGNORECASE)
    if m and bill:
        return (bill + timedelta(days=int(m.group(1)))).isoformat()
    return ""


def _total_gst_cents(text):
    """'Total GST Amount $10.44 (GST #...)' -> 1044. The per-charge
    '(inc. GST 2.37)' parts and the GST registration number are not
    the bill's total tax, so only the labelled total counts."""
    return _amount_after_label(
        text, [r"total\s+gst\s+amount", r"total\s+gst\b"]) or 0


def _direct_energy_charges(text):
    """(electricity_cents, gas_cents) from the summary page:
    retailer + distributor charges per fuel, each line's last figure
    (the '(inc. GST x.xx)' part is not the charge). Falls back to a
    single 'Total electric/gas charges' line per fuel."""
    def fuel(name):
        parts = [_line_amount(text, rf"total\s+{side}\s+{name}\s+charges")
                 for side in ("retailer", "distributor")]
        parts = [p for p in parts if p]
        if parts:
            return sum(parts)
        return _line_amount(text, rf"total\s+{name}\w*\s+charges") or 0
    return fuel("electric"), fuel("gas")


def _epcor_breakdown(text):
    """Water / Wastewater / Waste services summary lines (line-start
    anchored so 'Water' never matches inside 'Wastewater', and a
    'Water usage 14 m3' line is usage, not a charge). Stormwater is
    billed inside Wastewater on the real bill; separate Drainage /
    Stormwater lines are kept when a bill does print them."""
    breakdown = {}
    for label, pattern in (
            ("Water", r"^\s*water\b(?!\s+(?:usage|used)\b)"),
            ("Wastewater", r"^\s*wastewater\b"),
            ("Waste services", r"^\s*waste\s+services\b"),
            ("Drainage", r"^\s*drainage\b"),
            ("Stormwater", r"^\s*stormwater\b")):
        amt = _line_amount(text, pattern)
        if amt:
            breakdown[label] = amt
    return breakdown


def parse_bill_text(text: str, provider_hint: str = "") -> dict:
    """Parse one utility/telecom bill's extracted text.

    Returns provider/utility_type/period/usage/amount/due_date/
    account_last4/breakdown plus bill_date/tax_cents.
    Full account numbers are never returned.
    Template parsers: TELUS (mobile/PureFibre/Home Security lines),
    EPCOR water (Water/Wastewater/Waste services, meter-reading
    period), Direct Energy combined electricity+gas (one bill row:
    utility_type '电+天然气', primary usage kWh, per-fuel charges in
    the breakdown, gas usage under '其他用量', electricity period as
    the bill period), ENMAX/ATCO; generic fallback otherwise.
    """
    text = text or ""
    upper = text.upper()
    provider, utility_type, breakdown = "", "其他", {}
    bill_date, tax_cents = "", 0
    elec_charges = gas_charges = 0
    if "TELUS" in upper:
        provider, utility_type = "TELUS", "通信"
        breakdown = _telus_breakdown(text)
    elif "EPCOR" in upper:
        provider, utility_type = "EPCOR", "水"  # EPCOR = water utility
        breakdown = _epcor_breakdown(text)
    elif "ENMAX" in upper:
        provider = "ENMAX"
    elif "ATCO" in upper:
        provider = "ATCO"
    elif "DIRECT ENERGY" in upper:
        provider = "Direct Energy"
        elec_charges, gas_charges = _direct_energy_charges(text)
    elif provider_hint:
        provider = provider_hint.strip()

    # Labelled this-period usage beats the largest-per-unit fallback
    # (historical chart figures must not win).
    usages = {**_find_usages(text), **_preferred_usages(text)}
    usage, usage_unit = None, ""
    # EPCOR is the water bill: m³ is primary even if kWh/GJ appear.
    unit_order = ("m³", "kWh", "GJ") if provider == "EPCOR" \
        else ("kWh", "GJ", "m³")
    for unit in unit_order:
        if unit in usages:
            usage, usage_unit = usages[unit], unit
            break
    if provider in ("ENMAX", "ATCO", "Direct Energy"):
        has_elec = "kWh" in usages or bool(elec_charges)
        has_gas = "GJ" in usages or bool(gas_charges)
        if has_elec and has_gas:
            utility_type = "电+天然气"
        elif has_gas:
            utility_type = "天然气"
        else:
            utility_type = "电"
    if provider == "Direct Energy" and (elec_charges or gas_charges):
        # Per-fuel charges (incl. GST) with each fuel's usage in the
        # label; the two add up to the amount now due.
        if elec_charges:
            label = (f"电 {usages['kWh']:g} kWh" if "kWh" in usages
                     else "电")
            breakdown[label] = elec_charges
        if gas_charges:
            label = (f"天然气 {usages['GJ']:g} GJ" if "GJ" in usages
                     else "天然气")
            breakdown[label] = gas_charges
    if provider == "TELUS":
        bill_date = _telus_bill_date(text)
        tax_cents = _telus_tax_cents(text)
        telus_usage, telus_unit = _telus_usage_gb(text)
        if telus_usage is not None:
            usage, usage_unit = telus_usage, telus_unit
    elif provider in ("EPCOR", "ENMAX", "ATCO", "Direct Energy"):
        bill_date = _date_after_label(text, [
            r"billing\s+date", r"statement\s+date", r"bill\s+date",
            r"invoice\s+date", r"date\s+issued"])
        # Only a labelled total GST counts ('Total GST Amount $10.44');
        # per-charge '(inc. GST ...)' parts would understate it, and
        # EPCOR water carries no GST (tax stays 0).
        tax_cents = _total_gst_cents(text)
    extra = {u: v for u, v in usages.items() if u != usage_unit}
    if extra:
        breakdown["其他用量"] = "，".join(f"{v:g} {u}" for u, v in extra.items())

    # This bill's total first; 'Previous amount due' / 'Amount of your
    # last bill' / 'Balance forward' are guarded out in
    # _amount_after_label and must never win over these labels.
    amount = _amount_after_label(text, [
        r"amount\s+now\s+due", r"total\s+new\s+charges",
        r"new\s+charges", r"current\s+charges",
        r"what\s+do\s+i\s+owe", r"total\s+amount\s+due",
        r"amount\s+due", r"balance\s+due",
        r"amount\s+owing", r"please\s+pay", r"total\s+due",
        r"amount\s+payable", r"new\s+balance", r"total\s+current\s+charges",
        r"automatic\s+withdrawal",
        r"应付金额", r"本期应付"])
    if amount is None:
        amounts = [abs(c) for c in
                   (_cents_from_str(a) for a in
                    re.findall(r"\$\s*\(?-?" + _MONEY_CORE + r"\)?(?!\d)(?!\s*%)",
                               text))
                   if c]
        amount = max(amounts) if amounts else 0

    due_date = _date_after_label(text, [
        r"late\s+payment\s+penalty\s+date",
        r"(?:to\s+be\s+)?withdrawn\s+on",
        r"due\s+date", r"payment\s+due", r"please\s+pay\s+by", r"pay\s+by",
        r"due\s+by", r"到期日"])
    if not due_date and provider == "TELUS":
        due_date = _telus_due_date(text, bill_date)

    if provider == "Direct Energy":
        # First Billing period is electricity, second is gas; the
        # single bill row carries the electricity period, the gas
        # period is kept in the breakdown (slash dates so the
        # long-digit stripper on confirm leaves them intact).
        periods = _find_billing_periods(text)
        if periods:
            period_start, period_end = periods[0]
            if len(periods) > 1 and periods[1] != periods[0]:
                breakdown["天然气周期"] = (
                    f"{periods[1][0].replace('-', '/')} ~ "
                    f"{periods[1][1].replace('-', '/')}")
        else:
            period_start, period_end = _find_period(text)
    elif provider == "EPCOR":
        period_start, period_end = _reading_period(text)
        if not period_start:
            period_start, period_end = _find_period(text)
    else:
        period_start, period_end = _find_period(text)

    account_last4 = ""
    m = re.search(r"account\s*(?:number|no\.?|#)?\s*[:#]?\s*([*\d][\d\s-]{3,}\d)",
                  text, re.IGNORECASE)
    if m:
        account_last4 = _last4(m.group(1))

    return {"provider": provider, "utility_type": utility_type,
            "period_start": period_start, "period_end": period_end,
            "usage": usage, "usage_unit": usage_unit,
            "amount_cents": amount or 0, "due_date": due_date,
            "bill_date": bill_date, "tax_cents": tax_cents,
            "account_last4": account_last4, "breakdown": breakdown}

def extract_pdf_text(data: bytes, layout: bool = False) -> str:
    """Extract text from PDF bytes via pypdf (pure Python, RAM-light).

    layout=True preserves column spacing (bank statements put
    withdrawals/deposits in separate columns; plain text loses which
    column an amount was in, so the sign would be unknowable).

    Robustness for real utility bills: Direct Energy PDFs are
    RC4-encrypted with an empty user password, which older pypdf
    without an explicit decrypt("") dies on ('Stream has ended
    unexpectedly'). Try strict parsing first, then non-strict;
    decrypt with the empty password when encrypted; skip individual
    bad pages. Only fail when no page yields any text.
    """
    try:
        from pypdf import PdfReader
    except ImportError as exc:
        raise ValueError("服务器未安装 pypdf，请更新依赖后重试") from exc
    errors = []
    for strict in (True, False):
        try:
            reader = PdfReader(io.BytesIO(data), strict=strict)
            if reader.is_encrypted:
                try:
                    reader.decrypt("")  # empty user password (Direct Energy)
                except Exception:
                    pass  # still try extracting; some PDFs read anyway
            pages = []
            for page in reader.pages[:20]:
                try:
                    if layout:
                        pages.append(page.extract_text(
                            extraction_mode="layout") or "")
                    else:
                        pages.append(page.extract_text() or "")
                except Exception as exc:  # one bad page must not sink the bill
                    errors.append(str(exc))
                    pages.append("")
        except Exception as exc:
            errors.append(str(exc))
            continue
        text = "\n".join(pages).strip()
        if text:
            return text
    if errors:
        raise ValueError("PDF 读取失败（可能是扫描件或带密码的加密 PDF）："
                         f"{errors[-1]}")
    raise ValueError("PDF 里没有可提取的文字（可能是扫描图片版账单），"
                     "请从供应商网站下载电子版 PDF 再上传")


# ---- bank statement parsing (pure text -> list[dict]) ----------------
def _statement_line(account_label, account_last4, date_iso, description,
                    amount_cents, balance_cents):
    description = _strip_long_digits(re.sub(r"\s+", " ", description).strip())[:200]
    raw = (f"{account_label}|{account_last4}|{date_iso}|{description}"
           f"|{amount_cents}|{balance_cents}")
    return {"id": str(uuid.uuid4()), "account_label": account_label,
            "account_last4": _last4(account_last4), "date": date_iso,
            "description": description, "amount_cents": int(amount_cents),
            "balance_cents": balance_cents,
            "hash": hashlib.sha256(raw.encode()).hexdigest()}


def parse_statement_csv(text: str, account_label: str = "",
                        account_last4: str = "") -> list[dict]:
    """Parse a CA bank/credit-card CSV export.

    Auto-detects the header row (skipping preamble lines) and columns:
    date / description (+1/+2, name+memo) / debit+credit or
    withdrawals+deposits or a signed amount / balance. Covers common
    RBC, TD, Scotiabank, BMO, CIBC, Tangerine/Simplii layouts.
    Sign convention out: positive = money in, negative = money out.
    """
    lines = [ln for ln in (text or "").splitlines() if ln.strip()]
    header_idx = None
    for i, line in enumerate(lines[:15]):
        low = line.lower()
        if "date" in low and any(k in low for k in (
                "description", "debit", "credit", "withdrawal", "deposit",
                "amount", "name", "transaction", "details")):
            header_idx = i
            break
    if header_idx is None:
        return []
    reader = csv.DictReader(io.StringIO("\n".join(lines[header_idx:])))
    if not reader.fieldnames:
        return []
    cols = {re.sub(r"\s+", " ", (f or "").strip().lower()): f
            for f in reader.fieldnames}

    def pick(*names):
        for name in names:
            if name in cols:
                return cols[name]
        return None

    date_col = pick("date", "transaction date", "posting date", "posted date",
                    "date posted", "trans date", "effective date")
    desc_cols = [c for c in (pick("description", "description 1", "details",
                                  "payee", "merchant", "name", "transaction"),
                             pick("description 2", "memo", "notes")) if c]
    debit_col = pick("debit", "debit amount", "withdrawals", "withdrawal",
                     "money out", "paid out")
    credit_col = pick("credit", "credit amount", "deposits", "deposit",
                      "money in", "paid in")
    amount_col = pick("amount", "transaction amount", "cad$", "cad", "value",
                      "amount (cad)")
    balance_col = pick("balance", "running balance", "account balance")
    type_col = pick("transaction type", "type")
    account_col = pick("account number", "account", "card number",
                       "first bank card", "account no")
    if not date_col or not desc_cols or not (amount_col or debit_col or credit_col):
        return []

    result = []
    for row in reader:
        if len(result) >= 5000:
            break
        parsed_date = _parse_date_any(row.get(date_col, ""))
        if parsed_date is None:
            continue
        if debit_col or credit_col:
            debit = abs(_cents_from_str(row.get(debit_col)) or 0) if debit_col else 0
            credit = abs(_cents_from_str(row.get(credit_col)) or 0) if credit_col else 0
            amount = credit - debit
        else:
            amount = _cents_from_str(row.get(amount_col))
            if amount is None:
                continue
            txn_type = str(row.get(type_col, "")).lower() if type_col else ""
            kind = txn_type.strip()
            if kind == "dr" or any(k in kind for k in ("debit", "purchase", "withdrawal")):
                amount = -abs(amount)
            elif kind == "cr" or any(k in kind for k in ("credit", "deposit", "refund")):
                amount = abs(amount)
        if amount == 0:
            continue
        description = " ".join(str(row.get(c, "") or "") for c in desc_cols)
        last4 = account_last4 or (_last4(row.get(account_col, ""))
                                  if account_col else "")
        balance = _cents_from_str(row.get(balance_col)) if balance_col else None
        result.append(_statement_line(
            account_label.strip(), last4, parsed_date.isoformat(),
            description, amount, balance))
    return result


_STATEMENT_SKIP = ("previous balance", "new balance", "total", "minimum payment",
                   "credit limit", "available credit", "balance forward",
                   "opening balance", "closing balance", "payment due")


_MONTH_NUM = {m: i + 1 for i, m in enumerate(
    ("JAN", "FEB", "MAR", "APR", "MAY", "JUN",
     "JUL", "AUG", "SEP", "OCT", "NOV", "DEC"))}
_TD_DATE_TOKEN = re.compile(
    r"\b(JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC)\s?(\d{1,2})\b")
_TD_PERIOD_RE = re.compile(
    r"\b(JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC)\s*(\d{1,2})/(\d{2})"
    r"\s*-\s*(JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC)\s*(\d{1,2})/(\d{2})")
_TD_SKIP_DESC = ("starting balance", "balance forward", "total",
                 "opening balance", "closing balance")
# Plain-text fallback sign hints (layout extraction is authoritative;
# these only run when column spacing was lost).
_TD_DEPOSIT_HINTS = ("deposit", "tfr-fr", "rebate", "refund", "interest",
                     "payroll", "salary", " pay", "e-transfer", "credit")
_TD_WITHDRAW_HINTS = ("send e-tfr", "tfr-to", " bpy", " msp", " fee",
                      " tax", " loan", "w/d", "pad ", "purchase",
                      "mortgage", "withdrawal", "payment")


def _td_period(text: str):
    """(start, end) dates from 'OCT 31/26 - NOV 30/26', or (None, None)."""
    m = _TD_PERIOD_RE.search(text or "")
    if not m:
        return None, None
    try:
        start = date(2000 + int(m.group(3)), _MONTH_NUM[m.group(1)],
                     int(m.group(2)))
        end = date(2000 + int(m.group(6)), _MONTH_NUM[m.group(4)],
                   int(m.group(5)))
    except ValueError:
        return None, None
    return start, end


def _td_txn_date(month: str, day: str, start, end):
    """Year for a bare 'NOV30' token, from the statement period.

    Handles Dec->Jan statements: pick the candidate year whose date
    falls inside (or closest to) the period."""
    mon, d = _MONTH_NUM[month], int(day)
    years = {end.year, start.year} if start and end else {date.today().year}
    best = None
    for y in years:
        try:
            cand = date(y, mon, d)
        except ValueError:
            continue
        if start and end:
            dist = 0 if start <= cand <= end else min(
                abs((cand - start).days), abs((cand - end).days))
        else:
            dist = abs((cand - date.today()).days)
        if best is None or dist < best[0]:
            best = (dist, cand)
    return best[1] if best else None


def _parse_td_deposit_statement(text, account_label, account_last4):
    """TD deposit (chequing/savings) statement.

    Real layout (calibrated 2026-12-26): columns
    Description | Withdrawals | Deposits | Date | Balance, dates as
    bare 'NOV30' tokens, balance printed only on some rows, period
    'OCT 31/26 - NOV 30/26' in the header. With layout-preserved
    text the amount's column decides the sign; with plain text the
    sign falls back to description hints corrected against the
    running-balance deltas. Balance is stored, never imported as
    the transaction amount."""
    if "withdrawals" not in text.lower() or "deposits" not in text.lower():
        return []
    if not _TD_DATE_TOKEN.search(text):
        return []
    start, end = _td_period(text)
    if not account_last4:  # 'Account No. 1234-5678901' -> last4 only
        m = re.search(r"\b\d{4}-\d{3}(\d{4})\b", text)
        if m:
            account_last4 = m.group(1)
    rows = []          # dicts with signed amount (layout) or hint sign
    deposits_col = None  # x position of 'Deposits' header, layout mode
    in_table = False
    for raw in text.splitlines():
        line = raw.rstrip()
        low = line.lower()
        if "description" in low and "withdrawals" in low and "deposits" in low:
            in_table = True
            deposits_col = line.lower().index("deposits")
            # plain text: header words are single-spaced, positions
            # meaningless -> column detection disabled
            if deposits_col < 40:
                deposits_col = None
            continue
        if not in_table:
            continue
        if re.match(r"\s*total\b", low) or "account/transaction type" in low:
            in_table = False
            continue
        dm = _TD_DATE_TOKEN.search(line)
        amounts = list(re.finditer(r"\(?-?" + _MONEY_CORE + r"\)?(?!\d)", line))
        if dm is None or not amounts:
            # continuation of a wrapped description
            cont = line.strip()
            if rows and cont and not any(k in cont.lower() for k in
                                         ("statement", "branch", "account",
                                          "page ", "total")):
                rows[-1]["description"] += " " + cont
            continue
        before = [a for a in amounts if a.end() <= dm.start()]
        after = [a for a in amounts if a.start() >= dm.end()]
        if not before:
            continue
        description = line[:before[0].start()].strip()
        if not description or any(
                description.lower().startswith(k) for k in _TD_SKIP_DESC):
            continue
        txn_date = _td_txn_date(dm.group(1), dm.group(2), start, end)
        if txn_date is None:
            continue
        amount = abs(_cents_from_str(before[-1].group(0)) or 0)
        if amount == 0:
            continue
        balance = _cents_from_str(after[0].group(0)) if after else None
        if deposits_col is not None:
            # amount right-aligned under Withdrawals ends well before
            # the Deposits header; under Deposits it ends past it
            signed = amount if before[-1].end() > deposits_col else -amount
            ambiguous = False
        else:
            dlow = " " + description.lower()
            if re.search(r"\b(payroll|salary|pay dep|canada ei|payment received|refund|tfr-fr)\b", dlow):
                signed, ambiguous = amount, False
            elif any(k in dlow for k in _TD_WITHDRAW_HINTS):
                signed, ambiguous = -amount, False
            elif any(k in dlow for k in _TD_DEPOSIT_HINTS):
                signed = amount
                ambiguous = "e-transfer" in dlow  # could be either way
            else:
                signed, ambiguous = -amount, True
        rows.append({"date": txn_date, "description": description,
                     "amount": signed, "balance": balance,
                     "ambiguous": ambiguous})
    if deposits_col is None and rows:
        _td_fix_signs_by_balance(rows, text)
    return [_statement_line(account_label.strip(), account_last4,
                            r["date"].isoformat(), r["description"],
                            r["amount"], r["balance"]) for r in rows]


def _td_fix_signs_by_balance(rows, text):
    """Plain-text mode: flip ambiguous signs so each segment between
    printed balances sums to the balance delta."""
    m = re.search(r"starting balance\s+[A-Z]{3}\s?\d{1,2}\s+(-?"
                  + _MONEY_CORE + r")", text, re.IGNORECASE)
    prev_balance = _cents_from_str(m.group(1)) if m else None
    seg_start = 0
    for i, row in enumerate(rows):
        if row["balance"] is None:
            continue
        if prev_balance is not None:
            seg = rows[seg_start:i + 1]
            delta = row["balance"] - prev_balance
            if sum(r["amount"] for r in seg) != delta:
                for r in seg:
                    if r["ambiguous"] and (
                            sum(x["amount"] for x in seg)
                            - 2 * r["amount"] == delta):
                        r["amount"] = -r["amount"]
                        break
        prev_balance = row["balance"]
        seg_start = i + 1


def parse_statement_pdf_text(text: str, account_label: str = "",
                             account_last4: str = "") -> list[dict]:
    """PDF bank statement -> statement lines.

    TD deposit statements get the column-aware parser above.
    Generic fallback: lines starting with a date (optionally two
    dates, credit-card style) and ending with an amount; unsigned
    amounts are money out unless CR or the description looks like
    income. A trailing second amount is the balance, never the
    transaction amount."""
    td = _parse_td_deposit_statement(text or "", account_label, account_last4)
    if td:
        return td
    result = []
    line_re = re.compile(
        r"^\s*" + _DATE_RE + r"(?:\s+" + _DATE_RE + r")?\s+(.+?)\s+"
        r"(\(?-?\$?" + _MONEY_CORE + r"\)?(?!\d)(?!\s*%)\s*(?:CR|DR)?)"
        r"(?:\s+(\(?-?\$?" + _MONEY_CORE + r"\)?(?!\d)(?!\s*%)))?\s*$",
        re.IGNORECASE)
    # bare 'Dec 20' dates (no year): year from any full date in text
    year_m = re.search(r"\b(20\d{2})\b", text or "")
    fallback_year = int(year_m.group(1)) if year_m else date.today().year
    bare_re = re.compile(
        r"^\s*(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.?"
        r"\s+(\d{1,2})(?:\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|"
        r"Nov|Dec)[a-z]*\.?\s+\d{1,2})?\s+(.+?)\s+"
        r"(\(?-?\$?" + _MONEY_CORE + r"\)?(?!\d)(?!\s*%)\s*(?:CR|DR)?)"
        r"(?:\s+(\(?-?\$?" + _MONEY_CORE + r"\)?(?!\d)(?!\s*%)))?\s*$",
        re.IGNORECASE)
    for raw_line in (text or "").splitlines():
        if len(result) >= 5000:
            break
        line = raw_line.strip()
        m = line_re.match(line)
        if m:
            parsed_date = _parse_date_any(m.group(1))
            description, amt_s, bal_s = m.group(3), m.group(4), m.group(5)
        else:
            m = bare_re.match(line)
            if not m:
                continue
            try:
                parsed_date = date(fallback_year,
                                   _MONTH_NUM[m.group(1).upper()[:3]],
                                   int(m.group(2)))
            except ValueError:
                continue
            description, amt_s, bal_s = m.group(3), m.group(4), m.group(5)
        description = description.strip()
        if parsed_date is None or any(k in description.lower()
                                      for k in _STATEMENT_SKIP):
            continue
        amount = _cents_from_str(amt_s)
        if amount is None or amount == 0:
            continue
        upper = amt_s.upper()
        if "CR" not in upper and "DR" not in upper and amount > 0:
            desc = description.lower()
            incoming = re.search(
                r"\b(refund|deposit|payroll|salary|rebate|cash\s?back|payment received|"
                r"payment\s*-?\s*thank you|tfr-fr|received|incoming|credit memo|canada ei)\b", desc)
            outgoing = re.search(r"\b(sent|send|outgoing|withdrawal|purchase|tfr-to)\b", desc)
            if not incoming or outgoing:
                amount = -amount
        balance = _cents_from_str(bal_s) if bal_s else None
        result.append(_statement_line(
            account_label.strip(), account_last4, parsed_date.isoformat(),
            description, amount, balance))
    return result

def import_statement_lines(conn, lines: list[dict]) -> tuple[int, int]:
    """Insert statement lines, dedup by hash. Returns (new, duplicates)."""
    inserted = duplicates = 0
    for line in lines:
        cur = conn.execute(
            "INSERT OR IGNORE INTO statement_lines(id,account_label,account_last4,"
            "date,description,amount_cents,balance_cents,hash,matched_record_id,"
            "status) VALUES(?,?,?,?,?,?,?,?,NULL,'unmatched')",
            (line["id"], line["account_label"], line["account_last4"],
             line["date"], line["description"], line["amount_cents"],
             line["balance_cents"], line["hash"]))
        if cur.rowcount:
            inserted += 1
        else:
            duplicates += 1
    return inserted, duplicates


def _income_category(description: str) -> str:
    low = description.lower()
    if re.search(r"\b(refunds?|rebate|cash\s?back|return credit|reversal)\b", low):
        return "退款返现"
    if re.search(r"\b(payroll|salary|wages?|pay dep(?:osit)?|paycheque)\b", low):
        return "工资"
    if re.search(r"\b(canada (?:ei|ccb|gst|gsthst|cpp|oas)|employment insurance|child benefit|government benefit|ei benefits?)\b", low):
        return "政府补贴"
    return "其他收入"


BOOKING_OPTIONS = {name: (kind, name) for kind, group in (
    ("收入", DEFAULT_CATEGORIES[13:19]), ("转账", DEFAULT_CATEGORIES[19:]),
    ("支出", DEFAULT_CATEGORIES[:13])) for name in group}


def _statement_booking(line):
    low = line["description"].lower()
    label = (line["account_label"] or "").lower()
    incoming = line["amount_cents"] > 0
    card = any(k in label for k in ("信用卡", "visa", "mastercard", "amex", "credit card"))
    if (re.search(r"\b(tfr[- ]to c/c|credit card payment|payment\s*-?\s*thank you)\b", low)
            or (incoming and card and re.search(r"\bpayment (?:received|from|thank)\b", low))):
        return "转账", "信用卡还款"
    if re.search(r"\b(tfr[- ](?:fr|to)|transfer between accounts|internal transfer|own account transfer)\b", low):
        return "转账", "账户互转"
    if incoming:
        return "收入", _income_category(low)
    return "支出", "其他"


def _booking_select(line):
    suggested = _statement_booking(line)
    options = "".join(
        f"<option value='{name}'{' selected' if pair == suggested else ''}>{pair[0]} · {name}</option>"
        for name, pair in BOOKING_OPTIONS.items())
    return f"<select name='booking' aria-label='确认收支和分类'>{options}</select>"


def create_record_from_statement_line(conn, line, booking="auto") -> str:
    """One-click: turn an unmatched statement line into a ledger record."""
    merchant = re.sub(r"^(pos|debit|purchase|visa|mastercard|interac|eft|pap)\b"
                      r"[\s\-:]*", "", line["description"], flags=re.IGNORECASE)
    merchant = merchant.replace("••••", "").strip(" -")[:60] or "银行流水"
    amount = line["amount_cents"]
    type_, category = _statement_booking(line) if booking == "auto" else BOOKING_OPTIONS[booking]
    rid = _insert_transaction(
        conn, _first_user_id(conn), type_, merchant, line["date"],
        abs(amount), category, "银行对账", line["account_last4"],
        note=f"对账导入：{line['account_label']}".strip("："))
    conn.execute(
        "UPDATE statement_lines SET matched_record_id=?,status='matched'"
        " WHERE id=?", (rid, line["id"]))
    return rid


# ---- web pages (admin session) ---------------------------------------
_CSS = """
*{box-sizing:border-box}body{margin:0;font-family:-apple-system,'PingFang SC',
'Microsoft YaHei',sans-serif;background:#0b0f1a;color:#e8ecf6;
background-image:radial-gradient(900px 500px at 15% -10%,#1d2b52 0,transparent 60%),
radial-gradient(800px 450px at 95% 0,#123a3a 0,transparent 55%)}
.wrap{max-width:1180px;margin:0 auto;padding:22px 16px 48px}
a{color:#7cc7ff;text-decoration:none}a:hover{text-decoration:underline}
nav{display:flex;flex-wrap:wrap;gap:8px;margin:14px 0 20px}
nav a{background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.12);
padding:7px 13px;border-radius:999px;font-size:14px;color:#dbe6ff}
.card{background:linear-gradient(160deg,rgba(255,255,255,.07),rgba(255,255,255,.03));
border:1px solid rgba(255,255,255,.1);border-radius:16px;padding:18px;
box-shadow:0 10px 30px rgba(0,0,0,.35)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:16px}
h1{font-size:26px;margin:4px 0}h2{font-size:17px;margin:0 0 12px}
.muted{color:#93a1bd;font-size:13px}.pos{color:#4ade80}.neg{color:#fb7185}
table{width:100%;border-collapse:collapse;font-size:14px}
td,th{padding:7px 6px;border-bottom:1px solid rgba(255,255,255,.07);text-align:left}
td.r,th.r{text-align:right}
input,select{background:#131a2c;border:1px solid rgba(255,255,255,.18);color:#e8ecf6;
border-radius:9px;padding:9px 11px;font-size:15px;width:100%}
label{display:block;font-size:13px;color:#aebad2;margin:12px 0 5px}
button{background:linear-gradient(135deg,#3b82f6,#06b6d4);color:#fff;border:0;
border-radius:10px;padding:10px 18px;font-size:15px;cursor:pointer;margin-top:16px}
button.small{padding:5px 12px;font-size:13px;margin:0}
.warn{background:rgba(251,191,36,.12);border:1px solid rgba(251,191,36,.45);
border-radius:12px;padding:13px 16px;margin:14px 0}
.ok{background:rgba(74,222,128,.1);border:1px solid rgba(74,222,128,.4);
border-radius:12px;padding:13px 16px;margin:14px 0}
.bar{height:9px;background:rgba(255,255,255,.09);border-radius:99px;overflow:hidden}
.bar>i{display:block;height:100%;border-radius:99px;
background:linear-gradient(90deg,#38bdf8,#818cf8)}
.bar>i.over{background:linear-gradient(90deg,#fb7185,#f59e0b)}
.badge{display:inline-block;padding:2px 9px;border-radius:99px;font-size:12px;
background:rgba(255,255,255,.09);color:#c7d3ec}
.badge.hot{background:rgba(251,113,133,.2);color:#fda4af}
@media(max-width:640px){.wrap{padding:14px 10px 36px}h1{font-size:21px}}
"""


def _page(title, body):
    return (f"<html lang='zh'><meta charset='utf-8'>"
            f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>{html.escape(title)} · 家庭账本</title><style>{_CSS}</style>"
            f"<body><div class='wrap'>{body}</div></body></html>")


def _nav(month=None):
    export = f"/export.xlsx?month={month}" if month else "/export.xlsx"
    return ("<nav><a href='/'>🏠 仪表盘</a>"
            f"<a href='{export}'>导出 Excel</a>"
            "<a href='/web/bills/upload'>🧾 账单 PDF 上传</a>"
            "<a href='/web/statements/upload'>🏦 银行流水上传</a>"
            "<a href='/web/reconcile'>🔍 银行对账</a>"
            "<a href='/web/budgets'>🎯 预算设置</a>"
            "<a href='/admin'>管理（配对码/设备）</a></nav>")


def _admin_or_redirect(request):
    try:
        require_admin(request)
        return None
    except HTTPException:
        return RedirectResponse("/login", status_code=303)


async def _read_upload(file: UploadFile) -> bytes:
    data = await file.read(15 * 1024 * 1024 + 1)
    if len(data) > 15 * 1024 * 1024:
        raise HTTPException(413, "文件超过 15 MB")
    if not data:
        raise HTTPException(422, "文件为空")
    return data


@app.get("/web/bills/upload", response_class=HTMLResponse)
def bills_upload_page(request: Request):
    redirect = _admin_or_redirect(request)
    if redirect:
        return redirect
    return _page("账单 PDF 上传", f"""
<h1>🧾 账单 PDF 上传</h1>{_nav()}
<div class='card'><p class='muted'>支持 TELUS（手机 / PureFibre / Home Security
合并账单）、EPCOR、ENMAX、ATCO、Direct Energy 等电子版 PDF。
上传后先预览解析结果，确认无误再入账；只保存账号尾号，完整账号会被去掉。</p>
<form method='post' action='/web/bills/upload' enctype='multipart/form-data'>
<label>账单 PDF 文件</label><input type='file' name='file' accept='application/pdf' required>
<label>供应商（可选，解析不出时用）</label><input name='provider_hint' placeholder='如 TELUS / EPCOR'>
<button>上传并解析</button></form></div>""")


@app.post("/web/bills/upload", response_class=HTMLResponse)
async def bills_upload(request: Request, file: UploadFile = File(...),
                       provider_hint: str = Form("")):
    require_admin(request)
    data = await _read_upload(file)
    try:
        parsed = parse_bill_text(extract_pdf_text(data), provider_hint)
    except ValueError as exc:
        return _page("解析失败", f"<h1>🧾 账单 PDF 上传</h1>{_nav()}"
                     f"<div class='warn'>{html.escape(str(exc))}</div>"
                     "<p><a href='/web/bills/upload'>重新上传</a></p>")
    conn = db()
    dedup = _utility_dedup_hash(parsed["provider"], parsed["period_start"],
                                 parsed["period_end"], parsed["amount_cents"])
    exists = conn.execute("SELECT id FROM utility_bills WHERE dedup_hash=?",
                          (dedup,)).fetchone()
    conn.close()
    breakdown = parsed["breakdown"] or {}
    breakdown_rows = "".join(
        f"<tr><td>{html.escape(str(k))}</td><td class='r'>"
        f"{_money(v) if isinstance(v, int) else html.escape(str(v))}</td></tr>"
        for k, v in breakdown.items())
    warn = ("<div class='warn'>⚠️ 这张账单（同供应商 + 同周期 + 同金额）"
            "已经入过账了，确认后不会重复记账。</div>" if exists else "")
    usage = "" if parsed["usage"] is None else f"{parsed['usage']:g}"
    tax = f"{parsed['tax_cents'] / 100:.2f}" if parsed.get("tax_cents") else ""
    return _page("账单预览", f"""
<h1>🧾 账单预览 — 请核对后确认</h1>{_nav()}{warn}
<div class='card'>
{f"<h2>明细拆分</h2><table>{breakdown_rows}</table>" if breakdown_rows else ""}
<form method='post' action='/web/bills/confirm'>
<input type='hidden' name='breakdown' value='{html.escape(json.dumps(breakdown, ensure_ascii=False), quote=True)}'>
<label>供应商</label><input name='provider' value='{html.escape(parsed["provider"], quote=True)}' required>
<label>类型</label><input name='utility_type' value='{html.escape(parsed["utility_type"], quote=True)}'>
<label>周期开始</label><input name='period_start' type='date' value='{parsed["period_start"]}'>
<label>周期结束</label><input name='period_end' type='date' value='{parsed["period_end"]}'>
<label>用量</label><input name='usage' value='{usage}' inputmode='decimal'>
<label>用量单位（kWh / GJ / m³ / GB）</label><input name='usage_unit' value='{html.escape(parsed["usage_unit"], quote=True)}'>
<label>应付金额（$）</label><input name='amount' value='{parsed["amount_cents"] / 100:.2f}' inputmode='decimal' required>
<label>GST/HST 税（$，含在应付金额内）</label><input name='tax' value='{tax}' inputmode='decimal'>
<label>账单日期（记账日期）</label><input name='bill_date' type='date' value='{parsed.get("bill_date", "")}'>
<label>到期日</label><input name='due_date' type='date' value='{parsed["due_date"]}'>
<label>账号尾号（只存尾号）</label><input name='account_last4' value='{parsed["account_last4"]}' maxlength='4'>
<button>确认入账（生成水电气网支出）</button></form></div>""")


@app.post("/web/bills/confirm", response_class=HTMLResponse)
def bills_confirm(request: Request, provider: str = Form(...),
                  utility_type: str = Form("其他"), period_start: str = Form(""),
                  period_end: str = Form(""), usage: str = Form(""),
                  usage_unit: str = Form(""), amount: str = Form(...),
                  due_date: str = Form(""), account_last4: str = Form(""),
                  breakdown: str = Form(""), bill_date: str = Form(""),
                  tax: str = Form("")):
    require_admin(request)
    provider = provider.strip()
    amount_cents = _cents_from_str(amount)
    if not provider or not amount_cents or amount_cents <= 0:
        return _page("入账失败", f"<h1>🧾 账单入账</h1>{_nav()}"
                     "<div class='warn'>供应商和应付金额必填且金额须大于 0。</div>"
                     "<p><a href='/web/bills/upload'>重新上传</a></p>")
    period_start, period_end, due_date = (period_start[:10], period_end[:10],
                                          due_date[:10])
    parsed_bill_date = _parse_date_any(bill_date)
    bill_date = parsed_bill_date.isoformat() if parsed_bill_date else ""
    tax_cents = _cents_from_str(tax) or 0
    if tax_cents < 0 or tax_cents > amount_cents:
        tax_cents = 0
    if tax_cents:  # keep tax visible in the stored breakdown too
        try:
            breakdown_obj = json.loads(breakdown) if breakdown else {}
        except ValueError:
            breakdown_obj = {}
        if isinstance(breakdown_obj, dict):
            breakdown_obj.setdefault("GST/HST 税", tax_cents)
            breakdown = json.dumps(breakdown_obj, ensure_ascii=False)
    dedup = _utility_dedup_hash(provider, period_start, period_end, amount_cents)
    conn = db()
    if conn.execute("SELECT id FROM utility_bills WHERE dedup_hash=?",
                    (dedup,)).fetchone():
        conn.close()
        return _page("已存在", f"<h1>🧾 账单入账</h1>{_nav()}"
                     "<div class='warn'>⚠️ 同供应商 + 同周期 + 同金额的账单"
                     "已经入过账，未重复记账。</div>"
                     "<p><a href='/'>回仪表盘</a></p>")
    try:
        usage_value = float(usage) if usage.strip() else None
    except ValueError:
        usage_value = None
    bill_id = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO utility_bills(id,provider,utility_type,period_start,"
        "period_end,usage,usage_unit,amount_cents,due_date,account_last4,"
        "breakdown,deleted,updated_at,dedup_hash) VALUES(?,?,?,?,?,?,?,?,?,?,?,0,?,?)",
        (bill_id, provider, utility_type.strip() or "其他", period_start,
         period_end, usage_value, usage_unit.strip(), amount_cents, due_date,
         _last4(account_last4), _strip_long_digits(breakdown), now_iso(), dedup))
    # Transaction date = bill date when known (TELUS), else due/period.
    txn_date = bill_date or due_date or period_end or date.today().isoformat()
    note_bits = [b for b in (f"{period_start} ~ {period_end}"
                             if period_start or period_end else "",
                             f"{usage_value:g} {usage_unit}".strip()
                             if usage_value is not None else "",
                             f"含 GST/HST 税 {_money(tax_cents)}"
                             if tax_cents else "") if b]
    _insert_transaction(conn, _first_user_id(conn), "支出", provider, txn_date,
                        amount_cents, "水电气网", "账单PDF",
                        _last4(account_last4), "；".join(note_bits),
                        tax_cents=tax_cents)
    audit(conn, None, "bill_import", f"{provider} {amount_cents}")
    conn.commit()
    conn.close()
    return _page("入账成功", f"<h1>🧾 账单入账</h1>{_nav()}"
                 f"<div class='ok'>✅ {html.escape(provider)} {_money(amount_cents)} "
                 "已入账（分类：水电气网），到期日会显示在仪表盘固定账单区。</div>"
                 "<p><a href='/'>回仪表盘</a> · "
                 "<a href='/web/bills/upload'>再传一张</a></p>")


@app.get("/web/statements/upload", response_class=HTMLResponse)
def statements_upload_page(request: Request):
    redirect = _admin_or_redirect(request)
    if redirect:
        return redirect
    return _page("银行流水上传", f"""
<h1>🏦 银行流水上传</h1>{_nav()}
<div class='card'><p class='muted'>推荐上传银行导出的 CSV（自动识别
RBC / TD / Scotiabank / BMO / CIBC / Tangerine 等常见格式的日期、描述、
借贷/金额、余额列）；PDF 对账单支持 TD 支票/储蓄账户版式，其他银行尽力解析。描述里的长数字串（卡号/账号）
会被去掉，只保存你填的账号尾号。重复导入会自动去重，导入后自动与账本对账。</p>
<form method='post' action='/web/statements/upload' enctype='multipart/form-data'>
<label>CSV 或 PDF 文件</label><input type='file' name='file' accept='.csv,.pdf,text/csv,application/pdf' required>
<label>账户名称</label><input name='account_label' placeholder='如 TD 支票账户 / RBC 信用卡' required>
<label>账号尾号（只填后 4 位）</label><input name='account_last4' maxlength='4' inputmode='numeric'>
<button>上传并对账</button></form></div>""")


@app.post("/web/statements/upload", response_class=HTMLResponse)
async def statements_upload(request: Request, file: UploadFile = File(...),
                            account_label: str = Form(...),
                            account_last4: str = Form("")):
    require_admin(request)
    data = await _read_upload(file)
    label, last4 = account_label.strip(), _last4(account_last4)
    try:
        if data[:4] == b"%PDF" or (file.filename or "").lower().endswith(".pdf"):
            # layout text keeps withdrawal/deposit columns apart (TD);
            # fall back to plain text if that yields nothing
            lines = parse_statement_pdf_text(
                extract_pdf_text(data, layout=True), label, last4)
            if not lines:
                lines = parse_statement_pdf_text(
                    extract_pdf_text(data), label, last4)
        else:
            text = data.decode("utf-8-sig", errors="replace")
            lines = parse_statement_csv(text, label, last4)
    except ValueError as exc:
        return _page("解析失败", f"<h1>🏦 银行流水上传</h1>{_nav()}"
                     f"<div class='warn'>{html.escape(str(exc))}</div>"
                     "<p><a href='/web/statements/upload'>重新上传</a></p>")
    if not lines:
        return _page("解析失败", f"<h1>🏦 银行流水上传</h1>{_nav()}"
                     "<div class='warn'>没能从文件里识别出流水行。CSV 请确认包含"
                     "日期/描述/金额列；PDF 目前支持 TD 支票/储蓄账户对账单，其他银行请改用导出的 CSV。</div>"
                     "<p><a href='/web/statements/upload'>重新上传</a></p>")
    conn = db()
    inserted, duplicates = import_statement_lines(conn, lines)
    matched = match_statement_lines(conn)
    audit(conn, None, "statement_import",
          f"{label} new={inserted} dup={duplicates} matched={matched}")
    conn.commit()
    summary = reconciliation_summary(conn)
    conn.close()
    return _page("导入完成", f"<h1>🏦 银行流水导入</h1>{_nav()}"
                 f"<div class='ok'>✅ 新增 {inserted} 行，重复跳过 {duplicates} 行，"
                 f"本次自动对上 {matched} 行。累计未对上 "
                 f"{summary['unmatched']['count']} 行。</div>"
                 "<p><a href='/web/reconcile'>查看对账结果</a> · "
                 "<a href='/'>回仪表盘</a></p>")


@app.get("/web/reconcile", response_class=HTMLResponse)
def reconcile_page(request: Request):
    redirect = _admin_or_redirect(request)
    if redirect:
        return redirect
    conn = db()
    match_statement_lines(conn)
    conn.commit()
    summary = reconciliation_summary(conn)
    unmatched = conn.execute(
        "SELECT * FROM statement_lines WHERE status='unmatched'"
        " ORDER BY date DESC LIMIT 200").fetchall()
    matched = conn.execute(
        "SELECT s.*, t.merchant AS txn_merchant, t.is_private AS txn_private"
        " FROM statement_lines s LEFT JOIN transactions t"
        " ON t.id=s.matched_record_id WHERE s.status='matched'"
        " ORDER BY s.date DESC LIMIT 50").fetchall()
    ledger_only = conn.execute(
        "SELECT * FROM transactions WHERE deleted=0 AND id NOT IN"
        " (SELECT matched_record_id FROM statement_lines"
        "  WHERE matched_record_id IS NOT NULL)"
        " ORDER BY date DESC LIMIT 20").fetchall()
    conn.close()

    def summary_card(title, part, cls=""):
        return (f"<div class='card'><h2>{title}</h2>"
                f"<div style='font-size:28px' class='{cls}'>{part['count']} 笔</div>"
                f"<div class='muted'>合计 {_money(part['abs_amount_cents'])}</div></div>")

    unmatched_rows = "".join(
        f"<tr><td>{html.escape(r['date'])}</td>"
        f"<td>{html.escape(r['description'])}"
        f"<div class='muted'>{html.escape(r['account_label'])}"
        f"{' ••' + r['account_last4'] if r['account_last4'] else ''}</div></td>"
        f"<td class='r {'pos' if r['amount_cents'] > 0 else 'neg'}'>"
        f"{_money(r['amount_cents'])}</td>"
        f"<td><form method='post' action='/web/reconcile/create/{r['id']}'>"
        f"{_booking_select(r)}<button class='small'>确认记账</button></form></td></tr>"
        for r in unmatched)
    matched_rows = "".join(
        f"<tr><td>{html.escape(r['date'])}</td>"
        f"<td>{html.escape(r['description'])}</td>"
        f"<td>{'私密支出' if r['txn_private'] else html.escape(r['txn_merchant'] or '')}</td>"
        f"<td class='r'>{_money(r['amount_cents'])}</td></tr>" for r in matched)
    ledger_rows = "".join(
        f"<tr><td>{html.escape(r['date'][:10])}</td>"
        f"<td>{'私密支出' if r['is_private'] else html.escape(r['merchant'])}</td>"
        f"<td>{html.escape(r['type'])}</td>"
        f"<td class='r'>{_money(r['total_cents'])}</td></tr>"
        for r in ledger_only)
    return _page("银行对账", f"""
<h1>🔍 银行对账</h1>{_nav()}
<div class='grid'>{summary_card('✅ 已对上', summary['matched'], 'pos')}
{summary_card('❓ 银行有、账本没有', summary['unmatched'], 'neg')}
{summary_card('📒 账本有、银行没有', summary['ledger_only'])}</div>
<p class='muted'>自动匹配规则：金额相等（分收入/支出）+ 日期相差 3 天内 +
商家名称相近。请核对建议的收支方向和分类再确认。账户互转和还信用卡不计收入，普通存款默认归入其他收入。</p>
<div class='card' style='margin-top:16px'><h2>未对上的银行流水</h2>
<table><tr><th>日期</th><th>描述</th><th class='r'>金额</th><th></th></tr>
{unmatched_rows or "<tr><td colspan=4 class='muted'>全部对上了 🎉</td></tr>"}</table></div>
<div class='grid' style='margin-top:16px'>
<div class='card'><h2>最近已对上</h2><table>
<tr><th>日期</th><th>银行描述</th><th>账本商家</th><th class='r'>金额</th></tr>
{matched_rows or "<tr><td colspan=4 class='muted'>暂无</td></tr>"}</table></div>
<div class='card'><h2>账本有、银行没有（最近 20 笔）</h2><table>
<tr><th>日期</th><th>商家</th><th>类型</th><th class='r'>金额</th></tr>
{ledger_rows or "<tr><td colspan=4 class='muted'>暂无</td></tr>"}</table></div></div>""")


@app.post("/web/reconcile/create/{line_id}")
def reconcile_create(line_id: str, request: Request, booking: str = Form("auto")):
    require_admin(request)
    if booking != "auto" and booking not in BOOKING_OPTIONS:
        raise HTTPException(422, "unknown booking category")
    conn = db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        line = conn.execute("SELECT * FROM statement_lines WHERE id=?", (line_id,)).fetchone()
        if line is None:
            raise HTTPException(404, "statement line not found")
        if line["status"] == "unmatched":
            create_record_from_statement_line(conn, line, booking)
            audit(conn, None, "reconcile_create", line_id)
            conn.commit()
    finally:
        conn.close()
    return RedirectResponse("/web/reconcile", status_code=303)


def _allocate_expense(totals, row):
    """Assign confirmed lines once. Tax and unclassified amounts stay with the receipt."""
    key = "私密支出" if row["is_private"] else row["category"]
    rest = row["total_cents"]
    split = {}
    if not row["is_private"]:
        for item in json.loads(row["payload_json"]).get("items") or []:
            category = item.get("category")
            if category not in DEFAULT_CATEGORIES[:13]:
                continue
            amount = int(item.get("amountCents", 0))
            if amount <= 0:
                continue
            if amount > rest:
                split.clear()
                rest = row["total_cents"]
                break
            split[category] = split.get(category, 0) + amount
            rest -= amount
    if rest:
        split[key] = split.get(key, 0) + rest
    for category, amount in split.items():
        totals[category] = totals.get(category, 0) + amount



@app.get("/web/budgets", response_class=HTMLResponse)
def budgets_page(request: Request):
    redirect = _admin_or_redirect(request)
    if redirect:
        return redirect
    month = datetime.now().strftime("%Y-%m")
    conn = db()
    budgets = {r["category"]: r["amount_cents"] for r in conn.execute(
        "SELECT * FROM budgets")}
    spent = {}
    for r in conn.execute(
            "SELECT category,is_private,total_cents,payload_json FROM transactions"
            " WHERE deleted=0 AND type='支出' AND substr(date,1,7)=?", (month,)):
        _allocate_expense(spent, r)
    conn.close()
    categories = sorted(set(DEFAULT_CATEGORIES[:13]) | set(budgets))
    options = "".join(f"<option>{html.escape(c)}</option>" for c in categories)
    rows = ""
    for category in categories:
        budget = budgets.get(category, 0)
        used = spent.get(category, 0)
        pct = min(100, used * 100 // budget) if budget else 0
        rows += (f"<tr><td>{html.escape(category)}</td>"
                 f"<td class='r'>{_money(used)}</td>"
                 f"<td class='r'>{_money(budget) if budget else '—'}</td>"
                 f"<td style='width:34%'><div class='bar'>"
                 f"<i class='{'over' if budget and used > budget else ''}'"
                 f" style='width:{pct}%'></i></div></td></tr>")
    return _page("预算设置", f"""
<h1>🎯 预算设置</h1>{_nav()}
<div class='grid'><div class='card'><h2>设置月预算</h2>
<form method='post' action='/web/budgets'>
<label>分类</label><select name='category'>{options}</select>
<label>每月预算（$，填 0 取消该分类预算）</label>
<input name='amount' inputmode='decimal' placeholder='如 600' required>
<button>保存预算</button></form>
<p class='muted'>预算会同步到手机 App（Phase 2 同步），仪表盘显示本月进度。</p></div>
<div class='card'><h2>本月（{month}）执行情况</h2>
<table><tr><th>分类</th><th class='r'>已花</th><th class='r'>预算</th><th>进度</th></tr>
{rows}</table></div></div>""")


@app.post("/web/budgets")
def budgets_save(request: Request, category: str = Form(...),
                 amount: str = Form(""), amount_cents: str = Form("")):
    require_admin(request)
    category = category.strip()
    cents = (int(amount_cents) if amount_cents.strip().lstrip("-").isdigit()
             else (_cents_from_str(amount) or 0))
    conn = db()
    if cents <= 0:
        conn.execute("DELETE FROM budgets WHERE category=?", (category,))
    else:
        conn.execute(
            "INSERT INTO budgets(category,amount_cents,updated_at) VALUES(?,?,?)"
            " ON CONFLICT(category) DO UPDATE SET"
            " amount_cents=excluded.amount_cents,updated_at=excluded.updated_at",
            (category, cents, now_iso()))
    conn.execute("UPDATE categories SET monthly_budget_cents=? WHERE name=?",
                 (cents or None, category))
    audit(conn, None, "budget_set", f"{category} {cents}")
    conn.commit()
    conn.close()
    return RedirectResponse("/web/budgets", status_code=303)


# ---- dashboard --------------------------------------------------------
_PALETTE = ["#38bdf8", "#818cf8", "#f472b6", "#fbbf24", "#4ade80", "#fb7185",
            "#22d3ee", "#a78bfa", "#f97316", "#34d399", "#e879f9", "#94a3b8"]


def _month_shift(month: str, delta: int) -> str:
    year, mon = int(month[:4]), int(month[5:7])
    total = year * 12 + (mon - 1) + delta
    return f"{total // 12:04d}-{total % 12 + 1:02d}"


def _delta_chip(current, previous, invert=False, suffix=""):
    if not previous:
        return "<span class='muted'>上月无数据</span>"
    diff = current - previous
    pct = diff * 100 / abs(previous)
    good = diff <= 0 if invert else diff >= 0
    arrow = "▲" if diff > 0 else ("▼" if diff < 0 else "—")
    cls = "pos" if good else "neg"
    return (f"<span class='{cls}'>{arrow} {abs(pct):.0f}%{suffix}</span>"
            f" <span class='muted'>vs 上月 {_money(previous)}</span>")


def _donut_svg(by_cat: dict, total: int) -> str:
    if not total:
        return "<p class='muted'>本月暂无支出</p>"
    radius, circumference = 64, 2 * 3.14159265 * 64
    offset, segments = 0.0, ""
    for i, (name, value) in enumerate(
            sorted(by_cat.items(), key=lambda kv: -kv[1])):
        frac = value / total
        dash = max(frac * circumference - 2, 0.5)
        segments += (
            f"<circle cx='80' cy='80' r='{radius}' fill='none'"
            f" stroke='{_PALETTE[i % len(_PALETTE)]}' stroke-width='22'"
            f" stroke-dasharray='{dash:.1f} {circumference - dash:.1f}'"
            f" stroke-dashoffset='{-offset * circumference:.1f}'>"
            f"<title>{html.escape(name)} {_money(value)}</title></circle>")
        offset += frac
    return (f"<svg viewBox='0 0 160 160' width='160' height='160'"
            f" style='transform:rotate(-90deg)'>{segments}</svg>"
            f"<div style='margin-top:-104px;text-align:center;height:64px'>"
            f"<div class='muted'>本月支出</div>"
            f"<div style='font-size:19px;font-weight:700'>{_money(total)}</div></div>")


def _daily_svg(daily: dict, month: str) -> str:
    import calendar as _cal
    days = _cal.monthrange(int(month[:4]), int(month[5:7]))[1]
    peak = max(daily.values(), default=0) or 1
    width, height, slot = 720, 170, 720 / days
    bars = ""
    for day in range(1, days + 1):
        value = daily.get(day, 0)
        bar_h = value / peak * 128
        x = (day - 1) * slot + 2
        bars += (f"<rect x='{x:.1f}' y='{140 - bar_h:.1f}'"
                 f" width='{max(slot - 4, 2):.1f}' height='{bar_h:.1f}' rx='2'"
                 f" fill='url(#dg)'><title>{month}-{day:02d} {_money(value)}"
                 f"</title></rect>")
        if day == 1 or day % 5 == 0 or day == days:
            bars += (f"<text x='{x + slot / 2:.1f}' y='158' fill='#93a1bd'"
                     f" font-size='11' text-anchor='middle'>{day}</text>")
    return (f"<svg viewBox='0 0 {width} {height}' width='100%'>"
            "<defs><linearGradient id='dg' x1='0' y1='0' x2='0' y2='1'>"
            "<stop offset='0' stop-color='#38bdf8'/>"
            "<stop offset='1' stop-color='#818cf8'/></linearGradient></defs>"
            f"<line x1='0' y1='140' x2='{width}' y2='140'"
            f" stroke='rgba(255,255,255,.15)'/>{bars}</svg>")


def _trend_svg(months: list, income: dict, expense: dict) -> str:
    peak = max([income.get(m, 0) for m in months]
               + [expense.get(m, 0) for m in months]
               + [abs(income.get(m, 0) - expense.get(m, 0)) for m in months]
               + [1])
    width, height, slot = 720, 230, 720 / 12
    base, scale = 185, 150 / peak
    parts, points = "", []
    for i, m in enumerate(months):
        inc, exp = income.get(m, 0), expense.get(m, 0)
        x = i * slot + slot / 2
        for value, dx, color in ((inc, -13, "#4ade80"), (exp, 2, "#fb7185")):
            bar_h = value * scale
            parts += (f"<rect x='{x + dx:.1f}' y='{base - bar_h:.1f}' width='11'"
                      f" height='{bar_h:.1f}' rx='2' fill='{color}'>"
                      f"<title>{m} {'收入' if color == '#4ade80' else '支出'}"
                      f" {_money(value)}</title></rect>")
        bal_y = base - (inc - exp) * scale
        points.append(f"{x:.1f},{bal_y:.1f}")
        parts += (f"<circle cx='{x:.1f}' cy='{bal_y:.1f}' r='3.5' fill='#22d3ee'>"
                  f"<title>{m} 结余 {_money(inc - exp)}</title></circle>"
                  f"<text x='{x:.1f}' y='208' fill='#93a1bd' font-size='11'"
                  f" text-anchor='middle'>{int(m[5:7])}月</text>")
    line = (f"<polyline points='{' '.join(points)}' fill='none' stroke='#22d3ee'"
            " stroke-width='2.5' stroke-linejoin='round'/>")
    return (f"<svg viewBox='0 0 {width} {height}' width='100%'>"
            f"<line x1='0' y1='{base}' x2='{width}' y2='{base}'"
            f" stroke='rgba(255,255,255,.15)'/>{parts}{line}</svg>"
            "<div class='muted'><span class='pos'>■</span> 收入 "
            "<span class='neg'>■</span> 支出 "
            "<span style='color:#22d3ee'>—</span> 结余</div>")


def _render_dashboard(conn, month: str) -> str:
    match_statement_lines(conn)
    conn.commit()
    prev_month = _month_shift(month, -1)

    def totals(m):
        row = conn.execute(
            "SELECT SUM(CASE WHEN type='收入' THEN total_cents ELSE 0 END) inc,"
            " SUM(CASE WHEN type='支出' THEN total_cents ELSE 0 END) exp"
            " FROM transactions WHERE deleted=0 AND substr(date,1,7)=?",
            (m,)).fetchone()
        return row["inc"] or 0, row["exp"] or 0

    income, expense = totals(month)
    prev_income, prev_expense = totals(prev_month)
    balance, prev_balance = income - expense, prev_income - prev_expense
    rate = balance * 100 / income if income else 0
    prev_rate = prev_balance * 100 / prev_income if prev_income else 0

    by_cat: dict[str, int] = {}
    daily: dict[int, int] = {}
    for r in conn.execute(
            "SELECT category,is_private,date,total_cents,payload_json FROM transactions"
            " WHERE deleted=0 AND type='支出' AND substr(date,1,7)=?", (month,)):
        _allocate_expense(by_cat, r)
        try:
            day = int(r["date"][8:10])
            daily[day] = daily.get(day, 0) + r["total_cents"]
        except (ValueError, IndexError):
            pass
    cat_sorted = sorted(by_cat.items(), key=lambda kv: -kv[1])
    cat_bars = "".join(
        f"<div style='margin:9px 0'><div style='display:flex;"
        f"justify-content:space-between;font-size:14px'>"
        f"<span><span style='color:{_PALETTE[i % len(_PALETTE)]}'>●</span> "
        f"{html.escape(name)}</span><span>{_money(value)}"
        f" <span class='muted'>{value * 100 // expense if expense else 0}%</span>"
        f"</span></div><div class='bar'><i style='width:"
        f"{value * 100 // (cat_sorted[0][1] if cat_sorted else 1)}%'></i>"
        f"</div></div>"
        for i, (name, value) in enumerate(cat_sorted))

    months12 = [_month_shift(month, -11 + i) for i in range(12)]
    trend_inc, trend_exp = {}, {}
    for r in conn.execute(
            "SELECT substr(date,1,7) m,"
            " SUM(CASE WHEN type='收入' THEN total_cents ELSE 0 END) inc,"
            " SUM(CASE WHEN type='支出' THEN total_cents ELSE 0 END) exp"
            " FROM transactions WHERE deleted=0 AND substr(date,1,7) BETWEEN ? AND ?"
            " GROUP BY m", (months12[0], months12[-1])):
        trend_inc[r["m"]], trend_exp[r["m"]] = r["inc"] or 0, r["exp"] or 0

    budgets = {r["category"]: r["amount_cents"] for r in conn.execute(
        "SELECT * FROM budgets WHERE amount_cents>0")}
    if budgets:
        budget_html = ""
        for category, budget in sorted(budgets.items()):
            used = by_cat.get(category, 0)
            pct = used * 100 // budget
            budget_html += (
                f"<div style='margin:10px 0'><div style='display:flex;"
                f"justify-content:space-between;font-size:14px'>"
                f"<span>{html.escape(category)}</span>"
                f"<span class='{'neg' if used > budget else ''}'>"
                f"{_money(used)} / {_money(budget)}（{pct}%）</span></div>"
                f"<div class='bar'><i class='{'over' if used > budget else ''}'"
                f" style='width:{min(pct, 100)}%'></i></div></div>")
    else:
        budget_html = ("<p class='muted'>还没设置预算。"
                       "<a href='/web/budgets'>去设置 →</a></p>")

    today = date.today().isoformat()
    upcoming = conn.execute(
        "SELECT * FROM utility_bills WHERE deleted=0 AND due_date>=?"
        " ORDER BY due_date LIMIT 6", (today,)).fetchall()
    bills_html = "".join(
        f"<tr><td>{html.escape(r['provider'])}"
        f"<div class='muted'>{html.escape(r['utility_type'])}"
        f"{' ••' + r['account_last4'] if r['account_last4'] else ''}</div></td>"
        f"<td>{html.escape(r['due_date'])} 到期</td>"
        f"<td class='r'>{_money(r['amount_cents'])}</td></tr>" for r in upcoming)
    if not bills_html:
        bills_html = ("<tr><td class='muted'>暂无即将到期的账单，"
                      "<a href='/web/bills/upload'>上传账单 PDF →</a></td></tr>")
    usage_groups: dict[str, list] = {}
    for r in conn.execute(
            "SELECT provider,usage,usage_unit,period_end FROM utility_bills"
            " WHERE deleted=0 AND usage IS NOT NULL"
            " ORDER BY period_end DESC LIMIT 24"):
        usage_groups.setdefault(
            f"{r['provider']}（{r['usage_unit']}）", []).append(r)
    usage_html = ""
    for label, rows_g in list(usage_groups.items())[:3]:
        rows_g = list(reversed(rows_g[:6]))
        peak = max(r["usage"] for r in rows_g) or 1
        bars = "".join(
            f"<div title='{html.escape(r['period_end'])} {r['usage']:g}'"
            f" style='flex:1;background:linear-gradient(180deg,#22d3ee,#3b82f6);"
            f"border-radius:3px 3px 0 0;height:{max(r['usage'] / peak * 44, 3):.0f}px'>"
            f"</div>" for r in rows_g)
        usage_html += (f"<div class='muted' style='margin-top:10px'>"
                       f"{html.escape(label)} 用量趋势（最近 {len(rows_g)} 期，"
                       f"最新 {rows_g[-1]['usage']:g}）</div>"
                       f"<div style='display:flex;gap:4px;align-items:flex-end;"
                       f"height:46px'>{bars}</div>")

    subs = compute_subscriptions(conn)
    subs_html = "".join(
        f"<tr><td>{html.escape(s['merchant'])}</td>"
        f"<td class='r'>{_money(s['amount_cents'])}/月</td>"
        f"<td class='muted'>已扣 {s['count']} 次 · 上次 {s['last_date']}</td></tr>"
        for s in subs) or ("<tr><td class='muted'>暂未识别到月付订阅"
                           "（同商家相似金额满 3 次后自动出现）</td></tr>")

    top = conn.execute(
        "SELECT merchant,SUM(total_cents) s,COUNT(*) c FROM transactions"
        " WHERE deleted=0 AND type='支出' AND is_private=0"
        " AND substr(date,1,7)=? GROUP BY merchant ORDER BY s DESC LIMIT 6",
        (month,)).fetchall()
    top_html = "".join(
        f"<tr><td>{html.escape(r['merchant'])}</td>"
        f"<td class='muted'>{r['c']} 笔</td>"
        f"<td class='r'>{_money(r['s'])}</td></tr>" for r in top) \
        or "<tr><td class='muted'>本月暂无</td></tr>"

    recent = conn.execute(
        "SELECT t.*,u.name AS owner_name FROM transactions t"
        " JOIN users u ON u.id=t.user_id WHERE t.deleted=0"
        " ORDER BY t.date DESC LIMIT 10").fetchall()
    recent_html = ""
    for r in recent:
        merchant = "私密支出" if r["is_private"] else r["merchant"]
        category = "私密" if r["is_private"] else r["category"]
        suspect = " <span class='badge hot'>疑似重复</span>" \
            if r["duplicate_suspect"] else ""
        cls = "pos" if r["type"] == "收入" else ("neg" if r["type"] == "支出" else "")
        recent_html += (
            f"<tr><td class='muted'>{html.escape(r['date'][:10])}</td>"
            f"<td>{html.escape(merchant)}{suspect}"
            f"<div class='muted'>{html.escape(category)} · "
            f"{html.escape(r['owner_name'])}</div></td>"
            f"<td class='r {cls}'>{'+' if r['type'] == '收入' else ''}"
            f"{_money(r['total_cents'])}</td></tr>")
    if not recent_html:
        recent_html = "<tr><td class='muted'>暂无记录</td></tr>"

    shopping = conn.execute(
        "SELECT * FROM shopping_items WHERE deleted=0"
        " ORDER BY checked,name LIMIT 30").fetchall()
    shopping_html = "".join(
        f"<tr><td>{'✅' if r['checked'] else '⬜'} "
        f"<span style='{'text-decoration:line-through;color:#93a1bd' if r['checked'] else ''}'>"
        f"{html.escape(r['name'])}</span></td></tr>" for r in shopping) \
        or "<tr><td class='muted'>购物清单是空的（手机 App 里添加后同步过来）</td></tr>"

    consumables = conn.execute(
        "SELECT * FROM consumables WHERE deleted=0"
        " ORDER BY expected_runout,name LIMIT 30").fetchall()
    consumables_html = ""
    for r in consumables:
        runout = _parse_date_any(r["expected_runout"])
        if runout:
            left = (runout - date.today()).days
            badge = (f"<span class='badge hot'>已用完 {-left} 天</span>" if left < 0
                     else f"<span class='badge{' hot' if left <= 7 else ''}'>"
                          f"约剩 {left} 天</span>")
        else:
            badge = "<span class='badge'>未估算</span>"
        consumables_html += (
            f"<tr><td>{html.escape(r['name'])}"
            f"<div class='muted'>上次购买 {html.escape(r['last_purchase_date'] or '—')}"
            f" · 周期 {r['cycle_days']} 天</div></td>"
            f"<td class='r'>{badge}</td></tr>")
    if not consumables_html:
        consumables_html = ("<tr><td class='muted'>暂无消耗品记录"
                            "（如洗衣液、猫砂、滤芯）</td></tr>")

    summary = reconciliation_summary(conn)
    recon_html = (
        f"✅ 已对上 <b>{summary['matched']['count']}</b> 笔 · "
        f"❓ 未对上 <b class='{'neg' if summary['unmatched']['count'] else ''}'>"
        f"{summary['unmatched']['count']}</b> 笔"
        f"（{_money(summary['unmatched']['abs_amount_cents'])}） · "
        f"📒 账本独有 {summary['ledger_only']['count']} 笔 "
        f"<a href='/web/reconcile'>去对账 →</a>")

    def kpi(title, value, chip, color):
        return (f"<div class='card'><div class='muted'>{title}</div>"
                f"<div style='font-size:29px;font-weight:800;color:{color};"
                f"margin:5px 0'>{value}</div><div style='font-size:13px'>{chip}</div></div>")

    rate_chip = (f"<span class='{'pos' if rate >= prev_rate else 'neg'}'>"
                 f"{'▲' if rate >= prev_rate else '▼'} "
                 f"{abs(rate - prev_rate):.0f} 个百分点</span>"
                 f" <span class='muted'>vs 上月 {prev_rate:.0f}%</span>"
                 if prev_income else "<span class='muted'>上月无收入数据</span>")
    return _page(f"家庭账本 {month}", f"""
<h1>🏠 家庭账本 · {month}</h1>
<div class='muted'><a href='/?month={prev_month}'>← 上月</a> ·
<a href='/?month={datetime.now().strftime("%Y-%m")}'>本月</a> ·
<a href='/?month={_month_shift(month, 1)}'>下月 →</a></div>
{_nav(month)}
<div class='grid' style='grid-template-columns:repeat(auto-fit,minmax(220px,1fr))'>
{kpi('本月收入', _money(income), _delta_chip(income, prev_income), '#4ade80')}
{kpi('本月支出', _money(expense), _delta_chip(expense, prev_expense, invert=True), '#fb7185')}
{kpi('本月结余', _money(balance), _delta_chip(balance, prev_balance), '#22d3ee')}
{kpi('储蓄率', f'{rate:.0f}%', rate_chip, '#a78bfa')}
</div>
<div class='grid' style='margin-top:16px'>
<div class='card'><h2>🍩 分类支出</h2>
<div style='display:flex;gap:18px;flex-wrap:wrap;align-items:flex-start'>
<div style='width:160px'>{_donut_svg(by_cat, expense)}</div>
<div style='flex:1;min-width:210px'>{cat_bars or "<p class='muted'>本月暂无支出</p>"}</div>
</div></div>
<div class='card'><h2>🎯 预算进度 <a href='/web/budgets' style='font-size:13px'>设置 →</a></h2>
{budget_html}</div></div>
<div class='card' style='margin-top:16px'><h2>📈 近 12 个月趋势</h2>
{_trend_svg(months12, trend_inc, trend_exp)}</div>
<div class='card' style='margin-top:16px'><h2>📅 每日支出（{month}）</h2>
{_daily_svg(daily, month)}</div>
<div class='grid' style='margin-top:16px'>
<div class='card'><h2>🧾 固定账单 · 即将到期</h2><table>{bills_html}</table>
{usage_html}</div>
<div class='card'><h2>🔁 疑似订阅（自动识别）</h2><table>{subs_html}</table></div></div>
<div class='grid' style='margin-top:16px'>
<div class='card'><h2>🏆 本月商家 Top</h2><table>{top_html}</table></div>
<div class='card'><h2>🕘 最近流水</h2><table>{recent_html}</table></div></div>
<div class='grid' style='margin-top:16px'>
<div class='card'><h2>🛒 购物清单</h2><table>{shopping_html}</table></div>
<div class='card'><h2>🧴 消耗品 · 预计用完</h2><table>{consumables_html}</table></div></div>
<div class='card' style='margin-top:16px'><h2>🔍 银行对账状态</h2>
<div>{recon_html}</div></div>
<p class='muted' style='margin-top:18px'>私密记录在网页只显示「私密支出」汇总，
明细仅记账人手机可见。金额为 CAD。</p>""")
