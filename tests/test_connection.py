"""Run with python tests/test_connection.py from the repository root."""
import contextlib
import io
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile
import time

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "family_ledger"))
with tempfile.TemporaryDirectory() as tmp:
    os.environ["FAMILY_LEDGER_DATA"] = tmp
    os.environ["ADMIN_PASSWORD"] = "测试" + secrets.token_hex(12)
    import app
    output = io.StringIO()
    with contextlib.redirect_stdout(output), TestClient(app.app) as client:
        sid = client.get("/health").json()["server_id"]
        conn = app.db()
        try:
            conn.execute("BEGIN IMMEDIATE")
            start = time.monotonic()
            response = client.get("/health")
            elapsed = time.monotonic() - start
            assert elapsed < 5 and response.json()["server_id"] == sid
        finally:
            conn.close()
        login = client.post("/login", data={"password": app.ADMIN_PASSWORD},
                            follow_redirects=False)
        assert login.status_code == 303
        page = client.post("/admin/pair-code")
        assert page.headers["cache-control"] == "no-store"
        code = re.search(r">(\d{6})</div>", page.text)[1]
        assert code not in output.getvalue()
        paired = client.post("/pair", json={"code": code, "user_name": "test"})
        assert paired.status_code == 200 and not app._pairing["hash"]
        assert paired.json()["server_id"] == sid
        assert paired.json()["token"] not in output.getvalue()
        assert client.get("/health").json()["version"] == "0.4.9"
        # Pairing brute-force guard: 5 bad codes lock the source out.
        code = app._new_pairing_code()
        bad = "000000" if code != "000000" else "111111"
        for _ in range(5):
            assert client.post("/pair", json={"code": bad,
                               "user_name": "x"}).status_code == 403
        assert client.post("/pair", json={"code": code,
                           "user_name": "x"}).status_code == 429
    print(f"Connection tests passed, locked health check {elapsed:.3f}s")
