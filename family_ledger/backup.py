"""Nightly backup: SQLite (via backup API) + receipt images -> zip.

Keeps 30 days in DATA_DIR/backups. If BACKUP_NAS_DIR env is set (a mounted
NAS path), also copies the zip there. Restore: stop server, unzip into the
data dir (ledger.db + images/), start server. See README.
"""
import os
import shutil
import sqlite3
import zipfile
from datetime import datetime, timedelta


def run_backup(data_dir: str) -> str:
    backup_dir = os.path.join(data_dir, "backups")
    os.makedirs(backup_dir, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    zip_path = os.path.join(backup_dir, f"family-ledger-{stamp}.zip")

    db_path = os.path.join(data_dir, "ledger.db")
    tmp_db = os.path.join(backup_dir, f".tmp-{stamp}.db")
    if os.path.isfile(db_path):
        src = sqlite3.connect(db_path)
        dst = sqlite3.connect(tmp_db)
        src.backup(dst)
        dst.close()
        src.close()

    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        if os.path.isfile(tmp_db):
            zf.write(tmp_db, "ledger.db")
        image_dir = os.path.join(data_dir, "images")
        if os.path.isdir(image_dir):
            for name in sorted(os.listdir(image_dir)):
                zf.write(os.path.join(image_dir, name), f"images/{name}")
    if os.path.isfile(tmp_db):
        os.remove(tmp_db)

    cutoff = datetime.now() - timedelta(days=30)
    for name in os.listdir(backup_dir):
        path = os.path.join(backup_dir, name)
        if name.startswith("family-ledger-") and name.endswith(".zip"):
            if datetime.fromtimestamp(os.path.getmtime(path)) < cutoff:
                os.remove(path)

    nas_dir = os.environ.get("BACKUP_NAS_DIR", "")
    if nas_dir and os.path.isdir(nas_dir):
        shutil.copy2(zip_path, os.path.join(nas_dir, os.path.basename(zip_path)))
    return zip_path


if __name__ == "__main__":
    data = os.environ.get("FAMILY_LEDGER_DATA",
                          os.path.join(os.path.dirname(__file__), "data"))
    print(run_backup(data))
