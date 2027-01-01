#!/bin/sh
# Pass add-on options as data, never interpolate them into shell syntax.
exec python3 - <<'PY'
import json
import os

with open("/data/options.json", encoding="utf-8") as file:
    opts = json.load(file)
env = os.environ.copy()
env["ADMIN_PASSWORD"] = opts.get("admin_password") or ""
env["BACKUP_NAS_DIR"] = opts.get("backup_nas_dir") or ""
if not env["ADMIN_PASSWORD"]:
    raise SystemExit("FamilyLedger: configure admin_password before starting.")
os.execvpe("uvicorn", ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8787", "--no-access-log"], env)
PY
