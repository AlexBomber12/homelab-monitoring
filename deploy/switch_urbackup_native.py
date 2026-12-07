#!/usr/bin/env python3
"""Switch the deployed SERVER observer to UrBackup's native file status."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

worker = Path("/usr/local/libexec/homelab-urbackup-freshness")
adapter = Path("/opt/homelab-monitoring/urbackup_freshness.py")
export = "homelab-urbackup-freshness.service"
observer = "homelab-local-alerts.service"
report = Path("/run/homelab-urbackup-freshness/status.json")
status = Path("/var/lib/homelab-local-alerts-status/status.json")
targets = json.loads(adapter.with_name("urbackup-targets.json").read_text())

def replace(path, data):
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            os.fchmod(stream.fileno(), 0o644)
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)

def start(unit):
    subprocess.run(["systemctl", "start", unit], check=True)

def digest(data):
    return hashlib.sha256(data).hexdigest()

new_adapter = Path(sys.argv[1]).read_bytes()
old_worker, old_adapter = worker.read_bytes(), adapter.read_bytes()
if digest(new_adapter) != "64fda314c445c37adf2ab1d7d65528ee721c82e480439391e0dc671699d76eb0":
    sys.exit("Unexpected new adapter")
if digest(old_worker) != "ec68a56bdeef67a3cccc16ca7ca03b50c83f2661b427be94437cb3307a5c4aae" or digest(old_adapter) != "21520b4bb93a394d4f3c358ef645871001dd80937e91c3db639793bca54f1b46":
    sys.exit("Installed version differs; no changes made")
src = old_worker.decode()
begin = src.index('SELECT c.id')
end = src.index('ORDER BY c.id', begin)
src = src[:begin] + """SELECT c.id, c.name, c.lastbackup, c.file_ok,
       CAST((julianday('now') - julianday(COALESCE(c.lastbackup,c.created))) * 24 AS INTEGER)
FROM clients c
WHERE COALESCE(c.delete_pending,0)=0
""" + src[end:]
src = src.replace("last_file_backup=last, age_hours=age","last_file_backup=last, file_ok=flag, age_hours=age").replace("for i, name, last, age in","for i, name, last, flag, age in")
compile(src,str(worker),"exec")
compile(new_adapter,str(adapter),"exec")
backup = Path(tempfile.mkdtemp(prefix="urbackup-native-", dir="/var/backups"))
for path in (worker, adapter):
    shutil.copy2(path,backup/path.name)
print("Backup:",backup,flush=True)
try:
    replace(worker,src.encode())
    start(export)
    clients = {str(c["client_id"]): c for c in json.loads(report.read_bytes())["clients"]}
    if not clients or any("file_ok" not in c for c in clients.values()):
        raise RuntimeError("Exporter did not publish native status")
    replace(adapter,new_adapter)
    start(observer)
    state = json.loads(status.read_bytes())
    rows = {r["key"]:r["code"] for r in state["observations"]}
    if not state["collector_ok"] or rows.get("urbackup.report") != "report_ok":
        raise RuntimeError("No current collector report")
    for ident, name in targets["expected"].items():
        c = clients.get(ident)
        if c is None or c["client"] != name:
            expected = "client_missing"
        elif targets["paused"].get(ident) and targets["paused"][ident] == c["last_file_backup"]:
            expected = "repair_pause"
        else:
            expected = {1:"file_ok",0:"file_overdue"}.get(c["file_ok"],"status_unknown")
        if rows.get("urbackup.file."+ident) != expected:
            raise RuntimeError("Result mismatch for "+name)
        print(name,expected)
except BaseException:
    replace(adapter,old_adapter)
    replace(worker,old_worker)
    start(export)
    start(observer)
    raise
