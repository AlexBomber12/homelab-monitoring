"""Read the local UrBackup freshness report without opening the backup database."""
import json
from datetime import datetime
from pathlib import Path

from local_policy import Observation


def observations(report_path, expected, paused, now):
    def item(key, level, code, title):
        return Observation(key, level, code, title, "", "", 0)

    source = "urbackup.report"
    try:
        report = json.loads(Path(report_path).read_bytes())
        if not 0 <= now - report["observed_at"] <= 2100:
            raise ValueError("stale report")
        clients = {str(c["client_id"]): c for c in report["clients"]}
        if len(clients) != len(report["clients"]):
            raise ValueError("duplicate IDs")
        rows = [item(source, "ok", "report_ok", "UrBackup")]
        for ident, name in expected.items():
            key = "urbackup.file." + ident
            c = clients.get(ident)
            if c is None or c["client"] != name:
                rows.append(item(key, "warning", "client_missing", f"{name}: клиент отсутствует в отчёте UrBackup"))
                continue
            last = c["last_file_backup"]
            flag = c.get("file_ok")
            pause = paused.get(ident)
            if pause and last == pause:
                rows.append(item(key, "idle", "repair_pause", f"{name}: ремонт"))
            elif type(flag) is not int or flag not in (0, 1):
                rows.append(item(key, "warning", "status_unknown", f"{name}: UrBackup не определил статус файловых копий"))
            elif flag == 0:
                date = datetime.fromisoformat(last).strftime("%d.%m") if last else None
                title = f"последняя копия {date}" if date else "ещё нет копии"
                rows.append(item(key, "warning", "file_overdue", f"{name}: UrBackup, {title} (file_ok=0)"))
            else:
                rows.append(item(key, "ok", "file_ok", name))
        return rows
    except (OSError, ValueError, TypeError, KeyError, OverflowError):
        return [item(source, "warning", "report_unavailable", "UrBackup: нет свежего отчёта")]
