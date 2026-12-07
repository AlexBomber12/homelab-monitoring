#!/bin/bash
set -euo pipefail
umask 077
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
base=https://raw.githubusercontent.com/AlexBomber12/homelab-monitoring/b6972fcccab713c81989ceb83fe5308e8306cbbd
for file in local_policy.py homelab_notify.py; do
    curl -fsSLo "$stage/$file" "$base/$file"
done
sudo bash -s -- "$stage" <<'ROOT'
set -euo pipefail
dir=/opt/homelab-local-alerts
unit=homelab-local-alerts.service
cd "$dir"
[[ $(systemctl show "$unit" -p ExecStart --value) == *" $dir/run_local.py ;"* ]]
policy=8319c3091ec341f41dc008a3965fdaf3f8fe243629d3fa4175fb90b8dbeb159e
sender=18b5f22e23d955549d483deef68da67b0156b708663c72bb1db9eb61961206f9
verify() { printf '%s  %s\n' "$1" local_policy.py "$2" homelab_notify.py | sha256sum --status -c -; }
if verify "$policy" "$sender"; then echo 'Already installed'; exit 0; fi
verify 9451465e5ff96d688357d22479796e8efece948fe4ea3675587eafff81f3bf67 edd3c4e73ff4018ccc6c96b351b439beeb6795ad384177529f39ac7e99ccb286 || { echo 'Unexpected installed version'; exit 1; }
saved=$(mktemp -d /var/backups/homelab-telegram-short.XXXXXXXX)
cp -a local_policy.py homelab_notify.py "$saved/"
pending=$(mktemp -d "$dir/.telegram-update.XXXXXXXX")
trap 'rm -rf -- "$pending"' EXIT
cd "$pending"
install -m 0644 "$1/local_policy.py" "$1/homelab_notify.py" .
verify "$policy" "$sender"
python3 -I -B - "$pending" <<'PY'
import sys
sys.path.insert(0,sys.argv[1])
import local_policy as p
line=p.message("TEST",p.ups("ups.primary",{}))
assert len(line.splitlines()) == 1 and "UPS" in line
PY
rollback() {
    trap - ERR
    for f in homelab_notify.py local_policy.py; do
        cp -a "$saved/$f" "$pending/$f.rollback"
        mv -fT "$pending/$f.rollback" "$dir/$f"
    done
    systemctl start "$unit" || true
    echo "Rolled back: $saved" >&2
    exit 1
}
trap rollback ERR
mv -fT homelab_notify.py "$dir/homelab_notify.py"
mv -fT local_policy.py "$dir/local_policy.py"
started=$(date +%s)
systemctl start "$unit"
python3 - "$started" <<'PY'
import json,sys,time
from pathlib import Path
s=json.loads(Path("/var/lib/homelab-local-alerts-status/status.json").read_bytes())
if not (s.get("collector_ok") and s.get("sending_enabled") and int(sys.argv[1]) <= s["observed_at"] <= time.time()+1):
    raise SystemExit("No fresh successful observer cycle")
PY
trap - ERR
printf '%s: compact alerts active. Backup: %s\n' "$(hostname)" "$saved"
ROOT
