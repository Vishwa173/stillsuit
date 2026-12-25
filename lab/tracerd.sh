#!/usr/bin/env bash
# Inside the lab VM: install bin/stillsuit and (re)start the VM-wide tracer daemon (guide §20.2).
# The binary is copied to /usr/local/bin because SELinux won't let systemd run files from /home.
# Usage: sudo lab/tracerd.sh   (make lab-build runs it)
set -euo pipefail
cd "$(dirname "$0")/.."
install -m 0755 bin/stillsuit /usr/local/bin/stillsuit
install -m 0644 lab/stillsuit-tracerd.service /etc/systemd/system/stillsuit-tracerd.service
systemctl daemon-reload
systemctl enable -q stillsuit-tracerd
systemctl restart stillsuit-tracerd
for _ in $(seq 50); do [ -S /run/stillsuit/tracer.sock ] && break; sleep 0.1; done
/usr/local/bin/stillsuit tracectl status
