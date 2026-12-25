#!/usr/bin/env bash
# Inside the lab VM: live watching as a service (guide §17, §23). The 48 h soak is this running.
# Usage: sudo lab/watch.sh start | stop | status | log
#   start  freeze this tree into /opt/stillsuit, build the watch-lists if missing, start the service
set -euo pipefail
cd "$(dirname "$0")/.."
S=/var/lib/stillsuit
case ${1:-status} in
start)
  rsync -a --delete --exclude fixtures --exclude docs --exclude eval ./ /opt/stillsuit/
  restorecon -RF /opt/stillsuit 2>/dev/null || true
  [ -s $S/watch/npm.tsv ] && [ -s $S/watch/pypi.tsv ] || /opt/stillsuit/bin/stillsuit watchlist
  install -m 0644 lab/stillsuit-watch.service /etc/systemd/system/stillsuit-watch.service
  systemctl daemon-reload
  systemctl restart stillsuit-watch
  sleep 3
  systemctl is-active stillsuit-watch
  echo "started $(date -u +%FT%TZ); stats: $S/watch-stats.jsonl; log: sudo lab/watch.sh log" ;;
stop) systemctl stop stillsuit-watch ;;
status)
  systemctl is-active stillsuit-watch || true
  /opt/stillsuit/bin/stillsuit status 2>/dev/null || bin/stillsuit status ;;
log) journalctl -u stillsuit-watch --no-pager -n "${2:-50}" ;;
*) echo "usage: $0 start|stop|status|log [N]" >&2; exit 2 ;;
esac
