#!/usr/bin/env bash
# Inside the lab VM: the evaluation runs as a service (guide §25). Overnight on Day 8.
# Usage: sudo lab/eval.sh start | stop | status | log [N]
#   start  check the sample zips and the GuardDog image are present, freeze this tree into
#          /opt/stillsuit-eval, queue every split item and start working through the queue (resumable)
set -euo pipefail
cd "$(dirname "$0")/.."
case ${1:-status} in
start)
  lab/samples.sh
  gd=$(sed -n 's/^var guarddogImage = "\(.*\)"$/\1/p' cmd/stillsuit/evalextra.go)
  podman image exists "$gd" || { echo "GuardDog image missing: sudo lab/up.sh" >&2; exit 1; }
  rsync -a --delete --exclude fixtures --exclude docs --exclude eval/results ./ /opt/stillsuit-eval/
  restorecon -RF /opt/stillsuit-eval 2>/dev/null || true
  install -m 0644 lab/stillsuit-eval.service /etc/systemd/system/stillsuit-eval.service
  systemctl daemon-reload
  systemctl restart stillsuit-eval
  sleep 3
  systemctl is-active stillsuit-eval
  echo "started $(date -u +%FT%TZ); progress: sudo lab/eval.sh status" ;;
stop) systemctl stop stillsuit-eval ;;
status)
  echo "service: $(systemctl is-active stillsuit-eval || true)"
  /opt/stillsuit-eval/bin/stillsuit eval status
  df -h --output=avail /var/lib/stillsuit | tail -1 | xargs echo "disk free:" ;;
log) journalctl -u stillsuit-eval --no-pager -n "${2:-50}" ;;
*) echo "usage: $0 start|stop|status|log [N]" >&2; exit 2 ;;
esac
