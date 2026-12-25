#!/usr/bin/env bash
# Inside the lab VM: the week-2/week-3 determinism gate (guide §20, §24). Each package is scanned
# twice in fresh sandboxes; the two profiles must be identical and nothing may be dropped.
# Usage: sudo lab/determinism.sh [-j N] eco:spec ...   e.g. npm:lodash@4.17.21 pypi:six==1.17.0
set -uo pipefail
cd "$(dirname "$0")/.."
jobs=2
[ "${1:-}" = -j ] && { jobs=$2; shift 2; }
out=$(mktemp -d)
i=0
for t in "$@"; do
  for rep in 1 2; do
    ( lab/run.sh "${t%%:*}" "${t#*:}" | cut -d' ' -f1 > "$out/$i.$rep" ) &
    while [ "$(jobs -rp | wc -l)" -ge "$jobs" ]; do wait -n; done
  done
  i=$((i + 1))
done
wait
fail=0 i=0
for t in "$@"; do
  a=$(cat "$out/$i.1") b=$(cat "$out/$i.2")
  da=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['dropped'])" "$a/meta.json")
  db=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['dropped'])" "$b/meta.json")
  if res=$(bin/stillsuit profile -sensitive rules/sensitive-paths.yaml -compare "$a" "$b" 2>&1) && [ "$da$db" = 00 ]; then
    echo "PASS  $t: identical profiles, 0 dropped ($(basename "$a"), $(basename "$b"))"
  else
    echo "FAIL  $t: dropped $da/$db"; echo "$res" | sed 's/^/        /'; fail=1
  fi
  i=$((i + 1))
done
rm -rf "$out"
exit $fail
