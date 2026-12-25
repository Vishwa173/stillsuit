#!/usr/bin/env bash
# Inside the lab VM: the week-3 fixture gate (guide §24.1). Every pair in fixtures/expected.tsv is
# scanned with lab/vdiff.sh (2 runs x dev/ci x both versions, behaviour + static diff, score) and
# must get its expected tier. Usage: sudo lab/fixtures.sh [-j N] [-p] [NAME-FILTER]
#   -p  publish the fixtures to the lab registries first
set -uo pipefail
cd "$(dirname "$0")/.."
jobs=3 publish=
while [ $# -gt 0 ]; do
  case $1 in
    -j) jobs=$2; shift 2 ;;
    -p) publish=1; shift ;;
    *) break ;;
  esac
done
filter=${1:-}
[ -n "$publish" ] && lab/publish-fixtures.sh
log=$(mktemp)
pass=0 fail=0
start=$(date +%s)
while IFS=$'\t' read -r eco name old new want; do
  case $eco in ''|'#'*) continue ;; esac
  [ -n "$filter" ] && [[ $name != *"$filter"* ]] && continue
  t0=$(date +%s)
  report=$(lab/vdiff.sh -j "$jobs" "$eco" "$name" "$old" "$new" 2>&1 | tee -a "$log" | sed -n 's/^report: //p')
  got=$(python3 -c "import json,sys;v=json.load(open(sys.argv[1]));print(v['tier'],v['score'],','.join(sorted({h['rule'] for h in v['hits']})))" \
    "$report/verdict.json" 2>/dev/null || echo "error - -")
  read -r tier score rules <<<"$got"
  if [[ "|$want|" == *"|$tier|"* ]]; then
    res=PASS; pass=$((pass + 1))
  else
    res=FAIL; fail=$((fail + 1))
  fi
  printf '%s  %-4s %-40s %-11s want %-18s score %-4s %3ss  %s\n' "$res" "$eco" "$name" "$tier" "$want" "$score" \
    $(($(date +%s) - t0)) "$rules"
done < fixtures/expected.tsv
echo "fixtures: $pass passed, $fail failed in $(($(date +%s) - start))s (full output: $log)"
[ "$fail" -eq 0 ]
