#!/usr/bin/env bash
# Inside the lab VM: compare a new version against the previous one (guide §21.3, §18.2).
# Runs each version twice in dev and twice in CI, then prints the behaviour diff, the static diff and
# the verdict (report.md and verdict.json land in the report dir).
# Day-7 `stillsuit scan` replaces this. Usage: sudo lab/vdiff.sh [-j N] npm|pypi NAME OLD NEW
set -euo pipefail
cd "$(dirname "$0")/.."
jobs=3
[ "${1:-}" = -j ] && { jobs=$2; shift 2; }
eco=$1 name=$2 old=$3 new=$4
spec() { [ "$eco" = npm ] && echo "$name@$1" || echo "$name==$1"; }
out=$(mktemp -d)
for v in "$old" "$new"; do
  for env in dev ci; do
    for rep in 1 2; do
      flag=; [ $env = ci ] && flag=--ci
      ( lab/run.sh "$eco" "$(spec "$v")" $flag | cut -d' ' -f1 > "$out/$v.$env.$rep" ) &
      while [ "$(jobs -rp | wc -l)" -ge "$jobs" ]; do wait -n; done
    done
  done
done
wait
list() { cat "$out/$1".* | paste -sd, -; }
report=/var/lib/stillsuit/diffs/$eco-${name//\//_}-$old-$new
mkdir -p "$report"
bin/stillsuit diff -base "$(list "$old")" -new "$(list "$new")" -o "$report/behaviour.json"
echo
bin/stillsuit static -o "$report/static.json" "$eco" "$name" "$old" "$new"
echo
bin/stillsuit score -behaviour "$report/behaviour.json" -static "$report/static.json" \
  -o "$report/verdict.json" -report "$report/report.md" -q
echo "report: $report"
