#!/usr/bin/env bash
# Inside the lab VM only (guide §12 rule 1): fetch the sample zips that the frozen splits name.
# Usage: sudo lab/samples.sh
#
# A blobless clone of the Datadog dataset, pinned to the commit recorded in eval/splits/H.tsv, with a
# sparse checkout of just the H and N sample paths: git downloads those zips and nothing else.
# The zips stay encrypted (rule 5); only `stillsuit eval run` opens one, for the job that scans it.
# Nobody (and no AI agent, rule 4) reads them: the pipeline's code is the only reader.
set -euo pipefail
cd "$(dirname "$0")/.."
S=/var/lib/stillsuit
dst=$S/samples/datadog
repo=https://github.com/DataDog/malicious-software-packages-dataset.git
commit=$(sed -n 's/^# datadog dataset: .*@\([0-9a-f]\{40\}\)$/\1/p' eval/splits/H.tsv)
[ -n "$commit" ] || { echo "no dataset commit in eval/splits/H.tsv" >&2; exit 1; }

install -d -m 700 $S/samples
[ -d $dst/.git ] || git clone -q --filter=blob:none --no-checkout "$repo" $dst
git -C $dst cat-file -e "$commit^{commit}" 2>/dev/null || git -C $dst fetch -q origin
list=$(mktemp)
trap 'rm -f "$list"' EXIT
awk -F'\t' '!/^#/ && $1 != "id" && $10 != "" {print $10}' eval/splits/H.tsv eval/splits/N.tsv | sort -u >"$list"
git -C $dst sparse-checkout set --no-cone --stdin <"$list"
git -C $dst -c advice.detachedHead=false checkout -q "$commit"
chmod -R go-rwx $dst

want=$(wc -l <"$list")
have=$(cd $dst && xargs -a "$list" -d '\n' ls 2>/dev/null | wc -l)
echo "samples: $have of $want zips at $dst (dataset @ ${commit:0:12})"
[ "$have" -eq "$want" ]
