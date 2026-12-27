#!/usr/bin/env bash
# Inside the lab VM: one sandbox run (guide §19.2-19.3). Stand-in for the Go runner (internal/sandbox).
# Usage: sudo lab/run.sh npm|pypi TARGET [--ci]
#   TARGET is name@version / name==version, or a path to a tarball/wheel (mounted read-only at /in).
# Output: /var/lib/stillsuit/runs/<id>/
#   output.log   what the analysis printed         meta.json    run facts
#   home/        the honeytoken home after the run  honey.json   planted secrets (+ honey.env)
#   net-http.jsonl / net-dns.log  this run's sinkhole traffic   honey-hits.json  matcher output
#   events.jsonl.gz  eBPF events for the run's cgroup (from tracerd), gzipped after profiling   trace.log  tracerd's unwatch reply (drops)
#   profile.json  normalised behaviour profile (§21)
set -euo pipefail
stillsuit=$(dirname "$0")/../bin/stillsuit           # make lab-build
S=/var/lib/stillsuit
eco=${1:?npm|pypi}; target=${2:?TARGET}; variant=${3:-dev}; variant=${variant#--}
case $eco in
  npm)  image=stillsuit/sandbox-node:22;     analyze=/opt/lab/analyze-npm ;;
  pypi) image=stillsuit/sandbox-python:3.12; analyze=/opt/lab/analyze-pypi ;;
  *) echo "unknown ecosystem $eco" >&2; exit 2 ;;
esac

id=$(date -u +%Y%m%dT%H%M%SZ)-$eco-$RANDOM
dir=$S/runs/$id
mkdir -p "$dir"

args=()
if [ -f "$target" ]; then            # local artifact: mount it read-only
  args+=(-v "$(realpath "$target"):/in/$(basename "$target"):ro,Z")
  target=/in/$(basename "$target")
fi
if [ "$variant" = ci ]; then         # CI variant catches CI-only payloads (§19.1)
  host=fv-az512-$((RANDOM % 900 + 100))
  args+=(-e CI=true -e GITHUB_ACTIONS=true -e GITHUB_WORKFLOW=build -e RUNNER_OS=Linux
         -e GITHUB_REPOSITORY=acme-corp/webapp -e GITHUB_REF=refs/heads/main)
else
  host=dev-laptop-07
fi

# fresh fake secrets for this run (§19.4); env ones (GITHUB_TOKEN, CI: NPM_TOKEN...) via --env-file
"$stillsuit" honey plant -home "$dir/home" -run "$id" -variant "$variant" -out "$dir/honey.json" -env "$dir/honey.env"
chown -R 1000:1000 "$dir/home"
args+=(--env-file "$dir/honey.env")

# where this run's traffic starts in the sinkhole logs
hlog=$S/sinkhole/http.jsonl dlog=$S/sinkhole/dns.log
hoff=$(stat -c %s $hlog 2>/dev/null || echo 0) doff=$(stat -c %s $dlog 2>/dev/null || echo 0)

name=run-$id
podman run -d --name "$name" \
  --network sandnet --dns 10.89.50.53 --hostname "$host" \
  --user 1000:1000 --cap-drop=ALL --security-opt no-new-privileges \
  --pids-limit 256 --memory 1g --cpus 2 \
  --read-only --tmpfs /tmp:exec --tmpfs /work:exec,U \
  -v "$dir/home:/home/dev:Z" \
  -e HOME=/home/dev -e USER=dev -e STILLSUIT_LAB=1 \
  -e NPM_CONFIG_USERCONFIG=/opt/lab/npmrc -e PIP_CONFIG_FILE=/opt/lab/pip.conf \
  -e TARGET="$target" \
  "${args[@]}" "$image" sleep infinity >/dev/null
cgid=
cleanup() {
  [ -n "$cgid" ] && "$stillsuit" tracectl unwatch "$cgid" >/dev/null 2>&1
  podman rm -f -t 0 "$name" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# The tracer registers this cgroup before anything runs (day 3). podman exec'd processes land in
# the same .../libpod-<id>.scope/container cgroup as init (checked Dec 25), so an exact ID match works.
pid=$(podman inspect -f '{{.State.Pid}}' "$name")
cg=$(sed -n 's/^0:://p' /proc/$pid/cgroup)
cgroup_id=$(stat -c %i "/sys/fs/cgroup$cg")
ip=$(podman inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$name")

# register with the VM-wide tracer before the analysis starts, so the first exec is seen (§19.2, §20.2)
"$stillsuit" tracectl watch "$cgroup_id" "$dir/events.jsonl" >/dev/null
cgid=$cgroup_id

start=$(date +%s%N)
set +e
timeout 600 podman exec "$name" "$analyze" >"$dir/output.log" 2>&1
rc=$?
set -e
ms=$(( ($(date +%s%N) - start) / 1000000 ))

"$stillsuit" tracectl unwatch "$cgid" >"$dir/trace.log"   # drains the ring buffer first
cgid=
dropped=$(sed -n 's/.*dropped=\([0-9]*\).*/\1/p' "$dir/trace.log")

# this run's slice of the sinkhole logs (by container IP), then look for the planted secrets in it
sleep 1
tail -c +$((hoff + 1)) $hlog 2>/dev/null | grep -F "\"src\":\"$ip:" >"$dir/net-http.jsonl" || true
tail -c +$((doff + 1)) $dlog 2>/dev/null | grep -E " from ${ip//./\\.}\$" >"$dir/net-dns.log" || true
"$stillsuit" honey match -set "$dir/honey.json" -home "$dir/home" -http "$dir/net-http.jsonl" -dns "$dir/net-dns.log" >"$dir/honey-hits.json"
hits=$(grep -c '"kind"' "$dir/honey-hits.json" || true)

cat >"$dir/meta.json" <<JSON
{"id":"$id","ecosystem":"$eco","target":"$target","variant":"$variant","hostname":"$host","image":"$image",
 "container_pid":$pid,"cgroup":"$cg","cgroup_id":$cgroup_id,"ip":"$ip",
 "exit":$rc,"ms":$ms,"http_requests":$(wc -l <"$dir/net-http.jsonl"),"dns_queries":$(grep -c query "$dir/net-dns.log" || true),"honey_hits":$hits,"events":$(wc -l <"$dir/events.jsonl"),"dropped":${dropped:-null}}
JSON
"$stillsuit" profile -q -sensitive "$(dirname "$0")/../rules/sensitive-paths.yaml" "$dir"
events=$(wc -l <"$dir/events.jsonl")
# compact (~3.7 MB -> ~0.2 MB a run): the package caches in home/ aren't evidence (every write into
# them is in the events and the profile), and raw events compress ~10x; the profile reader reads .gz
rm -rf "$dir/home/.npm/_cacache" "$dir/home/.cache/pip"
gzip -f "$dir/events.jsonl"
echo "$dir (exit $rc, ${ms}ms, events $events, dropped ${dropped:-?}, honeytoken hits: $hits)"
