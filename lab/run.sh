#!/usr/bin/env bash
# Inside the lab VM: one sandbox run (guide §19.2-19.3). Stand-in for the Go runner (internal/sandbox).
# Usage: sudo lab/run.sh npm|pypi TARGET [--ci]
#   TARGET is name@version / name==version, or a path to a tarball/wheel (mounted read-only at /in).
# Output: /var/lib/stillsuit/runs/<id>/{output.log,meta.json,home/}
set -euo pipefail
eco=${1:?npm|pypi}; target=${2:?TARGET}; variant=${3:-dev}; variant=${variant#--}
case $eco in
  npm)  image=stillsuit/sandbox-node:22;     analyze=/opt/lab/analyze-npm ;;
  pypi) image=stillsuit/sandbox-python:3.12; analyze=/opt/lab/analyze-pypi ;;
  *) echo "unknown ecosystem $eco" >&2; exit 2 ;;
esac

id=$(date -u +%Y%m%dT%H%M%SZ)-$eco-$RANDOM
dir=/var/lib/stillsuit/runs/$id
mkdir -p "$dir/home"
chown 1000:1000 "$dir/home"          # honeytoken home (day 2); empty for now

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
ca=/var/lib/stillsuit/ca/ca.pem      # lab CA for TLS interception (day 2)
if [ -f $ca ]; then
  args+=(-v $ca:/opt/lab/ca.pem:ro,Z -e NODE_EXTRA_CA_CERTS=/opt/lab/ca.pem -e SSL_CERT_FILE=/opt/lab/ca.pem
         -e REQUESTS_CA_BUNDLE=/opt/lab/ca.pem -e PIP_CERT=/opt/lab/ca.pem)
fi

name=run-$id
podman run -d --name "$name" \
  --network sandnet --dns 10.89.50.53 --hostname "$host" \
  --user 1000:1000 --cap-drop=ALL --security-opt no-new-privileges \
  --pids-limit 256 --memory 1g --cpus 2 \
  --read-only --tmpfs /tmp:exec --tmpfs /work:exec,U \
  -v "$dir/home:/home/dev:Z" \
  -e HOME=/home/dev -e USER=dev \
  -e NPM_CONFIG_USERCONFIG=/opt/lab/npmrc -e PIP_CONFIG_FILE=/opt/lab/pip.conf \
  -e TARGET="$target" \
  "${args[@]}" "$image" sleep infinity >/dev/null
trap 'podman rm -f -t 0 "$name" >/dev/null 2>&1 || true' EXIT

# The tracer registers this cgroup before anything runs (day 3). podman exec'd processes land in
# the same .../libpod-<id>.scope/container cgroup as init (checked Dec 25), so an exact ID match works.
pid=$(podman inspect -f '{{.State.Pid}}' "$name")
cg=$(sed -n 's/^0:://p' /proc/$pid/cgroup)
cgid=$(stat -c %i "/sys/fs/cgroup$cg")

start=$(date +%s%N)
set +e
timeout 600 podman exec "$name" "$analyze" >"$dir/output.log" 2>&1
rc=$?
set -e
ms=$(( ($(date +%s%N) - start) / 1000000 ))

cat >"$dir/meta.json" <<JSON
{"id":"$id","ecosystem":"$eco","target":"$target","variant":"$variant","hostname":"$host","image":"$image",
 "container_pid":$pid,"cgroup":"$cg","cgroup_id":$cgid,
 "exit":$rc,"ms":$ms}
JSON
echo "$dir (exit $rc, ${ms}ms)"
