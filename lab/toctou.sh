#!/usr/bin/env bash
# Inside the lab VM (day 12): show what the openat tracepoint misses and the BPF LSM file_open hook
# sees. Runs lab/toctou/{race,evade}.c in a throwaway sandbox-node container (no network) under a
# standalone `stillsuit trace` (its own copy of the programs; the tracer daemon is not touched).
# Usage: sudo lab/toctou.sh   prints: race <pairs> <secret_opens> <tp_right> <tp_wrong>
#                                     evade <tracepoint path or -> <file_open path or ->
#                                     backing <file_open events from overlayfs backing files>
set -euo pipefail
cd "$(dirname "$0")/.."
B=$PWD/bin/stillsuit
t=$(mktemp -d); name=toctou-$$
trap 'podman rm -f -t 0 $name >/dev/null 2>&1 || true; rm -rf $t' EXIT
podman run -d --rm --network none --name $name -v "$PWD/lab/toctou:/src:ro,z" stillsuit/sandbox-node:22 sleep 600 >/dev/null
cg=$(podman inspect -f '{{.State.CgroupPath}}' $name)
id=$(stat -c %i "/sys/fs/cgroup$cg/container") # podman exec lands here (day 1)
podman exec $name sh -c 'gcc -O2 -pthread -o /tmp/race /src/race.c && gcc -O2 -o /tmp/evade /src/evade.c'
$B trace -cgroup "$id" -for 120s -ready $t/ready >$t/ev.jsonl 2>$t/err & tp=$!
for _ in $(seq 100); do [ -e $t/ready ] && break; sleep 0.2; done
[ -e $t/ready ] || { cat $t/err >&2; exit 1; }
podman exec $name sh -c '/tmp/race 5000; /tmp/evade /tmp/secret'
sleep 1; kill -INT $tp; wait $tp || true
python3 - "$t/ev.jsonl" <<'PY'
import json, sys
ev = [json.loads(l) for l in open(sys.argv[1])]
def seq(comm):
    return [e for e in ev if e.get("comm") == comm and e["type"] in ("open", "file_open")]
# pair each openat with the file_open that follows it in the same process (failed opens have none)
pairs = secret = right = wrong = 0
last = None
for e in seq("race"):
    if e["type"] == "open":
        last = e.get("path", "")
    elif last is not None:
        if e["path"] in ("/tmp/benign", "/tmp/secret"):
            pairs += 1
            if e["path"] == "/tmp/secret":
                secret += 1
                if last == "/tmp/secret": right += 1
                else: wrong += 1
        last = None
print("race", pairs, secret, right, wrong)
ev_ = seq("evade")
tp = [e.get("path") or "-" for e in ev_ if e["type"] == "open" and e.get("flags", 0) == 0]
lsm = [e["path"] for e in ev_ if e["type"] == "file_open" and e["path"] == "/tmp/secret"]
print("evade", tp[-1] if tp else "-", lsm[-1] if lsm else "-")
# overlayfs opens its backing file with O_NOATIME (measured: flags 0x48000 next to 0x8000)
print("backing", sum(1 for e in ev if e["type"] == "file_open" and e.get("flags", 0) & 0x40000))
PY
