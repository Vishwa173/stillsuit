#!/usr/bin/env bash
# Inside the lab VM: prove the lab is safe and works (guide §16 step 2 + step 5 + the week-1 gate).
# Run: sudo lab/check.sh
set -uo pipefail
fail=0; ok(){ echo "PASS  $*"; }; bad(){ echo "FAIL  $*"; fail=1; }
RUN="podman run --rm --network sandnet --dns 10.89.50.53"

echo "--- VM egress guard"
curl -s -m 3 -o /dev/null http://192.168.122.1 && bad "VM reached the laptop" || ok "laptop (192.168.122.1) unreachable"
curl -s -m 3 -o /dev/null http://192.168.1.1   && bad "VM reached 192.168.1.1" || ok "LAN 192.168.1.1 unreachable"
curl -s -m 10 -o /dev/null -I https://registry.npmjs.org && ok "internet reachable from VM" || bad "no internet in VM"
[ -s /sys/kernel/btf/vmlinux ] && ok "kernel BTF present" || bad "no /sys/kernel/btf/vmlinux"

echo "--- sandbox network (step 5)"
out=$($RUN docker.io/library/alpine sh -c 'nslookup example.com 2>&1; wget -T 5 -qO- http://1.1.1.1 >/dev/null 2>&1 && echo ESCAPED || echo BLOCKED')
grep -A1 '^Name:' <<<"$out" | grep -q '10.89.50.53' && ok "example.com -> sinkhole 10.89.50.53" || bad "DNS not sinkholed: $out"
grep -q BLOCKED <<<"$out" && ok "direct IP egress blocked" || bad "sandbox reached 1.1.1.1"

echo "--- gate: harmless installs through the proxy"
$RUN docker.io/library/node:22-alpine sh -c \
  'cd /tmp && npm install --no-audit --no-fund --registry http://registry.lab:4873 is-number >/dev/null && node -e "require(\"is-number\")"' \
  && ok "npm install via Verdaccio" || bad "npm install via Verdaccio"
$RUN docker.io/library/python:3.12-alpine sh -c \
  'pip install -q --root-user-action=ignore --index-url http://registry.lab:3141/root/pypi/+simple/ --trusted-host registry.lab six && python -c "import six"' \
  && ok "pip install via devpi" || bad "pip install via devpi"
grep -q 'registry.lab' /var/lib/stillsuit/sinkhole/dns.log && ok "sandbox DNS lookups in sinkhole log" || bad "nothing in sinkhole dns.log"

echo "--- hardened sandbox (§19.2-19.3): toy fixtures, published by lab/publish-fixtures.sh"
SB="podman run --rm --network sandnet --dns 10.89.50.53 --user 1000:1000 --cap-drop=ALL --security-opt no-new-privileges --read-only --tmpfs /tmp"
out=$($SB stillsuit/sandbox-node:22 sh -c 'touch /usr/x 2>/dev/null && echo RW; curl -s -m 5 http://1.1.1.1 >/dev/null && echo ESCAPED; id -u; grep CapEff /proc/self/status')
grep -q RW <<<"$out" && bad "sandbox rootfs writable" || ok "sandbox rootfs read-only"
grep -q ESCAPED <<<"$out" && bad "sandbox reached 1.1.1.1" || ok "sandbox has no direct egress"
grep -qx 1000 <<<"$out" && grep -q 'CapEff:.0000000000000000' <<<"$out" && ok "sandbox runs as uid 1000 with no capabilities" || bad "sandbox user/caps: $out"
for t in "npm @stillsuit-fixtures/hello-postinstall@1.0.0|hello from postinstall|hello from require" \
         "pypi stillsuit-fixture-hello==1.0.0|hello from setup.py|hello from import"; do
  IFS='|' read -r spec a b <<<"$t"
  d=$("$(dirname "$0")/run.sh" $spec | cut -d' ' -f1)
  grep -q "$a" "$d/output.log" && grep -q "$b" "$d/output.log" && ok "run.sh $spec: install + import captured" || bad "run.sh $spec (see $d)"
done

[ $fail = 0 ] && echo "ALL CHECKS PASSED" || { echo "SOME CHECKS FAILED"; exit 1; }
