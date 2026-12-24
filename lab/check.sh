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

[ $fail = 0 ] && echo "ALL CHECKS PASSED" || { echo "SOME CHECKS FAILED"; exit 1; }
