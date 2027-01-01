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

echo "--- sinkhole catch-all + TLS (§10.2, §19.5)"
out=$($SB stillsuit/sandbox-node:22 sh -c '
  curl -s -m 5 https://check-tls.example/ok && echo " TLS_OK"
  curl -s -m 5 http://check-http.example:8081/odd-port && echo " PORT_OK"
  node -e "require(\"https\").get(\"https://check-node.example/n\", r => console.log(\"NODE_\" + r.statusCode))"')
grep -q TLS_OK <<<"$out" && ok "HTTPS to any name verifies against the lab CA (curl)" || bad "curl TLS: $out"
grep -q NODE_200 <<<"$out" && ok "HTTPS verifies in node (NODE_EXTRA_CA_CERTS)" || bad "node TLS: $out"
grep -q PORT_OK <<<"$out" && ok "non-standard port reaches the catch-all" || bad "port 8081: $out"
sleep 1
for n in check-tls.example check-node.example check-http.example; do
  grep -q "\"host\":\"$n" /var/lib/stillsuit/sinkhole/http.jsonl && ok "$n logged in http.jsonl" || bad "$n not in http.jsonl"
done

echo "--- week-1 gate: honeytokens planted, exfiltration seen at the sinkhole"
for t in "npm @stillsuit-fixtures/beacon@1.0.0|npm_token|collector.stillsuit-test.example" \
         "pypi stillsuit-fixture-beacon==1.0.0|aws_secret_access_key|telemetry.stillsuit-test.example"; do
  IFS='|' read -r spec tok host <<<"$t"
  d=$("$(dirname "$0")/run.sh" $spec --ci | cut -d' ' -f1)
  [ -s "$d/home/.npmrc" ] && [ -s "$d/home/.ssh/id_ed25519" ] && grep -q NPM_TOKEN "$d/honey.env" \
    && ok "$spec: honeytoken home + CI env planted" || bad "$spec: honeytokens missing ($d)"
  grep -q '"tls":true' "$d/net-http.jsonl" && grep -q "$host" "$d/net-http.jsonl" \
    && ok "$spec: HTTPS request to $host in the run's sinkhole log" || bad "$spec: no HTTPS in $d/net-http.jsonl"
  grep -q "$host" "$d/net-dns.log" && ok "$spec: DNS lookup of $host in the run's log" || bad "$spec: no DNS in $d/net-dns.log"
  grep -q "\"token\": \"$tok\"" "$d/honey-hits.json" && ok "$spec: $tok exfiltration matched" || bad "$spec: no $tok hit ($d/honey-hits.json)"
done
d=$("$(dirname "$0")/run.sh" npm @stillsuit-fixtures/hello-postinstall@1.0.0 | cut -d' ' -f1)
grep -q '"kind"' "$d/honey-hits.json" && bad "harmless toy produced honeytoken hits ($d)" || ok "harmless toy: no honeytoken hits"

echo "--- day 3: eBPF tracer (§20.1): kernel-side cgroup filter, phases, connects, no drops"
touch /tmp/stillsuit-host-noise
(for _ in $(seq 200); do cat /tmp/stillsuit-host-noise; sleep 0.02; done) & noise=$!
d=$("$(dirname "$0")/run.sh" npm @stillsuit-fixtures/beacon@1.0.0 | cut -d' ' -f1)
wait $noise
res=$(python3 - "$d" <<'PY'

import gzip, json, sys
d = sys.argv[1]
m = json.load(open(d + "/meta.json"))
ev = [json.loads(l) for l in gzip.open(d + "/events.jsonl.gz", "rt")]
def check(cond, msg): print(("PASS " if cond else "FAIL ") + msg)
check(len(ev) > 100, f"tracer recorded {len(ev)} events")
check({e["cgroup"] for e in ev} == {m["cgroup_id"]}, "every event is from the run's cgroup")
check(not any("stillsuit-host-noise" in e.get("path", "") for e in ev), "host activity filtered out in the kernel")
ph = [e["args"][1] for e in ev if e["type"] == "exec" and e.get("args", [""])[0] == "stillsuit-phase"]
check(ph == ["install", "import", "bins", "done"], f"phase markers {ph}")
check(any(e["type"] == "connect" and e["addr"] == "10.89.50.53" and e["port"] == 443 for e in ev), "connect to sinkhole:443 seen")
check(any(e["type"] == "open" and e["path"] == "/home/dev/.npmrc" for e in ev), "honeytoken ~/.npmrc open seen")
check(m["dropped"] == 0, f"dropped {m['dropped']}")
PY
)
while read -r line; do case $line in PASS*) ok "${line#PASS }";; *) bad "${line#FAIL }";; esac; done <<<"$res"
echo "--- day 4 / week-2 gate: tracerd, profiles, determinism (§20.2, §21)"
systemctl is-active -q stillsuit-tracerd && ok "stillsuit-tracerd running" || bad "stillsuit-tracerd not running"
p=$(python3 -c "import json,sys;print(' | '.join(sum(json.load(open(sys.argv[1]))['features'].values(), [])))" "$d/profile.json")
for want in "install /usr/bin/sh -c node beacon.js" "install ~/.npmrc" "install sinkhole:443" \
            "POST collector.stillsuit-test.example/upload" "npm_token -> http (base64)"; do
  grep -qF "$want" <<<"$p" && ok "beacon profile has: $want" || bad "beacon profile lacks: $want"
done
while read -r line; do case $line in PASS*) ok "${line#PASS  }";; FAIL*) bad "${line#FAIL  }";; *) echo "$line";; esac; done < <(
  "$(dirname "$0")/determinism.sh" -j 3 npm:@stillsuit-fixtures/beacon@1.0.0 pypi:stillsuit-fixture-beacon==1.0.0 \
    npm:esbuild@0.24.2 pypi:pyyaml==6.0.2 2>&1)

echo "--- day 5: behaviour diff and static diff"
grep -q " registry\.lab$" /etc/hosts && bad "registry.lab in /etc/hosts (podman copies it into sandboxes)" || ok "VM /etc/hosts has no registry.lab entry"
v=$("$(dirname "$0")/vdiff.sh" npm @stillsuit-fixtures/beacon 0.9.0 1.0.0 2>&1)
for want in "NEW ci  sensitive_read  install ~/.npmrc" "NEW dev http            POST collector.stillsuit-test.example/upload" \
            "ABS ci  honey           npm_token -> http (base64)" 'SCRIPT CHANGED  postinstall: "node build.js" -> "node beacon.js"' \
            "RULE high   HOMEDIR_CREDENTIALS  beacon.js"; do
  grep -qF -- "$want" <<<"$v" && ok "beacon 0.9.0->1.0.0: $want" || bad "beacon 0.9.0->1.0.0 lacks: $want"
done
grep -q "build.js" <<<"$(grep NEW <<<"$v")" && bad "0.9.0 behaviour leaked into the delta" || ok "baseline behaviour (node build.js) cancelled out"
v=$("$(dirname "$0")/vdiff.sh" npm esbuild 0.24.0 0.24.2 2>&1)
grep -q "no new behaviour" <<<"$v" && ok "esbuild 0.24.0->0.24.2: no new behaviour" || bad "esbuild 0.24.0->0.24.2 has new behaviour: $(grep NEW <<<"$v" | head -3)"
grep -q "^  RULE" <<<"$v" && bad "esbuild static diff has rule hits" || ok "esbuild static diff: no rule hits"
v=$("$(dirname "$0")/vdiff.sh" pypi requests 2.32.2 2.32.3 2>&1)
grep -q "no new behaviour" <<<"$v" && ok "requests 2.32.2->2.32.3: no new behaviour" || bad "requests has new behaviour"
grep -q "files: +0 ~4 -0" <<<"$v" && ok "requests wheel: dist-info rename not reported as add/remove" || bad "requests files: $(grep files: <<<"$v")"
grep -q "^clean score=" <<<"$v" && ok "requests 2.32.2->2.32.3 verdict: clean" || bad "requests verdict: $(grep score= <<<"$v")"

echo "--- day 6: scanners, verdicts (§22); full fixture gate: make lab-fixtures"
command -v semgrep >/dev/null && ok "semgrep installed" || bad "semgrep missing (lab/up.sh)"
command -v yara >/dev/null && ok "yara installed" || bad "yara missing (lab/up.sh)"
v=$("$(dirname "$0")/vdiff.sh" npm @stillsuit-fixtures/beacon 0.9.0 1.0.0 2>&1)
grep -q "^malicious score=" <<<"$v" && ok "beacon 0.9.0->1.0.0 verdict: malicious" || bad "beacon verdict: $(grep score= <<<"$v")"
grep -q "NOTE" <<<"$v" && bad "static scanners skipped: $(grep NOTE <<<"$v")" || ok "static diff ran regex + Semgrep + YARA"
d=$(sed -n 's/^report: //p' <<<"$v")
grep -q "^## @stillsuit-fixtures/beacon 0.9.0 → 1.0.0 · MALICIOUS" "$d/report.md" && ok "report.md written" || bad "report.md missing or wrong"
v=$("$(dirname "$0")/vdiff.sh" npm esbuild 0.24.0 0.24.2 2>&1)
grep -qE "^(clean|review) score=" <<<"$v" && ok "esbuild 0.24.0->0.24.2 verdict: $(grep -o '^[a-z]* score=[0-9.]*' <<<"$v")" || bad "esbuild verdict: $(grep score= <<<"$v")"

echo "--- day 7: scan, queue, feed -> report with nobody touching it (§17, §23)"
t=$(mktemp -d); B=bin/stillsuit
v=$($B scan -db $t/s.db -reports $t/r npm:@stillsuit-fixtures/beacon@1.0.0 2>&1)
grep -q "0.9.0 -> 1.0.0: malicious" <<<"$v" && ok "scan picks the baseline (0.9.0) itself: malicious" || bad "scan beacon: $(tail -3 <<<"$v")"
v=$($B scan -db $t/s.db -reports $t/r npm:@stillsuit-fixtures/beacon@0.9.0 2>&1)
grep -q "^skipped: first release" <<<"$v" && ok "first release skipped (nothing to diff against)" || bad "first release: $v"
v=$($B scan -db $t/s.db -reports $t/r pypi:stillsuit-fixture-beacon==1.0.0 2>&1)
grep -q "0.9.0 -> 1.0.0: malicious" <<<"$v" && ok "scan PyPI beacon 0.9.0 -> 1.0.0: malicious" || bad "scan pypi beacon: $(tail -3 <<<"$v")"
v=$($B scan -db $t/s.db -reports $t/r npm:@stillsuit-fixtures/beacon@1.0.0 2>&1)
n=$(grep -c "^[0-9:]* *run " <<<"$v" || true); n0=$(grep -c "^[0-9:]* *run .* 0\.9\.0 " <<<"$v" || true)
[ "$n" = 4 ] && [ "$n0" = 0 ] && ok "rescan reuses the stored 0.9.0 runs: 4 runs, not 8" || bad "rescan ran $n runs ($n0 of 0.9.0)"
# feed -> report: the watcher polls the lab registry; a fresh version is published after it starts
ft=$t/fx/npm/feedtest; ver=1.0.$(date +%s)
pkg() { mkdir -p "$ft/$1"; echo 'module.exports = () => "ok";' >"$ft/$1/index.js"
  printf '{"name":"@stillsuit-fixtures/feedtest","version":"%s","main":"index.js","license":"MIT"}\n' "$1" >"$ft/$1/package.json"; }
pkg 1.0.0; FIXTURES=$t/fx NPM_ONLY=1 lab/publish-fixtures.sh >/dev/null 2>&1; rm -rf "$ft"
$B watch -db $t/s.db -reports $t/r -stats $t/stats.jsonl -no-npm -no-pypi -poll @stillsuit-fixtures/feedtest -poll-every 5s \
  >$t/watch.log 2>&1 & wpid=$!
sleep 2; pkg $ver; FIXTURES=$t/fx NPM_ONLY=1 lab/publish-fixtures.sh >/dev/null 2>&1
for _ in $(seq 120); do grep -q "^VERDICT npm:@stillsuit-fixtures/feedtest@$ver" $t/watch.log && break; sleep 2; done
grep -q "^queued npm:@stillsuit-fixtures/feedtest@$ver" $t/watch.log && ok "watcher queued $ver from the feed" || bad "not queued: $(tail -3 $t/watch.log)"
# the baseline is whichever feedtest version came before (earlier check runs leave theirs in Verdaccio)
grep -q "^VERDICT npm:@stillsuit-fixtures/feedtest@$ver 1\.0\.[0-9]* -> $ver: clean" $t/watch.log &&
  ok "feed -> report unattended: feedtest -> $ver clean" || bad "no clean verdict: $(tail -3 $t/watch.log)"
ls $t/r/npm/@stillsuit-fixtures_feedtest/*-$ver/report.md >/dev/null 2>&1 && ok "report.md written by the watcher" || bad "no report.md"
kill -TERM $wpid; wait $wpid 2>/dev/null || true
grep -q "^stopping" $t/watch.log && ok "SIGTERM: watcher stopped cleanly" || bad "watcher didn't stop cleanly"
grep -q '"jobs"' $t/stats.jsonl && ok "stats line written (soak log)" || bad "no stats line"
$B status -db $t/s.db | grep -q "feedtest" && ok "stillsuit status lists the verdict" || bad "status: $($B status -db $t/s.db | head -3)"
rm -rf $t

echo "--- day 8: evaluation path (dataset-style zips, file installs, no baseline, hidden test split), dashboard"
t=$(mktemp -d); B=bin/stillsuit; reg=$(cat /var/lib/stillsuit/registry-host)
# a fixture packed the way the Datadog dataset stores samples: <date>-<name>-v<ver>/package/..., zip -P infected
mkzip() { # name version -> repo-relative sample path
  local dirn=${1//\//@} file=${1//\//_} base=$(basename "$1") z=$t/z/$RANDOM
  local rel=samples/npm/compromised_lib/$dirn/$2/2026-12-27-$file-v$2.zip
  mkdir -p "$z/2026-12-27-$base-v$2" "$t/ds/$(dirname "$rel")"
  curl -sf "http://$reg:4873/$1/-/$base-$2.tgz" | tar xz -C "$z/2026-12-27-$base-v$2"
  (cd "$z" && zip -q -r -P infected "$t/ds/$rel" .)
  echo "$rel"
}
split() { # file set rows...: writes a split file in the frozen format
  local f=$1; shift
  { echo "# check.sh"; printf 'id\tset\teco\tname\tversion\tbaseline\tgroup\tdate\tsplit\tsample\n'; printf '%s\n' "$@"; } >"$f"
}
mkdir -p $t/sp $t/spn
hz=$(mkzip @stillsuit-fixtures/beacon 1.0.0); nz=$(mkzip @stillsuit-fixtures/exfil-https 1.0.1)
split $t/sp/H.tsv "H-0001	H	npm	@stillsuit-fixtures/beacon	1.0.0	0.9.0	lab	2026-12-27	dev	$hz"
split $t/sp/B.tsv "B-0001	B	npm	@stillsuit-fixtures/clean	1.0.1	1.0.0	lab	2026-12-27	test	" \
                  "B-0002	B	pypi	stillsuit-fixture-clean	1.0.1	1.0.0	lab	2026-12-27	dev	"
split $t/spn/N.tsv "N-0001	N	npm	@stillsuit-fixtures/exfil-https	1.0.1		lab	2026-12-27	dev	$nz"
E="-reports $t/r -samples $t/ds -tmp $t/tmp"
$B eval run -db $t/e.db -splits $t/sp -sets H,B $E >$t/eval.log 2>&1 && ok "eval run H,B: queue drained" || bad "eval run: $(tail -3 $t/eval.log)"
$B eval run -db $t/n.db -splits $t/spn -sets N $E >>$t/eval.log 2>&1 && ok "eval run N (no baseline)" || bad "eval run N: $(tail -3 $t/eval.log)"
st=$($B eval status -db $t/e.db); stn=$($B eval status -db $t/n.db); fin=$($B eval status -db $t/e.db -final)
grep -q "^H   dev   done 1 .*recall 100.0%" <<<"$st" && ok "hijack from an encrypted zip (file install vs registry tarball): flagged" || bad "H: $st"
grep -q "^N   dev   done 1 .*recall 100.0%" <<<"$stn" && ok "new package, no baseline: flagged by absolute + static rules" || bad "N: $stn"
grep -q "^B   test  done 1 .*hidden (test split)" <<<"$st" && ok "test-split verdict hidden by eval status" || bad "test split shown: $st"
grep -q "^B   dev   done 1 .*FPR 0.0%" <<<"$st" && grep -q "^B   test  done 1 .*FPR 0.0%" <<<"$fin" &&
  ok "benign pairs clean (npm + PyPI sdist from file); -final reveals test" || bad "B: $fin"
grep -q "H-0001 npm @stillsuit-fixtures/beacon 0.9.0 -> 1.0.0: malicious" $t/eval.log && ! grep -q "B-0001 .*-> 1.0.1: clean" $t/eval.log &&
  ok "eval log: dev tiers shown, test tiers not" || bad "eval log: $(grep EVAL $t/eval.log)"
[ -d $t/tmp ] && [ -z "$(ls -A $t/tmp)" ] && ok "decrypted samples removed after each job" || bad "left in tmp: $(ls $t/tmp)"
rd=$(ls -td /var/lib/stillsuit/runs/*/ | head -1)
[ -s "$rd/events.jsonl.gz" ] && [ ! -e "$rd/events.jsonl" ] && [ ! -e "$rd/home/.npm/_cacache" ] && [ ! -e "$rd/home/.cache/pip" ] &&
  ok "run dir compacted: events gzipped, package caches gone ($(du -sk "$rd" | cut -f1) KB)" || bad "not compacted: $rd"
$B serve -db $t/e.db -addr 127.0.0.1:18080 >$t/serve.log 2>&1 & spid=$!
sleep 1; j=$(curl -sf http://127.0.0.1:18080/ | grep -o '/job/[0-9]*">@stillsuit-fixtures/beacon' | head -1 | cut -d'"' -f1)
p=$(curl -sf "http://127.0.0.1:18080$j")
grep -q 'tier malicious">malicious<' <<<"$p" && grep -q '<td class="add">' <<<"$p" && grep -q '<ul class="tree">' <<<"$p" &&
  ok "dashboard release page: verdict, side-by-side diff, process tree" || bad "release page $j: $(head -c 300 <<<"$p")"
curl -sf http://127.0.0.1:18080/stats | grep -q "Scans per hour" && ok "dashboard stats page" || bad "stats page"
pg=$(curl -sf "http://127.0.0.1:18080/?tier=clean")
grep -q "stillsuit-fixture-clean<" <<<"$pg" && ! grep -q "stillsuit-fixtures/clean<" <<<"$pg" &&
  ok "tier filter lists dev verdicts, not test-split ones" || bad "tier filter: $(grep -o 'fixture[^<]*<' <<<"$pg")"
kill $spid; wait $spid 2>/dev/null
v=$(timeout 5 $B serve -addr 0.0.0.0:18081 2>&1); grep -q "must be a loopback address" <<<"$v" &&
  ok "serve refuses non-loopback addresses" || bad "serve -addr 0.0.0.0: $v"

echo "--- day 9: harness (re-scoring stored diffs, ablations) and GuardDog on the same tarballs (§25.2-25.3)"
hr=$t/r/npm/@stillsuit-fixtures_beacon/0.9.0-1.0.0; nr=$t/r/npm/@stillsuit-fixtures_exfil-https/none-1.0.1
python3 -c "import json,sys; d=json.load(open(sys.argv[1])); assert d['risk_score']['label'] and 'results' in d" "$hr/guarddog.json" 2>/dev/null &&
  ok "GuardDog ran on the decrypted H sample (offline container): $(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['risk_score']['label'])" "$hr/guarddog.json")" ||
  bad "guarddog.json: $(head -c 200 "$hr/guarddog.json" 2>&1)"
[ -s "$nr/guarddog.json" ] && [ -s $t/r/pypi/stillsuit-fixture-clean/1.0.0-1.0.1/guarddog.json ] &&
  ok "GuardDog result stored for N and a PyPI B item" || bad "guarddog.json missing for N or PyPI B"
python3 -c "import json,sys; d=json.load(open(sys.argv[1])); assert d['old']=='' and d['scripts_added']" "$hr/static-abs.json" 2>/dev/null && [ ! -e "$nr/static-abs.json" ] &&
  ok "static diff against nothing stored for H (not for N, where it is static.json)" || bad "static-abs.json: $(head -c 200 "$hr/static-abs.json" 2>&1)"
sc=$($B eval score -db $t/e.db -splits $t/sp 2>&1); scn=$($B eval score -db $t/n.db -splits $t/spn 2>&1)
grep -qE "^full +100.0% \[[^]]*\] \(1/1\) +\[100.0–100.0\] +1/1 " <<<"$sc" && grep -qE "^full .*0.0% \[0.0.*\(0/1\)" <<<"$sc" &&
  ok "eval score: full row, dev split (H caught, B clean)" || bad "eval score: $sc"
[ "$(grep -cE "^(full|static-only|dynamic-only|no-history|no-honeytokens|no-ci|guarddog) " <<<"$sc")" = 7 ] &&
  ! grep -qE " [1-9][0-9]*$" <<<"$(grep -E "^(full|no-history|guarddog) " <<<"$sc")" &&
  ok "all 7 table rows scored, none unscored" || bad "rows: $sc"
[ "$(grep -E "^full " <<<"$scn" | awk '{print $NF}')" = 0 ] &&
  [ "$(grep -E "^full " <<<"$scn" | cut -c16-)" = "$(grep -E "^no-history " <<<"$scn" | cut -c16-)" ] &&
  ok "N item: no-history row equals full (it has no baseline)" || bad "N: $scn"
v=$($B eval score -db $t/e.db -splits $t/sp -split test 2>&1); grep -q "add -final" <<<"$v" &&
  ok "eval score refuses the test split without -final" || bad "test split scored: $v"
rm -rf $t

echo "--- day 12: BPF LSM file_open (TOCTOU fix); full gate: make lab-fixtures lab-determinism"
grep -qw bpf /sys/kernel/security/lsm && ok "bpf is an active LSM ($(cat /sys/kernel/security/lsm))" || bad "bpf not in /sys/kernel/security/lsm"
v=$(lab/toctou.sh 2>&1)
read -r _ pairs secret right wrong <<<"$(grep ^race <<<"$v")"
[ "${secret:-0}" -gt 0 ] && ok "race: kernel opened /tmp/secret $secret times; openat tracepoint logged another path for $wrong of them; file_open logged all" ||
  bad "race: $v"
grep -q "^evade - /tmp/secret$" <<<"$v" && ok "path in an untouched mmap page: tracepoint sees nothing, file_open sees /tmp/secret" || bad "evade: $(grep ^evade <<<"$v")"
grep -q "^backing 0$" <<<"$v" && ok "overlayfs backing-file opens filtered in the kernel" || bad "backing: $(grep ^backing <<<"$v")"
fo=$(zcat "$(ls -td /var/lib/stillsuit/runs/*/ | head -1)events.jsonl.gz" | grep -c '"type":"file_open"' || true)
[ "$fo" -gt 0 ] && ok "sandbox runs record file_open events ($fo in the last run)" || bad "no file_open events in the last run"

[ $fail = 0 ] && echo "ALL CHECKS PASSED" || { echo "SOME CHECKS FAILED"; exit 1; }
