package profile

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestNormalisePaths(t *testing.T) {
	npm := &Normaliser{Ecosystem: "npm", Package: "@acme/colors"}
	py := &Normaliser{Ecosystem: "pypi", Package: "PyYAML", Modules: []string{"yaml", "_yaml"}}
	cases := []struct {
		n        *Normaliser
		in, want string
	}{
		{npm, "/home/dev/.npmrc", "~/.npmrc"},
		{npm, "/home/dev", "~"},
		{npm, "/work/app/node_modules/@acme/colors/install.js", "$PKG/install.js"},
		{npm, "/work/app/node_modules/semver/bin/semver.js", "$DEP(semver)/bin/semver.js"},
		{npm, "/work/app/node_modules/@acme/colors/node_modules/debug/index.js", "$DEP(debug)/index.js"},
		{npm, "/work/app/node_modules/.bin/esbuild", "$BIN/esbuild"},
		{npm, "/bin/sh", "/usr/bin/sh"},
		{npm, "/proc/4242/environ", "/proc/$PID/environ"},
		{npm, "/proc/4242", "/proc/$PID"},
		{npm, "/proc/self/maps", "/proc/self/maps"},
		{npm, "/tmp/npm-12345-a8f3c9d1/x", "/tmp/npm-12345-$RAND/x"},
		{npm, "/home/dev/.npm/_cacache/tmp/3f9a2b7c", "~/.npm/_cacache/tmp/$RAND"},
		{npm, "/home/dev/.npm/_cacache/content-v2/sha512/ab/cd/0123456789abcdef0123", "~/.npm/_cacache/content-v2/sha512/ab/cd/$RAND"},
		{npm, "/usr/local/lib/node_modules/npm/node_modules/@npmcli/run-script/lib/node-gyp-bin/sh", "/usr/local/lib/node_modules/npm/node_modules/@npmcli/run-script/lib/node-gyp-bin/sh"},
		{py, "/work/venv/lib/python3.12/site-packages/yaml/__init__.py", "$PKG/__init__.py"},
		{py, "/work/venv/lib/python3.12/site-packages/_yaml.cpython-312-x86_64-linux-gnu.so", "$PKG"},
		{py, "/work/venv/lib/python3.12/site-packages/PyYAML-6.0.2.dist-info/RECORD", "$PKG.dist-info/RECORD"},
		{py, "/work/venv/lib/python3.12/site-packages/idna/core.py", "$DEP(idna)/core.py"},
		{py, "/tmp/pip-install-q7_1t9rx/pyyaml_8f3a/setup.py", "/tmp/pip-install-$RAND/pyyaml_8f3a/setup.py"},
		{py, "/tmp/pip-modern-metadata-_i7_rvie/x", "/tmp/pip-modern-metadata-$RAND/x"},
		{py, "/tmp/tmpkfjdwqxz/build", "/tmp/tmp$RAND/build"},
		{py, "/tmp/pip-wheel-t3a72g8g/.tmp-dlp35r7f/x.whl", "/tmp/pip-wheel-$RAND/tmp$RAND/x.whl"},
		{py, "/work/x/foo-1.2.3.tar.gz", "/work/x/foo-$VER.tar.gz"},
		{npm, "/tmp/3b241101-e2bb-4255-8caf-4136c566a962.json", "/tmp/$RAND.json"},
		{npm, "relative/1712345678.log", "relative/$N.log"},
	}
	for _, c := range cases {
		if got := c.n.Path(c.in); got != c.want {
			t.Errorf("%s: got %q, want %q", c.in, got, c.want)
		}
	}
}

func TestPyModuleSO(t *testing.T) {
	// _yaml.cpython-312-x86_64-linux-gnu.so: the module name is the part before the first dot
	py := &Normaliser{Ecosystem: "pypi", Package: "PyYAML", Modules: []string{"_yaml"}}
	if got := py.Path("/work/venv/lib/python3.12/site-packages/_yaml.cpython-312-x86_64-linux-gnu.so"); got != "$PKG" {
		t.Fatalf("got %q", got)
	}
}

func TestDNSName(t *testing.T) {
	if got := DNSName("A1b2C3d4e5F6.Exfil.Example."); got != "$RAND.exfil.example" {
		t.Fatalf("got %q", got)
	}
	if got := DNSName("registry.lab"); got != "registry.lab" {
		t.Fatalf("got %q", got)
	}
}

func TestGlobs(t *testing.T) {
	g, err := NewGlobs([]string{"~/.npmrc", "~/.aws/**", "~/**/.env", "/proc/$PID/environ", "~/.yarnrc*"})
	if err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]bool{
		"~/.npmrc": true, "~/.npmrc.bak": false, "~/.aws/credentials": true, "~/.aws": false,
		"~/projects/api/.env": true, "~/.env": true, "/proc/$PID/environ": true, "/proc/self/environ": false,
		"~/.yarnrc.yml": true, "/etc/passwd": false,
	} {
		if g.Match(p) != want {
			t.Errorf("%s: got %v", p, !want)
		}
	}
}

func TestSensitiveYAMLLoads(t *testing.T) {
	g, err := LoadGlobs("../../rules/sensitive-paths.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !g.Match("~/.ssh/id_ed25519") || g.Match("~/.npm/_cacache/index-v5/x") {
		t.Fatal("unexpected match result from rules/sensitive-paths.yaml")
	}
}

// a synthetic run directory as lab/run.sh writes it
func writeRun(t *testing.T, events string) string {
	t.Helper()
	d := t.TempDir()
	files := map[string]string{
		"meta.json":       `{"id":"r1","ecosystem":"npm","target":"@acme/colors@4.1.3","variant":"dev","ms":900,"dropped":0}`,
		"output.log":      "stillsuit: package @acme/colors\n",
		"events.jsonl":    events,
		"net-dns.log":     "Dec 25 dnsmasq[1]: query[A] getsession.org from 10.89.50.7\n",
		"net-http.jsonl":  `{"proto":"http","method":"POST","host":"collector.example","path":"/up?id=123&k=v","body_len":40}` + "\n",
		"honey-hits.json": `[{"token":"npm_token","kind":"exfil","encoding":"base64","source":"http"},{"token":".bashrc","kind":"decoy_write","detail":"modified"}]`,
	}
	for f, c := range files {
		if err := os.WriteFile(filepath.Join(d, f), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

const events = `{"type":"open","pid":5,"ppid":1,"comm":"crun","path":"/proc/4/ns/mnt","flags":524288}
{"type":"exec","pid":10,"ppid":5,"comm":"sh","path":"/bin/true","args":["stillsuit-phase","install"]}
{"type":"exec_ret","pid":10,"comm":"true","ret":0}
{"type":"exec","pid":11,"ppid":9,"comm":"sh","path":"/usr/local/sbin/sh","args":["-c","node install.js"]}
{"type":"exec_ret","pid":11,"comm":"sh","ret":-2}
{"type":"exec","pid":11,"ppid":9,"comm":"sh","path":"/bin/sh","args":["-c","node install.js"]}
{"type":"exec_ret","pid":11,"comm":"sh","ret":0}
{"type":"exec","pid":12,"ppid":11,"comm":"sh","path":"/usr/local/bin/node","args":["install.js"]}
{"type":"exec_ret","pid":12,"comm":"node","ret":0}
{"type":"open","pid":12,"ppid":11,"comm":"node","path":"/home/dev/.npmrc","flags":0}
{"type":"open","pid":13,"ppid":9,"comm":"npm install @ac","path":"/home/dev/.aws/credentials","flags":0}
{"type":"open","pid":12,"ppid":11,"comm":"node","path":"/home/dev/.claude/settings.json","flags":577}
{"type":"open","pid":12,"ppid":11,"comm":"node","path":"/work/app/node_modules/@acme/colors/out.txt","flags":577}
{"type":"open","pid":12,"ppid":11,"comm":"node","path":"../../home/dev/.bashrc","flags":1089,"dfd":-100}
{"type":"connect","pid":12,"ppid":11,"comm":"node","addr":"10.89.50.53","port":443}
{"type":"connect","pid":12,"ppid":11,"comm":"node","addr":"203.0.113.7","port":4444}
{"type":"exec","pid":14,"ppid":5,"comm":"sh","path":"/bin/true","args":["stillsuit-phase","import"]}
{"type":"exec","pid":15,"ppid":5,"comm":"sh","path":"/usr/local/bin/node","args":["-e","require(process.env.PKG_NAME)"]}
`

func TestBuild(t *testing.T) {
	sens, _ := NewGlobs([]string{"~/.npmrc", "~/.aws/**", "~/.claude/**"})
	p, err := Build(writeRun(t, events), sens)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		Exec: {"import /usr/local/bin/node -e require(process.env.PKG_NAME)", "install /usr/bin/sh -c node install.js",
			"install /usr/local/bin/node install.js"},
		SensitiveRead: {"install ~/.claude/settings.json", "install ~/.npmrc"}, // npm's own read of ~/.aws is exempt
		WriteOutside:  {"install rel:../../home/dev/.bashrc", "install ~/.claude/settings.json"},
		DNS:           {"getsession.org"},
		Connect:       {"install 203.0.113.7:4444", "install sinkhole:443"},
		HTTP:          {"POST collector.example/up?id&k"},
		Honey:         {"decoy modified ~/.bashrc", "npm_token -> http (base64)"},
	}
	for _, k := range Kinds {
		if strings.Join(p.Features[k], "|") != strings.Join(want[k], "|") {
			t.Errorf("%s:\n got  %q\n want %q", k, p.Features[k], want[k])
		}
	}
	if p.Counters.FailedExec != 1 || p.Counters.Execs != 3 || p.Counters.MaxDepth != 3 || p.Package != "@acme/colors" {
		t.Errorf("counters %+v package %q", p.Counters, p.Package)
	}
}

// run.sh gzips events.jsonl after profiling; rebuilding from the .gz must give the same profile
// (a silent empty profile would score clean).
func TestBuildGzippedEvents(t *testing.T) {
	sens, _ := NewGlobs([]string{"~/.npmrc", "~/.aws/**", "~/.claude/**"})
	dir := writeRun(t, events)
	want, err := Build(dir, sens)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	gz.Write([]byte(events))
	gz.Close()
	os.WriteFile(filepath.Join(dir, "events.jsonl.gz"), buf.Bytes(), 0o644)
	os.Remove(filepath.Join(dir, "events.jsonl"))
	got, err := Build(dir, sens)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Features, want.Features) || got.Counters != want.Counters || got.Counters.Events == 0 {
		t.Fatalf("gzipped events gave a different profile:\n%+v\n%+v", got.Counters, want.Counters)
	}
}

func TestDiff(t *testing.T) {
	a := &Profile{Features: map[string][]string{Exec: {"x", "y"}, DNS: {"a.example"}}}
	b := &Profile{Features: map[string][]string{Exec: {"y", "z"}, DNS: {"a.example"}}}
	onlyA, onlyB := Diff(a, b)
	if strings.Join(onlyA, ",") != "exec: x" || strings.Join(onlyB, ",") != "exec: z" {
		t.Fatalf("%v %v", onlyA, onlyB)
	}
}

// Day 12: with the BPF LSM hook, file_open is what the kernel actually opened. A TOCTOU swap makes
// the openat tracepoint see a harmless path while the kernel opens ~/.npmrc: the read still shows.
// Relative writes are resolved by file_open, so the unresolved "rel:" feature is not kept.
func TestBuildFileOpen(t *testing.T) {
	ev := `{"type":"exec","pid":10,"ppid":5,"comm":"sh","path":"/bin/true","args":["stillsuit-phase","install"]}
{"type":"open","pid":12,"ppid":11,"comm":"node","path":"/tmp/harmless","flags":0}
{"type":"file_open","pid":12,"ppid":11,"comm":"node","path":"/home/dev/.npmrc","flags":32768}
{"type":"open","pid":12,"ppid":11,"comm":"node","path":"../../home/dev/.bashrc","flags":1089,"dfd":-100}
{"type":"file_open","pid":12,"ppid":11,"comm":"node","path":"/home/dev/.bashrc","flags":1091}
{"type":"file_open","pid":12,"ppid":11,"comm":"node","path":"/work/app/node_modules/@acme/colors/x (deleted)","flags":2}
{"type":"open","pid":12,"ppid":11,"comm":"node","path":"/home/dev/.aws/config","flags":0}
`
	sens, _ := NewGlobs([]string{"~/.npmrc", "~/.aws/**"})
	p, err := Build(writeRun(t, ev), sens)
	if err != nil {
		t.Fatal(err)
	}
	// the failed attempt on ~/.aws/config (no file_open) is still a feature: probing counts
	if got := strings.Join(p.Features[SensitiveRead], "|"); got != "install ~/.aws/config|install ~/.npmrc" {
		t.Errorf("sensitive_read %q", got)
	}
	if got := strings.Join(p.Features[WriteOutside], "|"); got != "install ~/.bashrc" {
		t.Errorf("write_outside %q", got)
	}
	if p.Counters.Opens != 3 || p.Counters.FileOpens != 3 {
		t.Errorf("counters %+v", p.Counters)
	}
}
