package web

import (
	"compress/gzip"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Vishwa173/stillsuit/internal/store"
)

const events = `{"type":"exec","pid":3,"ppid":1,"comm":"sh","path":"/usr/bin/npm","args":["install","x"]}
{"type":"exec_ret","pid":3,"ret":0}
{"type":"exec","pid":10,"ppid":3,"comm":"sh","path":"/bin/true","args":["stillsuit-phase","install"]}
{"type":"exec_ret","pid":10,"ret":0}
{"type":"exec","pid":11,"ppid":3,"comm":"sh","path":"/usr/local/sbin/sh","args":["-c","node i.js"]}
{"type":"exec_ret","pid":11,"ret":-2}
{"type":"exec","pid":11,"ppid":3,"comm":"sh","path":"/bin/sh","args":["-c","node i.js"]}
{"type":"exec_ret","pid":11,"ret":0}
{"type":"exec","pid":12,"ppid":11,"comm":"sh","path":"/usr/local/bin/node","args":["i.js"]}
{"type":"exec_ret","pid":12,"ret":0}
{"type":"open","pid":12,"path":"/home/dev/.npmrc"}
{"type":"connect","pid":12,"addr":"203.0.113.7","port":4444}
{"type":"exec","pid":11,"ppid":3,"comm":"sh","path":"/usr/bin/curl","args":["-d","@x"]}
{"type":"exec_ret","pid":11,"ret":0}
{"type":"exec","pid":20,"ppid":3,"comm":"sh","path":"/bin/true","args":["stillsuit-phase","done"]}
{"type":"exec","pid":21,"ppid":3,"comm":"sh","path":"/usr/bin/late","args":[]}
{"type":"exec_ret","pid":21,"ret":0}
`

func write(t *testing.T, f, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestProcessTree(t *testing.T) {
	dir := t.TempDir()
	var b strings.Builder
	gz := gzip.NewWriter(&b)
	io.WriteString(gz, events)
	gz.Close()
	write(t, filepath.Join(dir, "events.jsonl.gz"), b.String())
	roots, trunc, err := ProcessTree(dir)
	if err != nil || trunc {
		t.Fatal(err, trunc)
	}
	// npm (before the first marker) is setup and left out; the failed sbin/sh exec is dropped; the
	// re-exec of pid 11 into curl hangs under its sh image; nothing after "done"
	if len(roots) != 1 || roots[0].Cmd != "/bin/sh -c node i.js" || roots[0].Phase != "install" {
		t.Fatalf("roots %+v", roots)
	}
	kids := roots[0].Children
	if len(kids) != 2 || kids[0].Cmd != "/usr/local/bin/node i.js" || kids[1].Cmd != "/usr/bin/curl -d @x" {
		t.Fatalf("children %+v", kids)
	}
	if kids[0].Opens != 1 || len(kids[0].Connects) != 1 || kids[0].Connects[0] != "203.0.113.7:4444" {
		t.Fatalf("node %+v", kids[0])
	}
}

// fixture: one scored job with a hostile name and report, one test-split eval job, one queued job.
func fixture(t *testing.T) (*store.DB, int64, int64) {
	t.Helper()
	root := t.TempDir()
	db, err := store.Open(filepath.Join(root, "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	rep := filepath.Join(root, "reports", "x")
	write(t, filepath.Join(rep, "report.md"), "# Verdict: malicious\n\n<script>alert(1)</script>\n\n[click](javascript:alert(2))\n\n| a | b |\n|---|---|\n| 1 | 2 |\n")
	write(t, filepath.Join(rep, "behaviour.json"), `{"baseline":["b1"],"new":["n1","n2"],"delta":[]}`)
	for id, prof := range map[string]string{
		"b1": `{"variant":"dev","features":{"exec":["install /usr/bin/node build.js"]}}`,
		"n1": `{"variant":"dev","features":{"exec":["install /usr/bin/node build.js","install /usr/bin/curl -d @x"],"connect":["install 203.0.113.7:4444"]}}`,
		"n2": `{"variant":"ci","features":{"honey":["npm_token -> http (base64)"]}}`,
	} {
		d := filepath.Join(root, "runs", id)
		write(t, filepath.Join(d, "profile.json"), prof)
		if id == "n1" {
			write(t, filepath.Join(d, "events.jsonl"), events)
		}
		db.AddRun(store.Run{ID: id, Ecosystem: "npm", Name: "x", Version: "1", Env: "dev", Dir: d})
	}
	add := func(name, ver, signals string) int64 {
		rid, _, err := db.AddRelease(&store.Release{Ecosystem: "npm", Name: name, Version: ver, Signals: signals})
		if err != nil {
			t.Fatal(err)
		}
		jid, err := db.Enqueue(rid, 1)
		if err != nil {
			t.Fatal(err)
		}
		return jid
	}
	evil := add(`<img src=x onerror=alert(3)>`, "1.0.1", "")
	db.SetBaseline(evil, "1.0.0")
	db.Finish(evil, store.Verdict{Tier: "malicious", Score: 12, RulesSHA: "abc123", ReportDir: rep,
		Hits: `[{"rule":"HONEY_EXFIL"},{"rule":"NEW_CONNECT"}]`})
	test := add("hijacked", "2.0.1", `["eval:H-0007"]`)
	db.Finish(test, store.Verdict{Tier: "suspicious", Score: 9, RulesSHA: "abc123", ReportDir: rep, Hits: `[]`})
	db.AddEvalItem(store.EvalItem{ID: "H-0007", Set: "H", Split: "test", JobID: test})
	add("waiting", "3.0.0", "")
	return db, evil, test
}

func get(t *testing.T, h http.Handler, path string) (int, string, http.Header) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
	return rec.Code, rec.Body.String(), rec.Header()
}

func TestDashboard(t *testing.T) {
	db, evil, test := fixture(t)
	h, err := (&Server{DB: db, Log: log.New(os.Stderr, "", 0)}).Handler()
	if err != nil {
		t.Fatal(err)
	}
	code, body, hdr := get(t, h, "/")
	if code != 200 || !strings.Contains(hdr.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("feed: %d %v", code, hdr)
	}
	for _, want := range []string{"&lt;img src=x onerror=alert(3)&gt;", "HONEY_EXFIL, NEW_CONNECT", "waiting",
		"1 test-split verdicts hidden", `<td class="muted">hidden</td>`, "H-0007"} {
		if !strings.Contains(body, want) {
			t.Errorf("feed lacks %q", want)
		}
	}
	if strings.Contains(body, "<img src=x") || strings.Contains(body, "suspicious</span>") {
		t.Error("feed: unescaped name or a hidden tier shown")
	}
	// filtering by the hidden job's tier must not reveal it
	if _, body, _ := get(t, h, "/?tier=suspicious"); strings.Contains(body, "hijacked") {
		t.Error("tier filter reveals a test-split verdict")
	}
	if code, _, _ := get(t, h, "/?tier=bogus"); code != 400 {
		t.Errorf("bad tier: %d", code)
	}

	code, body, _ = get(t, h, "/job/"+strconv.FormatInt(evil, 10))
	if code != 200 {
		t.Fatalf("job: %d %s", code, body)
	}
	for _, want := range []string{
		`<td class="add">install /usr/bin/curl -d @x</td>`, // new-only feature highlighted
		`<td class="">install /usr/bin/node build.js</td>`,  // shared: shown on both sides
		"no baseline: only absolute rules apply",            // ci had no baseline runs
		"→ 203.0.113.7:4444",                                // process tree
		"<h1>Verdict: malicious</h1>", "<table>",            // rendered Markdown with tables
	} {
		if !strings.Contains(body, want) {
			t.Errorf("job page lacks %q", want)
		}
	}
	if strings.Contains(body, "<script>alert") || strings.Contains(body, "javascript:") {
		t.Error("job page: raw HTML or javascript: link from the report survived")
	}
	_, body, _ = get(t, h, "/job/"+strconv.FormatInt(test, 10))
	if !strings.Contains(body, "test split") || strings.Contains(body, "Verdict: malicious") {
		t.Error("test-split job page shows its verdict")
	}
	if code, _, _ := get(t, h, "/job/9999"); code != 404 {
		t.Errorf("missing job: %d", code)
	}

	code, body, _ = get(t, h, "/stats")
	if code != 200 || !strings.Contains(body, "Scans per hour") || !strings.Contains(body, "Hidden: this evaluation database") {
		t.Fatalf("stats: %d", code)
	}

	// with -final the test split is visible
	h2, _ := (&Server{DB: db, ShowTest: true}).Handler()
	if _, body, _ := get(t, h2, "/?tier=suspicious"); !strings.Contains(body, "hijacked") {
		t.Error("-final should show test-split verdicts")
	}
}

