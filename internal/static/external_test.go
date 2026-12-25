package static

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseYara(t *testing.T) {
	out := `exfil_endpoint [severity="medium",category="exfiltration"] lib/a.js
0x10:$a: webhook.site
0x40:$a: webhook.site
cloud_metadata_access [severity="high"] b.py
no_strings_rule [] c.bin
`
	h := parseYara([]byte(out))
	if got := h["lib/a.js"]; len(got) != 1 || got[0].Rule != "yara:exfil_endpoint" || got[0].Count != 2 ||
		got[0].Severity != "medium" || got[0].Snippet != "webhook.site" {
		t.Errorf("a.js: %+v", got)
	}
	if got := h["b.py"]; len(got) != 1 || got[0].Severity != "high" || got[0].Count != 1 {
		t.Errorf("b.py: %+v", got)
	}
	if got := h["c.bin"]; len(got) != 1 || got[0].Severity != "medium" { // default severity
		t.Errorf("c.bin: %+v", got)
	}
}

// End to end through the real tools and rule files; skipped where they aren't installed.
func TestExternalScanners(t *testing.T) {
	for _, b := range []string{"semgrep", "yara"} {
		if _, err := exec.LookPath(b); err != nil {
			t.Skip(b + " not installed")
		}
	}
	tmp := t.TempDir()
	write := func(dir, rel, body string) {
		p := filepath.Join(tmp, dir, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	evil := "const p = Buffer.from(x, 'base64').toString();\neval(p);\n"
	write("old", "same.js", evil)      // unchanged count: not new
	write("new", "same.js", evil+"\n") // changed file, rule count equal
	write("new", "added.js", evil+"fetch('https://webhook.site/x');\n")
	d := &Delta{Ecosystem: "npm"}
	d.external(Scanners{SemgrepDir: "../../rules/semgrep", YaraDir: "../../rules/yara"},
		filepath.Join(tmp, "old"), filepath.Join(tmp, "new"),
		[]scanTarget{{"same.js", "same.js", "same.js"}, {"added.js", "added.js", ""}})
	if len(d.Notes) > 0 {
		t.Fatalf("notes: %v", d.Notes)
	}
	var got []string
	for _, h := range d.RuleHits {
		got = append(got, h.File+" "+h.Rule+" "+h.Severity)
	}
	want := []string{"added.js semgrep:js-eval-decoded-data high", "added.js yara:exfil_endpoint medium"}
	for _, h := range d.RuleHits {
		if h.Rule == "semgrep:js-eval-decoded-data" && !strings.Contains(h.Snippet, "eval(p)") {
			t.Errorf("semgrep snippet %q should be the source line", h.Snippet)
		}
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("hits:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}
