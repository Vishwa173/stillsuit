package pipeline

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Vishwa173/stillsuit/internal/fetch"
	"github.com/Vishwa173/stillsuit/internal/score"

	"github.com/Vishwa173/stillsuit/internal/store"
)

// fakeRunner writes a run dir with meta.json and profile.json, like lab/run.sh, and logs its args.
func fakeRunner(t *testing.T, root string) string {
	t.Helper()
	script := filepath.Join(root, "run.sh")
	body := `#!/bin/sh
n=$(ls "` + root + `/runs" 2>/dev/null | wc -l)
id="r$n-$$"
dir="` + root + `/runs/$id"
mkdir -p "$dir"
echo "$*" >> "` + root + `/calls"
printf '{"id":"%s","exit":0,"ms":5,"dropped":0}\n' "$id" > "$dir/meta.json"
printf '{"run":"%s","features":{}}\n' "$id" > "$dir/profile.json"
echo "noise on stdout"
echo "$dir (exit 0, 5ms)"
`
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return script
}

func TestSandboxReusesBaselineRuns(t *testing.T) {
	root := t.TempDir()
	db, err := store.Open(filepath.Join(root, "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	p := &Pipeline{DB: db, RunScript: fakeRunner(t, root), Parallel: 2}
	ctx := context.Background()

	base, nw, err := p.sandbox(ctx, "npm", "acme", "1.0.0", "1.0.1", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(base) != 4 || len(nw) != 4 {
		t.Fatalf("first scan runs both versions: base %d new %d", len(base), len(nw))
	}
	// next release: 1.0.1's runs from the last scan are the baseline now
	base2, nw2, err := p.sandbox(ctx, "npm", "acme", "1.0.1", "1.0.2", "", "")
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(base2)
	slices.Sort(nw)
	if !slices.Equal(base2, nw) || len(nw2) != 4 {
		t.Fatalf("baseline should reuse 1.0.1's stored runs:\n%v\n%v", base2, nw)
	}
	calls, _ := os.ReadFile(filepath.Join(root, "calls"))
	lines := strings.Split(strings.TrimSpace(string(calls)), "\n")
	if len(lines) != 12 {
		t.Fatalf("want 8 + 4 runner calls, got %d:\n%s", len(lines), calls)
	}
	if !slices.Contains(lines, "npm acme@1.0.2 --ci") || !slices.Contains(lines, "npm acme@1.0.2") {
		t.Fatalf("runner args: %v", lines)
	}
	// a run with dropped events is never reused as a baseline
	db.AddRun(store.Run{ID: "bad", Ecosystem: "npm", Name: "acme", Version: "1.0.2", Env: "dev", Dir: "/x", Dropped: -1})
	if rs, _ := db.Runs("npm", "acme", "1.0.2", "dev"); len(rs) != 2 {
		t.Fatalf("runs %+v", rs)
	}
}

// The evaluation installs from local files, and set N has no baseline at all.
func TestSandboxFilesAndNoBaseline(t *testing.T) {
	root := t.TempDir()
	db, err := store.Open(filepath.Join(root, "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	p := &Pipeline{DB: db, RunScript: fakeRunner(t, root), Parallel: 2}
	ctx := context.Background()

	base, nw, err := p.sandbox(ctx, "pypi", "acme", "1.0", "1.1", "/c/acme-1.0.tar.gz", "/s/acme-1.1.tar.gz")
	if err != nil || len(base) != 4 || len(nw) != 4 {
		t.Fatalf("files: base %d new %d, %v", len(base), len(nw), err)
	}
	base, nw, err = p.sandbox(ctx, "npm", "typo", "", "0.0.1", "", "/s/sample.tgz")
	if err != nil || len(base) != 0 || len(nw) != 4 {
		t.Fatalf("no baseline: base %d new %d, %v", len(base), len(nw), err)
	}
	calls, _ := os.ReadFile(filepath.Join(root, "calls"))
	lines := strings.Split(strings.TrimSpace(string(calls)), "\n")
	slices.Sort(lines)
	want := []string{
		"npm /s/sample.tgz", "npm /s/sample.tgz", "npm /s/sample.tgz --ci", "npm /s/sample.tgz --ci",
		"pypi /c/acme-1.0.tar.gz", "pypi /c/acme-1.0.tar.gz", "pypi /c/acme-1.0.tar.gz --ci", "pypi /c/acme-1.0.tar.gz --ci",
		"pypi /s/acme-1.1.tar.gz", "pypi /s/acme-1.1.tar.gz", "pypi /s/acme-1.1.tar.gz --ci", "pypi /s/acme-1.1.tar.gz --ci",
	}
	if !slices.Equal(lines, want) {
		t.Fatalf("runner args:\n%s", strings.Join(lines, "\n"))
	}
}

// A release too big to unpack is review, not a failed job (fail-closed: padding a release past the
// extraction limits must not skip the scan silently).
func TestUnscannable(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rid, _, err := db.AddRelease(&store.Release{Ecosystem: "npm", Name: "big", Version: "2.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	jid, _ := db.Enqueue(rid, 1)
	j, err := db.Start(jid)
	if err != nil {
		t.Fatal(err)
	}
	p := &Pipeline{DB: db, Rules: &score.Rules{SHA: "abc123"}}
	cause := fmt.Errorf("static diff: %w: a file of 99 bytes", fetch.ErrLimit)
	res, err := p.Unscannable(j, "1.0.0", cause)
	if err != nil || res.Verdict.Tier != score.Review || res.ReportDir != "" {
		t.Fatalf("got %+v, %v", res, err)
	}
	info, err := db.Job(jid)
	if err != nil {
		t.Fatal(err)
	}
	if info.State != store.Done || info.Verdict == nil || info.Verdict.Tier != score.Review ||
		!strings.Contains(info.Verdict.Hits, UnscannableRule) || !strings.Contains(info.Verdict.Hits, "99 bytes") {
		t.Fatalf("stored: state %s verdict %+v", info.State, info.Verdict)
	}
}
