package pipeline

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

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

	base, nw, err := p.sandbox(ctx, "npm", "acme", "1.0.0", "1.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(base) != 4 || len(nw) != 4 {
		t.Fatalf("first scan runs both versions: base %d new %d", len(base), len(nw))
	}
	// next release: 1.0.1's runs from the last scan are the baseline now
	base2, nw2, err := p.sandbox(ctx, "npm", "acme", "1.0.1", "1.0.2")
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
