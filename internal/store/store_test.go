package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func open(t *testing.T) *DB {
	t.Helper()
	d, err := Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func add(t *testing.T, d *DB, name, ver string, prio float64) int64 {
	t.Helper()
	id, ok, err := d.AddRelease(&Release{Ecosystem: "npm", Name: name, Version: ver, PublishedAt: time.Now()})
	if err != nil || !ok {
		t.Fatalf("add %s: %v %v", name, ok, err)
	}
	if _, err := d.Enqueue(id, prio); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestQueueOrderAndDedup(t *testing.T) {
	d := open(t)
	add(t, d, "low", "1.0.0", 1)
	hi := add(t, d, "high", "1.0.0", 5)
	burst := add(t, d, "burst", "1.0.0", 2)
	if _, ok, _ := d.AddRelease(&Release{Ecosystem: "npm", Name: "high", Version: "1.0.0"}); ok {
		t.Fatal("duplicate release accepted")
	}
	if err := d.Raise(burst, 100); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	var order []string
	for {
		j, err := d.Claim(ctx)
		if errors.Is(err, ErrEmpty) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		order = append(order, j.Release.Name)
	}
	if got := order; len(got) != 3 || got[0] != "burst" || got[1] != "high" || got[2] != "low" {
		t.Fatalf("claim order %v", got)
	}
	_ = hi
}

func TestRecoverAndRetry(t *testing.T) {
	d := open(t)
	add(t, d, "a", "1.0.0", 1)
	ctx := context.Background()
	for attempt := 1; attempt <= MaxAttempts; attempt++ {
		j, err := d.Claim(ctx)
		if err != nil {
			t.Fatalf("attempt %d: %v", attempt, err)
		}
		if j.Attempts != attempt {
			t.Fatalf("attempts %d, want %d", j.Attempts, attempt)
		}
		d.SetState(j.ID, Sandbox) // crash mid-pipeline
		n, err := d.Recover()
		if err != nil || n != 1 {
			t.Fatalf("recover: %d %v", n, err)
		}
	}
	if _, err := d.Claim(ctx); !errors.Is(err, ErrEmpty) {
		t.Fatalf("after %d crashes the job should be failed, got %v", MaxAttempts, err)
	}
	s, _ := d.Stats(time.Hour)
	if s.States[Failed] != 1 {
		t.Fatalf("states %v", s.States)
	}
}

func TestFailBackoff(t *testing.T) {
	d := open(t)
	add(t, d, "a", "1.0.0", 1)
	ctx := context.Background()
	j, _ := d.Claim(ctx)
	if err := d.Fail(j.ID, j.Attempts, false, errors.New("registry 503")); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Claim(ctx); !errors.Is(err, ErrEmpty) {
		t.Fatalf("a failed job must wait out its backoff, got %v", err)
	}
	add(t, d, "b", "1.0.0", 1)
	if j2, err := d.Claim(ctx); err != nil || j2.Release.Name != "b" {
		t.Fatalf("other jobs still run: %v %v", j2, err)
	}
}

func TestFinishAndStats(t *testing.T) {
	d := open(t)
	add(t, d, "a", "1.0.1", 1)
	j, _ := d.Claim(context.Background())
	d.SetBaseline(j.ID, "1.0.0")
	if err := d.Finish(j.ID, Verdict{Tier: "clean", RulesSHA: "x", ReportDir: "/r", Hits: "[]"}); err != nil {
		t.Fatal(err)
	}
	s, err := d.Stats(time.Hour)
	if err != nil || s.States[Done] != 1 || s.Tiers["clean"] != 1 || s.DoneInWindow != 1 {
		t.Fatalf("stats %+v %v", s, err)
	}
	r, _ := d.Recent(5)
	if len(r) != 1 {
		t.Fatalf("recent %v", r)
	}
	if err := d.AddRun(Run{ID: "r1", Ecosystem: "npm", Name: "a", Version: "1.0.0", Env: "dev", Dir: "/x"}); err != nil {
		t.Fatal(err)
	}
	d.AddRun(Run{ID: "r2", Ecosystem: "npm", Name: "a", Version: "1.0.0", Env: "dev", Dir: "/y", Dropped: 3})
	if runs, _ := d.Runs("npm", "a", "1.0.0", "dev"); len(runs) != 1 || runs[0].ID != "r1" {
		t.Fatalf("runs with drops must not be reused as baselines: %+v", runs)
	}
	d.AddRun(Run{ID: "r0", Ecosystem: "npm", Name: "a", Version: "1.0.0", Env: "dev", Dir: "/old", Tracer: TracerVersion - 1})
	if runs, _ := d.Runs("npm", "a", "1.0.0", "dev"); len(runs) != 1 || runs[0].ID != "r1" {
		t.Fatalf("runs from an older tracer must not be reused as baselines: %+v", runs)
	}
	if _, err := d.Start(j.ID); err != nil {
		t.Fatalf("rescan of a done job: %v", err)
	}
	if _, err := d.Start(j.ID); err == nil {
		t.Fatal("a job mid-pipeline must not be started twice")
	}
	d.Put("npm.since", "42")
	if v, _ := d.Get("npm.since"); v != "42" {
		t.Fatalf("state %q", v)
	}
}

func TestThroughput(t *testing.T) {
	d := open(t)
	t0 := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	for i, secs := range []int{10, 20, 30, 40, 100} {
		add(t, d, "p"+string(rune('a'+i)), "1.0.0", 1)
		j, _ := d.Claim(context.Background())
		d.Finish(j.ID, Verdict{Tier: "clean", RulesSHA: "x", ReportDir: "/r", Hits: "[]"})
		start := t0.Add(time.Duration(i) * 30 * time.Minute)
		d.db.Exec(`UPDATE jobs SET started_at=?, finished_at=? WHERE id=?`, start.Format(time.RFC3339),
			start.Add(time.Duration(secs)*time.Second).Format(time.RFC3339), j.ID)
	}
	d.AddRun(Run{ID: "r1", Ecosystem: "npm", Name: "pa", Version: "1.0.0", Env: "dev", Dir: "/x"})
	d.AddRun(Run{ID: "r2", Ecosystem: "npm", Name: "pa", Version: "1.0.0", Env: "ci", Dir: "/y", Dropped: 3})
	tp, err := d.Throughput()
	if err != nil {
		t.Fatal(err)
	}
	// 5 jobs from 10:00:00 to 12:01:40 (2.0278 h); p50 30 s, p95 = the 5th of 5 = 100 s
	if tp.Done != 5 || tp.P50Secs != 30 || tp.P95Secs != 100 || tp.Runs != 2 || tp.Dropped != 1 ||
		tp.Hours < 2.027 || tp.Hours > 2.028 {
		t.Fatalf("%+v", tp)
	}
}

// A database from before runs.tracer gets the column on Open, and its runs count as tracer 1.
func TestMigrateRunsTracer(t *testing.T) {
	f := filepath.Join(t.TempDir(), "old.db")
	raw, err := sql.Open("sqlite", "file:"+f)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE runs (id TEXT PRIMARY KEY, ecosystem TEXT NOT NULL, name TEXT NOT NULL,
		version TEXT NOT NULL, env TEXT NOT NULL, dir TEXT NOT NULL, exit_code INTEGER, duration_ms INTEGER,
		dropped INTEGER, created_at TEXT NOT NULL);
		INSERT INTO runs VALUES ('old', 'npm', 'a', '1.0.0', 'dev', '/x', 0, 10, 0, '2026-12-26T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	raw.Close()
	d, err := Open(f)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if runs, _ := d.Runs("npm", "a", "1.0.0", "dev"); len(runs) != 0 {
		t.Fatalf("a pre-migration run was reused: %+v", runs)
	}
	d.AddRun(Run{ID: "new", Ecosystem: "npm", Name: "a", Version: "1.0.0", Env: "dev", Dir: "/y"})
	if runs, _ := d.Runs("npm", "a", "1.0.0", "dev"); len(runs) != 1 || runs[0].ID != "new" {
		t.Fatalf("runs after migration: %+v", runs)
	}
	d.Close()
	d2, err := Open(f) // second open: the column is already there
	if err != nil {
		t.Fatal(err)
	}
	d2.Close()
}
