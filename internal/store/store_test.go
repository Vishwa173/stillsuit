package store

import (
	"context"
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
