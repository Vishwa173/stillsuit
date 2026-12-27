package store

import (
	"testing"
	"time"
)

func TestEvalItems(t *testing.T) {
	d := open(t)
	rid, _, _ := d.AddRelease(&Release{Ecosystem: "npm", Name: "x", Version: "1.0.1", Signals: `["eval:H-0001"]`})
	jid, _ := d.Enqueue(rid, 2)
	it := EvalItem{ID: "H-0001", Set: "H", Split: "test", Baseline: "1.0.0", Sample: "samples/npm/x.zip", JobID: jid}
	if err := d.AddEvalItem(it); err != nil {
		t.Fatal(err)
	}
	if err := d.AddEvalItem(it); err != nil { // queuing twice is a no-op
		t.Fatal(err)
	}
	got, err := d.EvalItemForJob(jid)
	if err != nil || *got != it {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := d.EvalItemForJob(999); err == nil {
		t.Fatal("unknown job")
	}
	if n, err := d.Outstanding(); err != nil || n != 1 {
		t.Fatalf("outstanding %d %v", n, err)
	}
	// a done job that was never claimed (no started_at) must not break Stats
	d.Finish(jid, Verdict{Tier: "malicious", Score: 10, RulesSHA: "s", ReportDir: "/r", Hits: "[]"})
	rows, err := d.EvalRows()
	if err != nil || len(rows) != 1 || rows[0].Tier != "malicious" || rows[0].State != Done || rows[0].Name != "x" {
		t.Fatalf("%+v %v", rows, err)
	}
	if n, _ := d.Outstanding(); n != 0 {
		t.Fatalf("outstanding after done: %d", n)
	}
	if tj, _ := d.TestJobs(); !tj[jid] {
		t.Fatal("TestJobs")
	}
	if _, err := d.Stats(time.Hour); err != nil {
		t.Fatal(err)
	}
	if hs, err := d.Hourly(24); err != nil || len(hs) != 24 || hs[23].Count != 1 {
		t.Fatalf("Hourly %v %v", hs, err)
	}
}
