package triage

import (
	"testing"
	"time"

	"github.com/Vishwa173/stillsuit/internal/feed"
)

func TestScoreSignals(t *testing.T) {
	quiet := &feed.Release{Version: "1.2.4", Publisher: "alice", Size: 100,
		Prev: &feed.Prev{Version: "1.2.3", Publisher: "alice", Size: 90}}
	p0, sig := Score(quiet, 1_000_000)
	if len(sig) != 0 || p0 < 5.9 || p0 > 6.1 {
		t.Fatalf("quiet release: %v %v", p0, sig)
	}
	hijack := &feed.Release{Version: "1.2.4", Publisher: "mallory", Size: 1000, InstallScript: true,
		Prev: &feed.Prev{Version: "1.2.3", Publisher: "alice", HasProv: true, Size: 90}}
	p1, sig := Score(hijack, 1_000)
	want := []string{"publisher_changed:alice->mallory", "provenance_lost", "install_script_added", "size_jump"}
	if len(sig) != len(want) {
		t.Fatalf("signals %v", sig)
	}
	for i := range want {
		if sig[i] != want[i] {
			t.Fatalf("signals %v, want %v", sig, want)
		}
	}
	if p1 <= p0 {
		t.Fatalf("a small package with every signal (%.1f) should outrank a quiet popular one (%.1f)", p1, p0)
	}
	minor := &feed.Release{Version: "1.3.0", Size: 1000, Prev: &feed.Prev{Version: "1.2.3", Size: 90}}
	if _, sig := Score(minor, 10); len(sig) != 0 {
		t.Fatalf("a size jump in a minor release isn't flagged: %v", sig)
	}
}

func TestBurst(t *testing.T) {
	var b Bursts
	t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	for i, name := range []string{"a", "b", "c", "c", "d"} {
		if ids := b.Observe("worm", name, int64(i+1), t0.Add(time.Duration(i)*time.Minute)); ids != nil {
			t.Fatalf("4 distinct packages isn't a burst yet: %v", ids)
		}
	}
	ids := b.Observe("worm", "e", 6, t0.Add(5*time.Minute))
	if len(ids) != 6 || ids[0] != 1 || ids[5] != 6 {
		t.Fatalf("burst ids %v", ids)
	}
	if ids := b.Observe("worm", "f", 7, t0.Add(30*time.Minute)); ids != nil {
		t.Fatalf("old releases fall out of the window: %v", ids)
	}
	if ids := b.Observe("", "x", 8, t0); ids != nil {
		t.Fatal("no publisher, no burst")
	}
}
