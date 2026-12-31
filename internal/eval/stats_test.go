package eval

import (
	"math"
	"testing"
)

func near(a, b float64) bool { return math.Abs(a-b) < 5e-4 }

// 18 detections out of 20, worked by hand (docs/LOG.md, Day 8):
// p = 0.9, z² = 3.8415, den = 1 + 3.8415/20 = 1.19207
// centre = (0.9 + 3.8415/40) / 1.19207 = 0.99604 / 1.19207 = 0.83555
// half   = 1.96 · sqrt(0.9·0.1/20 + 3.8415/1600) / 1.19207 = 1.96 · 0.083072 / 1.19207 = 0.13659
// → [0.69896, 0.97214]
func TestWilsonByHand(t *testing.T) {
	i := Wilson(18, 20, Z95)
	if !near(i.Lo, 0.69896) || !near(i.Hi, 0.97214) || i.P != 0.9 {
		t.Fatalf("got %v", i)
	}
	if s := i.String(); s != "90.0% [69.9–97.2] (18/20)" {
		t.Fatalf("String = %q", s)
	}
}

func TestWilsonEdges(t *testing.T) {
	// zero of n: lower bound exactly 0, upper bound z²/(n+z²) = 3.8415/1003.8415 for n=1000
	i := Wilson(0, 1000, Z95)
	if i.Lo != 0 || !near(i.Hi, 0.003827) {
		t.Fatalf("0/1000: %v", i)
	}
	if i := Wilson(40, 40, Z95); i.Hi != 1 || !near(i.Lo, 0.91240) {
		t.Fatalf("40/40: %v", i)
	}
	if i := Wilson(0, 0, Z95); i.Lo != 0 || i.Hi != 1 {
		t.Fatalf("0/0: %v", i)
	}
	// symmetric: k/n and (n-k)/n mirror each other
	a, b := Wilson(7, 25, Z95), Wilson(18, 25, Z95)
	if !near(a.Lo, 1-b.Hi) || !near(a.Hi, 1-b.Lo) {
		t.Fatalf("not symmetric: %v %v", a, b)
	}
}

func TestRuleOfThree(t *testing.T) {
	if RuleOfThree(1000) != 0.003 || RuleOfThree(2) != 1 || RuleOfThree(0) != 1 {
		t.Fatal("rule of three")
	}
}

func TestClusterBootstrap(t *testing.T) {
	// 10 campaigns of 10 versions, 5 all caught and 5 all missed: 50% either way, but the versions
	// are really 10 draws, not 100, so the cluster interval must be wider than Wilson over versions.
	var cl [][2]int
	for i := range 10 {
		cl = append(cl, [2]int{10 * (i % 2), 10})
	}
	b := ClusterBootstrap(cl, 5000, 1)
	w := Wilson(50, 100, Z95)
	if b.K != 50 || b.N != 100 || b.P != 0.5 || !(b.Lo < w.Lo && b.Hi > w.Hi) {
		t.Fatalf("bootstrap %v should contain and be wider than Wilson %v", b, w)
	}
	if b2 := ClusterBootstrap(cl, 5000, 1); b2 != b {
		t.Fatalf("same seed, different interval: %v vs %v", b, b2)
	}
	// every campaign fully caught: no variation to resample
	if b := ClusterBootstrap([][2]int{{3, 3}, {2, 2}}, 1000, 1); b.Lo != 1 || b.Hi != 1 {
		t.Fatalf("all caught: %v", b)
	}
	if b := ClusterBootstrap(nil, 1000, 1); b.Lo != 0 || b.Hi != 1 {
		t.Fatalf("empty: %v", b)
	}
}
