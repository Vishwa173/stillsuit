// Package eval turns scan verdicts into the numbers of guide §25: recall and false-positive rates
// with Wilson confidence intervals, per set, split and configuration.
package eval

import (
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
)

// Z95 is the normal quantile for a two-sided 95% interval.
const Z95 = 1.959963984540054

// Interval is a proportion k/n with its confidence interval.
type Interval struct {
	K, N   int
	P      float64 // k/n
	Lo, Hi float64
}

// Wilson returns the Wilson score interval for k successes out of n (guide §25.4). Unlike the
// normal-approximation ("Wald") interval it stays inside [0, 1] and does not collapse to zero
// width at k = 0 or k = n, which matters for small sets and for FPRs near zero.
//
//	centre = (p + z²/2n) / (1 + z²/n)
//	half   = z·sqrt(p(1-p)/n + z²/4n²) / (1 + z²/n)
func Wilson(k, n int, z float64) Interval {
	if n <= 0 {
		return Interval{K: k, N: n, Lo: 0, Hi: 1}
	}
	nf := float64(n)
	p := float64(k) / nf
	z2 := z * z
	den := 1 + z2/nf
	centre := (p + z2/(2*nf)) / den
	half := z * math.Sqrt(p*(1-p)/nf+z2/(4*nf*nf)) / den
	lo, hi := math.Max(0, centre-half), math.Min(1, centre+half)
	// exact ends: floating point leaves ~1e-17 at k = 0 or k = n
	if k == 0 {
		lo = 0
	}
	if k == n {
		hi = 1
	}
	return Interval{K: k, N: n, P: p, Lo: lo, Hi: hi}
}

// RuleOfThree is the quick 95% upper bound 3/n when none of n trials succeeded: if the true rate
// were higher, seeing zero would be unlikely (< 5%). Reported next to the Wilson bound for FPR = 0.
func RuleOfThree(n int) float64 {
	if n <= 0 {
		return 1
	}
	return math.Min(1, 3/float64(n))
}

// String formats as "90.0% [69.9–97.2] (18/20)".
func (i Interval) String() string {
	return fmt.Sprintf("%.1f%% [%.1f–%.1f] (%d/%d)", 100*i.P, 100*i.Lo, 100*i.Hi, i.K, i.N)
}

// ClusterBootstrap is a 95% percentile interval for a proportion whose trials come in clusters
// ({successes, trials} each): it resamples whole clusters with replacement. Versions of one
// campaign share a payload, so they are not independent trials, and an interval that treats them
// as independent (Wilson over versions) is too narrow. The seed makes it reproducible.
func ClusterBootstrap(clusters [][2]int, iters int, seed uint64) Interval {
	var k, n int
	for _, c := range clusters {
		k, n = k+c[0], n+c[1]
	}
	out := Interval{K: k, N: n, Lo: 0, Hi: 1}
	if n == 0 || len(clusters) == 0 || iters <= 0 {
		return out
	}
	out.P = float64(k) / float64(n)
	r := rand.New(rand.NewPCG(seed, seed))
	est := make([]float64, iters)
	for i := range est {
		var bk, bn int
		for range clusters {
			c := clusters[r.IntN(len(clusters))]
			bk, bn = bk+c[0], bn+c[1]
		}
		est[i] = float64(bk) / float64(bn) // every cluster has trials, so bn > 0
	}
	slices.Sort(est)
	out.Lo = est[int(math.Floor(0.025*float64(iters-1)))]
	out.Hi = est[int(math.Ceil(0.975*float64(iters-1)))]
	return out
}
