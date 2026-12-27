package profile

import (
	"fmt"
	"sort"
)

// Change is one feature of the new version that its baseline never showed (guide §21.3).
type Change struct {
	Env     string `json:"env"` // variant: dev | ci
	Kind    string `json:"kind"`
	Feature string `json:"feature"`
	Seen    int    `json:"seen"`   // new-version runs in this env that showed it
	Runs    int    `json:"runs"`   // new-version runs in this env
	Stable  bool   `json:"stable"` // seen in every run; unstable ones count half when scored
}

// BehaviourDiff is the new version's behaviour against its baseline, per environment.
type BehaviourDiff struct {
	Baseline []string `json:"baseline"` // run IDs
	New      []string `json:"new"`
	Long     []string `json:"long,omitempty"`
	Delta    []Change `json:"delta"`
	// Drift is the delta against the long-range baseline (guide §21.4): features the new version has
	// that the release from months ago never had. Bigger than Delta when behaviour crept in slowly.
	Drift []Change `json:"drift,omitempty"`
	// Absolute holds the new version's features that matter with or without a baseline: honeytoken
	// hits and writes outside the allowed paths (persistence is bad even if the old version did it).
	Absolute []Change `json:"absolute,omitempty"`
	// Incomplete lists new-version runs that dropped events: their profile may be missing features,
	// so the verdict is at least "review" (guide §22.1 RUN_INCOMPLETE).
	Incomplete []string `json:"incomplete,omitempty"`
	// Missing lists envs the new version ran in that the baseline did not: no delta is possible there,
	// so only absolute rules apply.
	Missing []string `json:"missing_env,omitempty"`
}

type set map[string]map[string]bool // kind -> feature

func union(ps []*Profile) map[string]set {
	out := map[string]set{}
	for _, p := range ps {
		s := out[p.Variant]
		if s == nil {
			s = set{}
			out[p.Variant] = s
		}
		for k, fs := range p.Features {
			if s[k] == nil {
				s[k] = map[string]bool{}
			}
			for _, f := range fs {
				s[k][f] = true
			}
		}
	}
	return out
}

// DiffVersions computes the behaviour delta of newRuns against baseline (and long, if given).
// All profiles must be of the same package; envs are kept apart so a CI-only payload is not hidden
// by dev runs of the baseline. No baseline at all (a new package, guide §25.1 set N) leaves every
// env Missing: no delta, only the absolute features count.
func DiffVersions(baseline, newRuns, long []*Profile) (*BehaviourDiff, error) {
	if len(newRuns) == 0 {
		return nil, fmt.Errorf("no new-version runs")
	}
	d := &BehaviourDiff{Baseline: ids(baseline), New: ids(newRuns), Long: ids(long), Delta: []Change{}}
	base, longBase := union(baseline), union(long)

	// count, per env, how many new runs show each feature
	type key struct{ env, kind, f string }
	seen := map[key]int{}
	runs := map[string]int{}
	for _, p := range newRuns {
		runs[p.Variant]++
		if p.Incomplete {
			d.Incomplete = append(d.Incomplete, p.Run)
		}
		for k, fs := range p.Features {
			for _, f := range fs {
				seen[key{p.Variant, k, f}]++
			}
		}
	}
	keys := make([]key, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.env != b.env {
			return a.env < b.env
		}
		if ka, kb := kindIndex(a.kind), kindIndex(b.kind); ka != kb {
			return ka < kb
		}
		return a.f < b.f
	})
	for _, k := range keys {
		c := Change{Env: k.env, Kind: k.kind, Feature: k.f, Seen: seen[k], Runs: runs[k.env]}
		c.Stable = c.Seen == c.Runs
		if k.kind == Honey || k.kind == WriteOutside {
			d.Absolute = append(d.Absolute, c)
		}
		if b, ok := base[k.env]; ok && !b[k.kind][k.f] {
			d.Delta = append(d.Delta, c)
		}
		if l, ok := longBase[k.env]; ok && !l[k.kind][k.f] {
			d.Drift = append(d.Drift, c)
		}
	}
	for env := range runs {
		if _, ok := base[env]; !ok {
			d.Missing = append(d.Missing, env)
		}
	}
	sort.Strings(d.Missing)
	return d, nil
}

func ids(ps []*Profile) []string {
	var out []string
	for _, p := range ps {
		out = append(out, p.Run)
	}
	return out
}

func kindIndex(k string) int {
	for i, x := range Kinds {
		if x == k {
			return i
		}
	}
	return len(Kinds)
}
