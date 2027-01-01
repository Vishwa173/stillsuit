package eval

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"

	"github.com/Vishwa173/stillsuit/internal/profile"
	"github.com/Vishwa173/stillsuit/internal/score"
	"github.com/Vishwa173/stillsuit/internal/static"
)

// Configurations of the results table (guide §25.3–25.4). Every one re-scores what the eval runs
// stored; none needs a new sandbox run.
const (
	Full       = "full"
	StaticOnly = "static-only"  // no sandbox: static diff only
	DynOnly    = "dynamic-only" // no static diff: behaviour only
	NoHistory  = "no-history"   // the release judged alone: no baseline runs, static diff against nothing
	NoHoney    = "no-honeytokens"
	NoCI       = "no-ci" // dev-environment runs only
	GuardDog   = "guarddog"
)

// Configs is the table's row order.
var Configs = []string{Full, StaticOnly, DynOnly, NoHistory, NoHoney, NoCI, GuardDog}

// Inputs is everything stored for one evaluated item.
type Inputs struct {
	Behaviour *profile.BehaviourDiff
	Static    *static.Delta
	// StaticAbs is static.Diff(nil, new) (only when the item had a baseline; for N, Static is it)
	StaticAbs *static.Delta
}

// Ablate returns the diffs a configuration scores. GuardDog is not an ablation; see GuardDogResult.
func Ablate(cfg string, in Inputs) (*profile.BehaviourDiff, *static.Delta, error) {
	bd, sd := in.Behaviour, in.Static
	switch cfg {
	case Full:
	case StaticOnly:
		bd = nil
	case DynOnly:
		sd = nil
	case NoHistory:
		// as if there were no baseline (set N, profile.DiffVersions with none): only the absolute
		// features count, and the static diff is against nothing
		if bd != nil && len(bd.Baseline) > 0 {
			c := *bd
			envs := map[string]bool{}
			for _, x := range append(slices.Clone(bd.Delta), bd.Absolute...) {
				envs[x.Env] = true
			}
			for _, e := range bd.Missing {
				envs[e] = true
			}
			c.Baseline, c.Long, c.Delta, c.Drift = nil, nil, []profile.Change{}, nil
			c.Missing = slices.Sorted(maps.Keys(envs))
			bd = &c
		}
		if sd != nil && sd.Old != "" {
			if in.StaticAbs == nil {
				return nil, nil, fmt.Errorf("no-history: static-abs.json missing")
			}
			sd = in.StaticAbs
		}
	case NoHoney:
		bd = filterChanges(bd, func(c profile.Change) bool { return c.Kind != profile.Honey })
	case NoCI:
		bd = filterChanges(bd, func(c profile.Change) bool { return c.Env != "ci" })
		if bd != nil {
			bd.Missing = slices.DeleteFunc(slices.Clone(bd.Missing), func(e string) bool { return e == "ci" })
		}
	default:
		return nil, nil, fmt.Errorf("unknown configuration %q", cfg)
	}
	return bd, sd, nil
}

// filterChanges copies bd keeping the changes keep accepts.
func filterChanges(bd *profile.BehaviourDiff, keep func(profile.Change) bool) *profile.BehaviourDiff {
	if bd == nil {
		return nil
	}
	c := *bd
	f := func(cs []profile.Change) []profile.Change {
		out := []profile.Change{}
		for _, x := range cs {
			if keep(x) {
				out = append(out, x)
			}
		}
		return out
	}
	c.Delta, c.Drift, c.Absolute = f(bd.Delta), f(bd.Drift), f(bd.Absolute)
	return &c
}

// Outcome is one item scored under one configuration.
type Outcome struct {
	Item, Set, Split, Group, Eco string
	Tier                         string // clean | review | suspicious | malicious (GuardDog: its label, mapped)
	Score                        float64
	Inert                        bool // the new version never installed (see Inert)
}

var reInstallExit = regexp.MustCompile(`(?m)^stillsuit: install exit (\d+)$`)

// Inert reports whether a sample could not act (guide §25.1: "record these as inert and report
// recall both including and excluding them"), from the new version's run logs (output.log): the
// install failed in every run, e.g. a dependency removed from the registry. A timeout (124) is not
// inert: something ran. The definition uses only the install's exit code, never the verdict, so
// excluding inert samples can't simply drop the misses.
func Inert(outputs []string) bool {
	if len(outputs) == 0 {
		return false
	}
	for _, o := range outputs {
		m := reInstallExit.FindStringSubmatch(o)
		if m == nil || m[1] == "0" || m[1] == "124" {
			return false
		}
	}
	return true
}

// Flagged is the detection threshold (guide §25.2): suspicious or worse.
func (o Outcome) Flagged() bool { return score.TierRank(o.Tier) >= score.TierRank(score.Suspicious) }

// Row is one line of the results table.
type Row struct {
	Config string
	// H per version, and per campaign: a campaign is caught when any of its versions is flagged
	H, HCampaigns, HCampaignsN, HMacro float64
	HK, HN                             int
	HInt                               Interval
	HBoot                              Interval // campaign bootstrap: versions of a campaign aren't independent
	N                                  Interval
	NK, NN                             int
	// B false positives at each threshold
	BSusp, BMal, BReview Interval
	BK, BMalK, BRevK, BN int
	Missing              int // items this configuration could not score (e.g. GuardDog failed)
}

// Summarise builds one row from a configuration's outcomes.
func Summarise(cfg string, os []Outcome) Row {
	r := Row{Config: cfg}
	camp := map[string][2]int{} // flagged, total
	for _, o := range os {
		f := o.Flagged()
		switch o.Set {
		case "H":
			r.HN++
			c := camp[o.Group]
			c[1]++
			if f {
				r.HK++
				c[0]++
			}
			camp[o.Group] = c
		case "N":
			r.NN++
			if f {
				r.NK++
			}
		case "B":
			r.BN++
			if f {
				r.BK++
			}
			if o.Tier == score.Malicious {
				r.BMalK++
			}
			if score.TierRank(o.Tier) >= score.TierRank(score.Review) {
				r.BRevK++
			}
		}
	}
	r.HInt = Wilson(r.HK, r.HN, Z95)
	r.N = Wilson(r.NK, r.NN, Z95)
	r.BSusp = Wilson(r.BK, r.BN, Z95)
	r.BMal = Wilson(r.BMalK, r.BN, Z95)
	r.BReview = Wilson(r.BRevK, r.BN, Z95)
	var macro float64
	for _, c := range camp {
		if c[0] > 0 {
			r.HCampaigns++
		}
		macro += float64(c[0]) / float64(c[1])
	}
	r.HCampaignsN = float64(len(camp))
	cl := make([][2]int, 0, len(camp))
	for _, g := range slices.Sorted(maps.Keys(camp)) { // sorted: the same resamples every time
		cl = append(cl, camp[g])
	}
	r.HBoot = ClusterBootstrap(cl, 10000, 1)
	if len(camp) > 0 {
		r.HMacro = macro / float64(len(camp))
	}
	return r
}

// Disagreement is an item where Stillsuit (full) and GuardDog differ: the guide's best interview
// material (§25.3).
type Disagreement struct {
	Item, Set, Eco string
	Stillsuit      string
	GuardDog       string
}

// Disagreements lists items flagged by exactly one of the two, sorted by item.
func Disagreements(full, gd []Outcome) []Disagreement {
	g := map[string]Outcome{}
	for _, o := range gd {
		g[o.Item] = o
	}
	var out []Disagreement
	for _, o := range full {
		x, ok := g[o.Item]
		if ok && o.Flagged() != x.Flagged() {
			out = append(out, Disagreement{Item: o.Item, Set: o.Set, Eco: o.Eco, Stillsuit: o.Tier, GuardDog: x.Tier})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Item < out[j].Item })
	return out
}

// GuardDogResult is the part of `guarddog <eco> scan --output-format json` (3.2) the harness reads.
type GuardDogResult struct {
	Issues    int            `json:"issues"`
	Results   map[string]any `json:"results"`
	Errors    map[string]any `json:"errors"`
	RiskScore *struct {
		Score float64 `json:"score"`
		Label string  `json:"label"`
	} `json:"risk_score"`
	Error string `json:"error"` // written by stillsuit when GuardDog failed
}

// Tier maps GuardDog's own risk label onto Stillsuit's tiers, so both tools are flagged at the same
// threshold: high_risk (score >= 7) -> malicious, suspicious (5-7) -> suspicious, low -> review,
// no_risks_detected -> clean. ok is false when GuardDog failed on the item.
func (g GuardDogResult) Tier() (tier string, ok bool) {
	if g.Error != "" || g.RiskScore == nil {
		return "", false
	}
	switch g.RiskScore.Label {
	case "high_risk":
		return score.Malicious, true
	case "suspicious":
		return score.Suspicious, true
	case "low":
		return score.Review, true
	case "no_risks_detected":
		return score.Clean, true
	}
	return "", false
}

// Rules lists the GuardDog rules that fired (non-empty result).
func (g GuardDogResult) Rules() []string {
	var out []string
	for k, v := range g.Results {
		switch x := v.(type) {
		case nil:
			continue
		case []any:
			if len(x) == 0 {
				continue
			}
		case map[string]any:
			if len(x) == 0 {
				continue
			}
		}
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
