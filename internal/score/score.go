package score

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/Vishwa173/stillsuit/internal/profile"
	"github.com/Vishwa173/stillsuit/internal/static"
)

// Tiers, lowest first.
const (
	Clean      = "clean"
	Review     = "review"     // look when convenient
	Suspicious = "suspicious" // a human should look today
	Malicious  = "malicious"
)

// TierRank orders tiers (clean 0 .. malicious 3); -1 for unknown names.
func TierRank(t string) int { return slices.Index([]string{Clean, Review, Suspicious, Malicious}, t) }

// Evidence is one feature or static finding behind a hit.
type Evidence struct {
	Kind    string `json:"kind"`
	Feature string `json:"feature"`
	Seen    int    `json:"seen,omitempty"` // runs in this env that showed it (behaviour only)
	Runs    int    `json:"runs,omitempty"`
	Stable  bool   `json:"stable"`
}

// Hit is one rule firing in one environment ("" for static rules).
type Hit struct {
	Rule        string     `json:"rule"`
	Severity    string     `json:"severity"`
	Weight      float64    `json:"weight"`
	Attack      string     `json:"attack,omitempty"`
	Description string     `json:"description"`
	Source      string     `json:"source"` // delta | absolute | static | combined
	Env         string     `json:"env,omitempty"`
	Unstable    bool       `json:"unstable,omitempty"` // no evidence was seen in every run: half weight
	Evidence    []Evidence `json:"evidence"`
}

// Verdict is the scored result for one release.
type Verdict struct {
	Ecosystem  string   `json:"ecosystem,omitempty"`
	Name       string   `json:"name,omitempty"`
	Old        string   `json:"old,omitempty"`
	New        string   `json:"new,omitempty"`
	Tier       string   `json:"tier"`
	Score      float64  `json:"score"`
	Incomplete bool     `json:"incomplete,omitempty"`
	Missing    []string `json:"missing_env,omitempty"` // envs scored on absolute rules only
	RulesSHA   string   `json:"rules_sha"`
	Hits       []Hit    `json:"hits"`
}

type item struct {
	env string
	ev  Evidence
}

// Evaluate scores a release. Either diff may be nil (e.g. a static-only scan).
func Evaluate(rs *Rules, bd *profile.BehaviourDiff, sd *static.Delta) *Verdict {
	v := &Verdict{RulesSHA: rs.SHA, Hits: []Hit{}}
	src := map[string][]item{}
	if bd != nil {
		for _, c := range bd.Delta {
			src[SrcDelta] = append(src[SrcDelta], fromChange(c))
		}
		for _, c := range bd.Absolute {
			src[SrcAbsolute] = append(src[SrcAbsolute], fromChange(c))
		}
		v.Incomplete = len(bd.Incomplete) > 0
		v.Missing = bd.Missing
	}
	if sd != nil {
		v.Ecosystem, v.Name, v.Old, v.New = sd.Ecosystem, sd.Name, sd.Old, sd.New
		src[SrcStatic] = staticItems(sd)
	}

	type key struct{ rule, env string }
	hits := map[key]*Hit{}
	var order []key
	add := func(r *Rule, env string, ev ...Evidence) {
		k := key{r.ID, env}
		h := hits[k]
		if h == nil {
			src := r.Source
			if r.combined() {
				src = "combined"
			}
			h = &Hit{Rule: r.ID, Severity: r.Severity, Weight: r.Weight, Attack: r.Attack,
				Description: r.Description, Source: src, Env: env}
			hits[k] = h
			order = append(order, k)
		}
		h.Evidence = append(h.Evidence, ev...)
	}
	for _, r := range rs.Rules {
		if !r.combined() {
			for _, it := range src[r.Source] {
				if r.matches(it.ev.Kind, it.ev.Feature) {
					add(r, it.env, it.ev)
				}
			}
			continue
		}
		// combination: every Requires rule and one RequiresAny rule fired in the same env; static
		// hits (env "") count in every env
		envs := map[string]bool{}
		for k := range hits {
			if k.env != "" {
				envs[k.env] = true
			}
		}
		if len(envs) == 0 {
			envs[""] = true
		}
		for _, env := range sortedKeys(envs) {
			get := func(q string) *Hit {
				if h := hits[key{q, env}]; h != nil {
					return h
				}
				return hits[key{q, ""}]
			}
			var ev []Evidence
			ok := true
			for _, q := range r.Requires {
				h := get(q)
				if h == nil {
					ok = false
					break
				}
				ev = append(ev, h.Evidence...)
			}
			if ok && len(r.RequiresAny) > 0 {
				found := false
				for _, q := range r.RequiresAny {
					if h := get(q); h != nil {
						ev = append(ev, h.Evidence...)
						found = true
					}
				}
				ok = found
			}
			if ok {
				add(r, env, ev...)
			}
		}
	}

	// A rule counts once however many envs it fired in: its best (stable beats unstable) hit.
	best := map[string]float64{}
	for _, k := range order {
		h := hits[k]
		h.Unstable = !slices.ContainsFunc(h.Evidence, func(e Evidence) bool { return e.Stable })
		if h.Severity == Critical {
			v.Tier = Malicious
		}
		w := h.Weight
		if h.Unstable {
			w /= 2
		}
		best[h.Rule] = max(best[h.Rule], w)
		if h.Severity != Info {
			v.Hits = append(v.Hits, *h)
		}
	}
	for _, w := range best {
		v.Score += w
	}
	sort.SliceStable(v.Hits, func(i, j int) bool {
		a, b := sevRank(v.Hits[i].Severity), sevRank(v.Hits[j].Severity)
		if a != b {
			return a < b
		}
		return v.Hits[i].Rule < v.Hits[j].Rule
	})
	if v.Tier == "" {
		switch {
		case v.Score >= rs.Thresholds.Suspicious:
			v.Tier = Suspicious
		case v.Score >= rs.Thresholds.Review || v.Incomplete:
			v.Tier = Review
		default:
			v.Tier = Clean
		}
	}
	return v
}

func fromChange(c profile.Change) item {
	return item{c.Env, Evidence{Kind: c.Kind, Feature: c.Feature, Seen: c.Seen, Runs: c.Runs, Stable: c.Stable}}
}

func sevRank(s string) int {
	return slices.Index([]string{Critical, High, Medium, Low, Info}, s)
}

// Static fields a rule can name as its kind.
const (
	StScriptsAdded    = "scripts_added"
	StScriptsChanged  = "scripts_changed"
	StBuildBackend    = "build_backend_changed"
	StObfuscated      = "obfuscated"
	StBinaries        = "binaries"
	StPthAdded        = "pth_added"
	StDepsAdded       = "deps_added"
	StDepsAddedYoung  = "deps_added_young" // dependency first published < 30 days ago
	StPublisher       = "publisher_changed"
	StMaintainers     = "maintainers_changed"
	StProvenanceLost  = "provenance_lost"
	StRepository      = "repository_changed"
	StVersionJump     = "version_jump"
	StSizeJump        = "size_jump" // > 3x bigger in a patch release
	StRuleHit         = "rule_hit"  // "<severity> <rule> <file>:<line>"
	youngDepDays      = 30
	sizeJumpThreshold = 3.0
)

func staticItems(d *static.Delta) []item {
	var out []item
	add := func(kind, f string) {
		out = append(out, item{"", Evidence{Kind: kind, Feature: f, Stable: true}})
	}
	for _, k := range sortedKeys(d.ScriptsAdded) {
		if d.Ecosystem == "npm" {
			add(StScriptsAdded, fmt.Sprintf("%s: %s", k, d.ScriptsAdded[k]))
		} else {
			add(StScriptsAdded, k)
		}
	}
	for _, k := range sortedKeys(d.ScriptsChanged) {
		v := d.ScriptsChanged[k]
		if d.Ecosystem == "npm" {
			add(StScriptsChanged, fmt.Sprintf("%s: %q -> %q", k, v[0], v[1]))
		} else {
			add(StScriptsChanged, k)
		}
	}
	if d.BuildBackend != nil {
		add(StBuildBackend, fmt.Sprintf("%q -> %q", d.BuildBackend[0], d.BuildBackend[1]))
	}
	for _, f := range d.Obfuscated {
		add(StObfuscated, fmt.Sprintf("%s · %d bytes · entropy %.2f · longest line %d", f.Path, f.Size, f.Entropy, f.MaxLine))
	}
	for _, f := range d.Binaries {
		add(StBinaries, fmt.Sprintf("%s (%s, %d bytes)", f.Path, f.Binary, f.Size))
	}
	for _, p := range d.PthAdded {
		add(StPthAdded, p)
	}
	for _, dep := range d.DepsAdded {
		f := fmt.Sprintf("%s %s", dep.Name, dep.Spec)
		if dep.AgeDays >= 0 {
			f += fmt.Sprintf(" (first published %d days ago)", dep.AgeDays)
		}
		add(StDepsAdded, f)
		if dep.AgeDays >= 0 && dep.AgeDays < youngDepDays {
			add(StDepsAddedYoung, f)
		}
	}
	if d.PublisherChange != nil {
		add(StPublisher, fmt.Sprintf("%s -> %s", d.PublisherChange[0], d.PublisherChange[1]))
	}
	if d.MaintainersChanged != nil {
		add(StMaintainers, fmt.Sprintf("%s -> %s", d.MaintainersChanged[0], d.MaintainersChanged[1]))
	}
	if d.ProvenanceLost {
		add(StProvenanceLost, "the previous release had provenance; this one doesn't")
	}
	if d.RepoChanged != nil {
		add(StRepository, fmt.Sprintf("%s -> %s", d.RepoChanged[0], d.RepoChanged[1]))
	}
	if d.VersionJump != "" {
		add(StVersionJump, d.VersionJump)
	}
	if d.SizeRatio > sizeJumpThreshold && patchRelease(d.Old, d.New) {
		add(StSizeJump, fmt.Sprintf("tarball x%.1f in a patch release", d.SizeRatio))
	}
	for _, h := range d.RuleHits {
		loc := h.File
		if h.Line > 0 { // YARA has no line numbers
			loc += fmt.Sprintf(":%d", h.Line)
		}
		add(StRuleHit, fmt.Sprintf("%s %s %s (x%d) %s", h.Severity, h.Rule, loc, h.Count, h.Snippet))
	}
	return out
}

// patchRelease reports whether only the third version component changed.
func patchRelease(old, new string) bool {
	o, n := strings.SplitN(old, ".", 3), strings.SplitN(new, ".", 3)
	return len(o) == 3 && len(n) == 3 && o[0] == n[0] && o[1] == n[1] && o[2] != n[2]
}

func sortedKeys[V any](m map[string]V) []string {
	k := make([]string, 0, len(m))
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}
