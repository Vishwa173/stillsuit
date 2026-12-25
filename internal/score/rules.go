// Package score turns a behaviour diff and a static diff into rule hits, a verdict tier and a
// report (guide §22). Rules live in rules/rules.yaml so they can change without recompiling, and
// stored diffs can be re-scored after every change.
package score

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"regexp"
	"slices"

	"gopkg.in/yaml.v3"
)

// Severities. A critical hit makes the release malicious on its own; the others add their weight.
const (
	Critical = "critical"
	High     = "high"
	Medium   = "medium"
	Low      = "low"
	Info     = "info" // helper rules: weight 0, not shown, used by Requires
)

// Sources a rule can match.
const (
	SrcDelta    = "delta"    // features the new version shows and its baseline never did (per env)
	SrcAbsolute = "absolute" // new-version features that count with or without a baseline
	SrcStatic   = "static"   // static-diff fields (no env)
)

// Rule is one row of the rule table (guide §22.1).
type Rule struct {
	ID          string   `yaml:"id"`
	Severity    string   `yaml:"severity"`
	Weight      float64  `yaml:"weight"`
	Attack      string   `yaml:"attack"`
	Description string   `yaml:"description"`
	Source      string   `yaml:"source"`       // delta | absolute | static
	Kind        StrList  `yaml:"kind"`         // feature kind(s) (delta/absolute) or static field(s)
	Match       string   `yaml:"match"`        // regex on the feature / evidence string; empty = any
	Exclude     string   `yaml:"exclude"`      // regex; matching features are ignored
	Requires    []string `yaml:"requires"`     // combination: all of these fired in the same env...
	RequiresAny []string `yaml:"requires_any"` // ...and at least one of these
	match, excl *regexp.Regexp
}

// Rules is the parsed rules file.
type Rules struct {
	Thresholds struct {
		Review     float64 `yaml:"review"`
		Suspicious float64 `yaml:"suspicious"`
	} `yaml:"thresholds"`
	Rules []*Rule `yaml:"rules"`
	// SHA identifies the rules file a verdict came from (guide §22.2: record which rules produced
	// each verdict). A file hash, not a git commit, because the lab VM gets the tree without .git.
	SHA string `yaml:"-"`
}

// Load reads and checks a rules file.
func Load(file string) (*Rules, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse checks and compiles rules from YAML.
func Parse(b []byte) (*Rules, error) {
	var rs Rules
	if err := yaml.Unmarshal(b, &rs); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	rs.SHA = hex.EncodeToString(sum[:6])
	if rs.Thresholds.Review <= 0 || rs.Thresholds.Suspicious <= rs.Thresholds.Review {
		return nil, fmt.Errorf("thresholds: need 0 < review < suspicious (got %v, %v)",
			rs.Thresholds.Review, rs.Thresholds.Suspicious)
	}
	seen := map[string]bool{}
	var err error
	for _, r := range rs.Rules {
		if r.ID == "" || seen[r.ID] {
			return nil, fmt.Errorf("rule %q: missing or duplicate id", r.ID)
		}
		seen[r.ID] = true
		switch r.Severity {
		case Critical, High, Medium, Low, Info:
		default:
			return nil, fmt.Errorf("rule %s: unknown severity %q", r.ID, r.Severity)
		}
		if r.combined() {
			if r.Source != "" || len(r.Kind) > 0 {
				return nil, fmt.Errorf("rule %s: a combination rule has no source or kind", r.ID)
			}
		} else {
			switch r.Source {
			case SrcDelta, SrcAbsolute, SrcStatic:
			default:
				return nil, fmt.Errorf("rule %s: unknown source %q", r.ID, r.Source)
			}
			if len(r.Kind) == 0 {
				return nil, fmt.Errorf("rule %s: kind is required", r.ID)
			}
		}
		if r.match, err = regexp.Compile(r.Match); err != nil {
			return nil, fmt.Errorf("rule %s match: %w", r.ID, err)
		}
		if r.Exclude != "" {
			if r.excl, err = regexp.Compile(r.Exclude); err != nil {
				return nil, fmt.Errorf("rule %s exclude: %w", r.ID, err)
			}
		}
	}
	earlier := map[string]bool{} // requirements must name earlier rules, so one pass evaluates them
	for _, r := range rs.Rules {
		for _, q := range append(slices.Clone(r.Requires), r.RequiresAny...) {
			if !earlier[q] {
				return nil, fmt.Errorf("rule %s requires %s, which must be defined before it", r.ID, q)
			}
		}
		earlier[r.ID] = true
	}
	return &rs, nil
}

func (r *Rule) combined() bool { return len(r.Requires)+len(r.RequiresAny) > 0 }

func (r *Rule) matches(kind, feature string) bool {
	return slices.Contains(r.Kind, kind) && r.match.MatchString(feature) &&
		(r.excl == nil || !r.excl.MatchString(feature))
}

// StrList is a YAML scalar or sequence of strings.
type StrList []string

// UnmarshalYAML accepts both `kind: exec` and `kind: [exec, honey]`.
func (l *StrList) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*l = StrList{n.Value}
		return nil
	}
	var s []string
	if err := n.Decode(&s); err != nil {
		return err
	}
	*l = s
	return nil
}
