package static

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// Rule is one regex rule from rules/static.yaml.
type Rule struct {
	ID          string   `yaml:"id"`
	Severity    string   `yaml:"severity"`
	Category    string   `yaml:"category"`
	Ecosystems  []string `yaml:"ecosystems"`
	Ext         []string `yaml:"ext"`
	Files       []string `yaml:"files"`
	Pattern     string   `yaml:"pattern"`
	Attack      string   `yaml:"attack"`
	Description string   `yaml:"description"`
	re          *regexp.Regexp
}

// LoadRules reads and compiles a rules file.
func LoadRules(file string) ([]*Rule, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Rules []*Rule `yaml:"rules"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	for _, r := range doc.Rules {
		if r.re, err = regexp.Compile(r.Pattern); err != nil {
			return nil, fmt.Errorf("rule %s: %w", r.ID, err)
		}
	}
	return doc.Rules, nil
}

func (r *Rule) applies(eco, rel string) bool {
	if len(r.Ecosystems) > 0 && !slices.Contains(r.Ecosystems, eco) {
		return false
	}
	if len(r.Files) > 0 && !slices.Contains(r.Files, filepath.Base(rel)) {
		return false
	}
	if len(r.Ext) > 0 {
		for _, e := range r.Ext {
			if strings.HasSuffix(rel, e) {
				return true
			}
		}
		return false
	}
	return true
}

// RuleHit is one match, with evidence for the report.
type RuleHit struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Category string `json:"category"`
	Attack   string `json:"attack,omitempty"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Snippet  string `json:"snippet"`
	Count    int    `json:"count"` // matches of this rule in this file
}

// scan runs the rules over one file's text; one hit per rule per file (first match + count).
func scan(rules []*Rule, eco, rel string, text []byte) []RuleHit {
	var hits []RuleHit
	for _, r := range rules {
		if !r.applies(eco, rel) {
			continue
		}
		locs := r.re.FindAllIndex(text, 1000)
		if len(locs) == 0 {
			continue
		}
		first := locs[0]
		line := 1 + strings.Count(string(text[:first[0]]), "\n")
		hits = append(hits, RuleHit{Rule: r.ID, Severity: r.Severity, Category: r.Category, Attack: r.Attack,
			File: rel, Line: line, Snippet: snippet(text, first[0], first[1]), Count: len(locs)})
	}
	return hits
}

// snippet is the match with up to 60 bytes of context on each side, on one line, printable only.
func snippet(text []byte, start, end int) string {
	lo, hi := max(0, start-60), min(len(text), end+60)
	for i := start - 1; i >= lo; i-- {
		if text[i] == '\n' {
			lo = i + 1
			break
		}
	}
	for i := end; i < hi; i++ {
		if text[i] == '\n' {
			hi = i
			break
		}
	}
	s := []rune(string(text[lo:hi]))
	for i, c := range s {
		if c < 0x20 || c == 0x7f {
			s[i] = ' '
		}
	}
	out := strings.TrimSpace(string(s))
	if len(out) > 200 {
		out = out[:200]
	}
	return out
}
