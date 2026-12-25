package profile

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// Globs matches normalised paths against patterns where * is one path segment, ** any depth.
type Globs struct {
	pats []string
	res  []*regexp.Regexp
}

func compileGlob(g string) (*regexp.Regexp, error) {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(g); i++ {
		switch c := g[i]; {
		case c == '*' && i+1 < len(g) && g[i+1] == '*':
			if i+2 < len(g) && g[i+2] == '/' {
				b.WriteString("(?:.*/)?") // **/ : zero or more directories
				i += 2
			} else {
				b.WriteString(".*")
				i++
			}
		case c == '*':
			b.WriteString("[^/]*")
		case c == '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}

// NewGlobs compiles patterns.
func NewGlobs(pats []string) (*Globs, error) {
	g := &Globs{pats: pats}
	for _, p := range pats {
		re, err := compileGlob(p)
		if err != nil {
			return nil, fmt.Errorf("pattern %q: %w", p, err)
		}
		g.res = append(g.res, re)
	}
	return g, nil
}

// LoadGlobs reads a YAML file with a top-level "paths:" list (rules/sensitive-paths.yaml).
func LoadGlobs(file string) (*Globs, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Paths []string `yaml:"paths"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return NewGlobs(doc.Paths)
}

// Match reports whether p matches any pattern.
func (g *Globs) Match(p string) bool {
	for _, re := range g.res {
		if re.MatchString(p) {
			return true
		}
	}
	return false
}
