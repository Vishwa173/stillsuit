package fetch

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var rePyPre = regexp.MustCompile(`(?i)[0-9._-](a|b|c|rc|alpha|beta|pre|preview|dev)[._-]?[0-9]*`)

// Prerelease reports whether v is a pre-release: semver "-tag" on npm, PEP 440 a/b/rc/dev on PyPI.
func Prerelease(eco, v string) bool {
	if eco == "npm" {
		v, _, _ = strings.Cut(v, "+") // build metadata isn't a pre-release
		return strings.Contains(v, "-")
	}
	return rePyPre.MatchString(v)
}

// release splits v into its leading numbers and a suffix rank (pre-release < final < post-release).
func release(eco, v string) (nums []int, rank int) {
	v = strings.TrimPrefix(strings.ToLower(v), "v")
	v, _, _ = strings.Cut(v, "+")
	rest := v
	for rest != "" {
		i := 0
		for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
			i++
		}
		if i == 0 {
			break
		}
		n, _ := strconv.Atoi(rest[:i])
		nums = append(nums, n)
		rest = rest[i:]
		if !strings.HasPrefix(rest, ".") {
			break
		}
		rest = rest[1:]
	}
	switch {
	case Prerelease(eco, v):
		rank = -1
	case strings.Contains(rest, "post"):
		rank = 1
	}
	return nums, rank
}

// CompareVersions orders versions by their numbers, then pre-release < final < post-release.
// Good enough to pick the previous release; it doesn't order pre-releases among themselves.
func CompareVersions(eco, a, b string) int {
	na, ra := release(eco, a)
	nb, rb := release(eco, b)
	for i := 0; i < max(len(na), len(nb)); i++ {
		x, y := 0, 0
		if i < len(na) {
			x = na[i]
		}
		if i < len(nb) {
			y = nb[i]
		}
		if x != y {
			return x - y
		}
	}
	return ra - rb
}

// Previous is the highest non-pre-release version below v: the baseline to diff against. Ordering by
// version, not publish time, makes a backport (1.2.5 published after 2.0.0) diff against 1.2.4.
func Previous(eco string, versions []string, v string) string {
	best := ""
	for _, x := range versions {
		if x == v || Prerelease(eco, x) || CompareVersions(eco, x, v) >= 0 {
			continue
		}
		if best == "" || CompareVersions(eco, x, best) > 0 {
			best = x
		}
	}
	return best
}

// Versions lists a package's versions on the registry (the lab proxy, so fixtures are included).
func Versions(regs Registries, eco, name string) ([]string, error) {
	if eco == "npm" {
		p, err := Packument(regs.NPM, name)
		if err != nil {
			return nil, err
		}
		var vs map[string]json.RawMessage
		if err := json.Unmarshal(p["versions"], &vs); err != nil {
			return nil, err
		}
		out := make([]string, 0, len(vs))
		for v := range vs {
			out = append(out, v)
		}
		return out, nil
	}
	b, err := get(strings.TrimRight(regs.PyPI, "/") + "/" + canonical(name) + "/")
	if err != nil {
		return nil, err
	}
	return pypiVersions(name, string(b)), nil
}

// pypiVersions reads versions out of a simple-index page's file names (name separators may be any
// of - _ . in any case: Foo.Bar-1.0.tar.gz).
func pypiVersions(name, page string) []string {
	parts := strings.Split(canonical(name), "-")
	for i := range parts {
		parts[i] = regexp.QuoteMeta(parts[i])
	}
	re := regexp.MustCompile(`(?i)^` + strings.Join(parts, `[-_.]+`) +
		`-([0-9][^-]*?)(?:-[^-]+-[^-]+-[^-]+\.whl|\.tar\.gz|\.zip)$`)
	seen := map[string]bool{}
	var out []string
	for _, m := range reSimpleLink.FindAllStringSubmatch(page, -1) {
		if v := re.FindStringSubmatch(m[3]); v != nil && !seen[v[1]] {
			seen[v[1]] = true
			out = append(out, v[1])
		}
	}
	return out
}

// SpecString is the CLI form of a release: npm:name@1.0.0 or pypi:name==1.0.0.
func SpecString(eco, name, version string) string {
	if eco == "npm" {
		return fmt.Sprintf("npm:%s@%s", name, version)
	}
	return fmt.Sprintf("pypi:%s==%s", name, version)
}

// ParseSpec reads npm:name@version or pypi:name==version.
func ParseSpec(s string) (eco, name, version string, err error) {
	eco, rest, ok := strings.Cut(s, ":")
	switch {
	case ok && eco == "npm":
		i := strings.LastIndex(rest, "@")
		if i > 0 {
			return eco, rest[:i], rest[i+1:], nil
		}
	case ok && eco == "pypi":
		if n, v, ok := strings.Cut(rest, "=="); ok && n != "" && v != "" {
			return eco, n, v, nil
		}
	}
	return "", "", "", fmt.Errorf("%q: want npm:name@version or pypi:name==version", s)
}
