package profile

import (
	"path"
	"regexp"
	"strings"
)

// Normaliser rewrites paths so that two runs (and two versions) of a package compare equal
// (guide §21.2): ~ for the home, $PKG for the package's own files, $DEP(name) for dependencies,
// $VER for version strings, $RAND for random temp names, $PID for process IDs.
type Normaliser struct {
	Ecosystem string   // npm | pypi
	Package   string   // npm package name, or PyPI distribution name
	Modules   []string // PyPI: top-level import names of the package
}

const home = "/home/dev"

var (
	reVersion   = regexp.MustCompile(`\d+\.\d+\.\d+(?:-[0-9A-Za-z]+(?:\.[0-9A-Za-z]+)*)?`) // 1.2.3, 1.0.0-rc.1
	reUUID      = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	reTmpName   = regexp.MustCompile(`^\.?tmp[-_.]?[A-Za-z0-9_]{6,}$`) // Python tempfile, ".tmp-xxxx"
	reProcPID   = regexp.MustCompile(`^/proc/\d+(/|$)`)
	reTokenSep  = regexp.MustCompile(`[-_.]`)
	reSitePkgs  = regexp.MustCompile(`^/work/venv/lib/python[0-9.]+/site-packages/([^/]+)(.*)$`)
	reNodeMods  = regexp.MustCompile(`^(/work/app(?:/node_modules/(?:@[^/]+/)?[^/]+)*)/node_modules/((?:@[^/]+/)?[^/]+)(.*)$`)
	rePipPrefix = regexp.MustCompile(`^(pip-[a-z-]+-|pip-)`)
)

// Path normalises an absolute path. Relative paths are only cleaned up.
func (n *Normaliser) Path(p string) string {
	if p == "" {
		return p
	}
	if !strings.HasPrefix(p, "/") {
		return n.segments(p)
	}
	p = path.Clean(p)
	// Debian: /bin and /sbin are symlinks into /usr
	for _, d := range []string{"/bin/", "/sbin/", "/lib/", "/lib64/"} {
		if strings.HasPrefix(p, d) {
			p = "/usr" + p
		}
	}
	p = reProcPID.ReplaceAllString(p, "/proc/$$PID$1")

	switch n.Ecosystem {
	case "npm":
		if m := reNodeMods.FindStringSubmatch(p); m != nil {
			name, rest := m[2], m[3]
			if name == n.Package && m[1] == "/work/app" {
				return "$PKG" + n.segments(rest)
			}
			if name == ".bin" {
				return "$BIN" + n.segments(rest)
			}
			return "$DEP(" + name + ")" + n.segments(rest)
		}
	case "pypi":
		if m := reSitePkgs.FindStringSubmatch(p); m != nil {
			top, rest := m[1], m[2]
			if strings.HasSuffix(top, ".dist-info") || strings.HasSuffix(top, ".egg-info") {
				dist := strings.SplitN(top, "-", 2)[0]
				if canonical(dist) == canonical(n.Package) {
					return "$PKG.dist-info" + n.segments(rest)
				}
				return "$DEP(" + canonical(dist) + ").dist-info" + n.segments(rest)
			}
			mod := strings.SplitN(top, ".", 2)[0] // yaml/, six.py, _yaml.cpython-312-x86_64-linux-gnu.so
			for _, own := range n.Modules {
				if mod == own {
					return "$PKG" + n.segments(rest)
				}
			}
			return "$DEP(" + mod + ")" + n.segments(rest)
		}
	}

	if p == home || strings.HasPrefix(p, home+"/") {
		return "~" + n.segments(p[len(home):])
	}
	if strings.HasPrefix(p, "/tmp/") {
		rest := p[len("/tmp/"):]
		first, tail, _ := strings.Cut(rest, "/")
		if tail != "" {
			tail = "/" + tail
		}
		return "/tmp/" + tmpName(first) + n.segments(tail)
	}
	return n.segments(p)
}

// tmpName replaces the random part of a top-level /tmp name: pip-install-q7_1t9rx -> pip-install-$RAND.
func tmpName(s string) string {
	if reUUID.MatchString(s) {
		return reUUID.ReplaceAllString(s, "$$RAND")
	}
	if reTmpName.MatchString(s) {
		return "tmp$RAND"
	}
	if m := rePipPrefix.FindString(s); m != "" {
		return m + "$RAND"
	}
	if i := strings.LastIndexAny(s, "-_"); i >= 0 && len(s)-i-1 >= 5 {
		return s[:i+1] + "$RAND"
	}
	return randToken(s)
}

// segments normalises each path segment: versions, UUIDs, temp names, random-looking tokens.
func (n *Normaliser) segments(p string) string {
	parts := strings.Split(p, "/")
	for i, s := range parts {
		if s == "" || strings.HasPrefix(s, "$") {
			continue
		}
		s = reVersion.ReplaceAllString(s, "$$VER")
		s = reUUID.ReplaceAllString(s, "$$RAND")
		if reTmpName.MatchString(s) {
			s = "tmp$RAND"
		}
		parts[i] = splitTokens(s)
	}
	return strings.Join(parts, "/")
}

func splitTokens(s string) string {
	idx := reTokenSep.FindAllStringIndex(s, -1)
	var b strings.Builder
	prev := 0
	for _, m := range idx {
		b.WriteString(randToken(s[prev:m[0]]))
		b.WriteString(s[m[0]:m[1]])
		prev = m[1]
	}
	b.WriteString(randToken(s[prev:]))
	return b.String()
}

// randToken returns $RAND for tokens that look generated: long digit runs (PIDs, timestamps),
// hashes, and letter+digit mixes of 8+ characters.
func randToken(t string) string {
	if t == "" || strings.Contains(t, "$") {
		return t
	}
	var digits, letters int
	hexOnly := true
	for _, c := range t {
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			letters++
			if !(c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				hexOnly = false
			}
		default:
			return t
		}
	}
	switch {
	case letters == 0 && digits >= 4:
		return "$N"
	case hexOnly && len(t) >= 12 && digits > 0:
		return "$RAND"
	case len(t) >= 8 && digits >= 2 && letters >= 2:
		return "$RAND"
	}
	return t
}

// canonical is the PEP 503 normalised project name.
func canonical(s string) string {
	return strings.ToLower(regexp.MustCompile(`[-_.]+`).ReplaceAllString(s, "-"))
}

// DNSName normalises a queried name: lower case, no trailing dot, random labels as $RAND.
func DNSName(name string) string {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	labels := strings.Split(name, ".")
	for i, l := range labels {
		labels[i] = randToken(l)
	}
	return strings.Join(labels, ".")
}
