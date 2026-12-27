// Package static diffs a release against its previous version without running it (guide §18.2):
// install scripts, dependencies, added/changed files (entropy, binaries), rule hits limited to the
// changed files, and registry metadata (publisher, maintainers, provenance, repository).
package static

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Vishwa173/stillsuit/internal/fetch"
)

// Dep is a dependency that the new version adds.
type Dep struct {
	Name    string `json:"name"`
	Spec    string `json:"spec"`
	AgeDays int    `json:"age_days"` // days since the dependency was first published; -1 unknown
}

// Delta is everything that changed between two versions (guide §18.2, StaticDelta).
type Delta struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Old       string `json:"old"`
	New       string `json:"new"`
	OldKind   string `json:"old_kind"`
	NewKind   string `json:"new_kind"`

	ScriptsAdded   map[string]string    `json:"scripts_added,omitempty"`   // hook -> command (npm) or file -> sha (PyPI)
	ScriptsChanged map[string][2]string `json:"scripts_changed,omitempty"` // hook -> old, new
	ScriptsRemoved []string             `json:"scripts_removed,omitempty"`
	BuildBackend   *[2]string           `json:"build_backend_changed,omitempty"`
	DepsAdded      []Dep                `json:"deps_added,omitempty"`
	DepsRemoved    []string             `json:"deps_removed,omitempty"`

	FilesAdded   []FileInfo `json:"files_added,omitempty"`
	FilesChanged []FileInfo `json:"files_changed,omitempty"`
	FilesRemoved []string   `json:"files_removed,omitempty"`
	PthAdded     []string   `json:"pth_added,omitempty"`
	Binaries     []FileInfo `json:"binaries,omitempty"`   // added/changed files with a binary magic number
	Obfuscated   []FileInfo `json:"obfuscated,omitempty"` // added/changed with high entropy or very long lines
	RuleHits     []RuleHit  `json:"rule_hits,omitempty"`

	PublisherChange    *[2]string `json:"publisher_change,omitempty"`
	MaintainersChanged *[2]string `json:"maintainers_changed,omitempty"`
	ProvenanceLost     bool       `json:"provenance_lost,omitempty"`
	RepoChanged        *[2]string `json:"repository_changed,omitempty"`
	VersionJump        string     `json:"version_jump,omitempty"`
	SizeRatio          float64    `json:"size_ratio"`

	Skipped []fetch.Skipped `json:"skipped_entries,omitempty"` // archive entries the extractor refused
	Notes   []string        `json:"notes,omitempty"`           // scanners skipped or failed
}

// Thresholds for the obfuscation feature (normal source code is ~4.5 bits/byte).
const (
	highEntropy  = 5.8
	minEntropyAt = 2048 // bytes; tiny files have unreliable entropy
	longLine     = 5000
	maxScanSize  = 5 << 20
)

var npmHooks = []string{"preinstall", "install", "postinstall", "prepare"}

// Options tune Diff.
type Options struct {
	Rules    []*Rule
	Scanners Scanners // Semgrep/YARA rule dirs; empty = regex rules only
	Regs     fetch.Registries
	DepAges  bool // look up added npm dependencies' age (network)
}

// Diff compares two fetched artifacts; workdir receives the extracted trees. A nil old means the
// package has no baseline (a new package, guide §25.1 set N): everything in it counts as added.
func Diff(old, new *fetch.Artifact, workdir string, o Options) (*Delta, error) {
	noOld := old == nil
	if noOld {
		old = &fetch.Artifact{Ecosystem: new.Ecosystem, Name: new.Name}
	}
	d := &Delta{Ecosystem: new.Ecosystem, Name: new.Name, Old: old.Version, New: new.Version, OldKind: old.Kind, NewKind: new.Kind}
	oldDir, newDir := filepath.Join(workdir, "old"), filepath.Join(workdir, "new")
	for _, x := range []struct {
		a   *fetch.Artifact
		dir string
	}{{old, oldDir}, {new, newDir}} {
		os.RemoveAll(x.dir)
		if x.a.File == "" { // no baseline: an empty tree
			if err := os.MkdirAll(x.dir, 0o755); err != nil {
				return nil, err
			}
			continue
		}
		sk, err := fetch.Extract(x.a.File, x.dir, x.a.Kind != "wheel", fetch.DefaultLimits)
		if err != nil {
			return nil, fmt.Errorf("extract %s %s: %w", x.a.Name, x.a.Version, err)
		}
		if x.a == new {
			d.Skipped = sk
		}
	}
	if old.Size > 0 {
		d.SizeRatio = float64(new.Size) / float64(old.Size)
	}
	if err := d.files(oldDir, newDir, o.Rules, o.Scanners); err != nil {
		return nil, err
	}
	switch new.Ecosystem {
	case "npm":
		if err := d.npmManifest(oldDir, newDir, o); err != nil {
			return nil, err
		}
		d.npmMetadata(old.NPM, new.NPM)
	case "pypi":
		d.pypiManifest(oldDir, newDir)
	}
	d.VersionJump = versionJump(old.Version, new.Version)
	return d, nil
}

func (d *Delta) files(oldDir, newDir string, rules []*Rule, sc Scanners) error {
	oldFiles, err := walk(oldDir, d.Old)
	if err != nil {
		return err
	}
	newFiles, err := walk(newDir, d.New)
	if err != nil {
		return err
	}
	paths := make([]string, 0, len(newFiles))
	for p := range newFiles {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	var targets []scanTarget
	for _, p := range paths {
		oldF, existed := oldFiles[p]
		newF := newFiles[p]
		if existed && oldF.sum == newF.sum {
			continue
		}
		b, err := os.ReadFile(filepath.Join(newDir, filepath.FromSlash(newF.rel)))
		if err != nil {
			return err
		}
		fi := describe(p, b)
		if existed {
			d.FilesChanged = append(d.FilesChanged, fi)
		} else {
			d.FilesAdded = append(d.FilesAdded, fi)
			if strings.HasSuffix(p, ".pth") {
				d.PthAdded = append(d.PthAdded, p)
			}
		}
		if fi.Binary != "" {
			d.Binaries = append(d.Binaries, fi)
		}
		oldPath := ""
		if existed {
			oldPath = filepath.Join(oldDir, filepath.FromSlash(oldF.rel))
		}
		if obfuscated(fi) && (!existed || !obfuscatedFile(oldPath)) {
			d.Obfuscated = append(d.Obfuscated, fi)
		}
		if fi.Size <= maxScanSize {
			t := scanTarget{key: p, newRel: newF.rel}
			if existed {
				t.oldRel = oldF.rel
			}
			targets = append(targets, t) // YARA also sees binaries
		}
		if fi.Binary == "" && fi.Size <= maxScanSize {
			hits := scan(rules, d.Ecosystem, p, b)
			if existed && len(hits) > 0 {
				hits = newHits(hits, rules, d.Ecosystem, p, oldPath)
			}
			d.RuleHits = append(d.RuleHits, hits...)
		}
	}
	d.external(sc, oldDir, newDir, targets)
	for p := range oldFiles {
		if _, ok := newFiles[p]; !ok {
			d.FilesRemoved = append(d.FilesRemoved, p)
		}
	}
	sort.Strings(d.FilesRemoved)
	return nil
}

// newHits keeps the hits of a changed file whose rule matches more often than in the old file:
// a version bump touches files without adding anything risky to them.
func newHits(hits []RuleHit, rules []*Rule, eco, rel, oldFile string) []RuleHit {
	ob, err := os.ReadFile(oldFile)
	if err != nil {
		return hits
	}
	before := map[string]int{}
	for _, h := range scan(rules, eco, rel, ob) {
		before[h.Rule] = h.Count
	}
	var out []RuleHit
	for _, h := range hits {
		if h.Count > before[h.Rule] {
			h.Count -= before[h.Rule]
			out = append(out, h)
		}
	}
	return out
}

// obfuscated: a code file that is dense (high entropy) or has very long lines (packed/minified).
func obfuscated(fi FileInfo) bool {
	return fi.Binary == "" && isCode(fi.Path) &&
		(fi.Size >= minEntropyAt && fi.Entropy >= highEntropy || fi.MaxLine >= longLine)
}

func obfuscatedFile(path string) bool {
	b, err := os.ReadFile(path)
	return err == nil && obfuscated(describe(filepath.Base(path), b))
}

func isCode(p string) bool {
	for _, e := range []string{".js", ".cjs", ".mjs", ".ts", ".py", ".pth", ".sh"} {
		if strings.HasSuffix(p, e) {
			return true
		}
	}
	return false
}

type pkgJSON struct {
	Scripts map[string]string `json:"scripts"`
	Deps    map[string]string `json:"dependencies"`
	OptDeps map[string]string `json:"optionalDependencies"`
}

func readPkgJSON(dir string) (pkgJSON, error) {
	var p pkgJSON
	b, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err != nil {
		return p, err
	}
	return p, json.Unmarshal(b, &p)
}

func (d *Delta) npmManifest(oldDir, newDir string, o Options) error {
	op, err := readPkgJSON(oldDir)
	if errors.Is(err, os.ErrNotExist) && d.Old == "" {
		err = nil // no baseline: every hook and dependency is new
	}
	if err != nil {
		return fmt.Errorf("old package.json: %w", err)
	}
	np, err := readPkgJSON(newDir)
	if err != nil {
		return fmt.Errorf("new package.json: %w", err)
	}
	for _, h := range npmHooks {
		o, n := op.Scripts[h], np.Scripts[h]
		switch {
		case o == "" && n != "":
			if d.ScriptsAdded == nil {
				d.ScriptsAdded = map[string]string{}
			}
			d.ScriptsAdded[h] = n
		case o != "" && n == "":
			d.ScriptsRemoved = append(d.ScriptsRemoved, h)
		case o != n:
			if d.ScriptsChanged == nil {
				d.ScriptsChanged = map[string][2]string{}
			}
			d.ScriptsChanged[h] = [2]string{o, n}
		}
	}
	oldDeps, newDeps := merge(op.Deps, op.OptDeps), merge(np.Deps, np.OptDeps)
	for _, name := range sortedKeys(newDeps) {
		if _, ok := oldDeps[name]; !ok {
			dep := Dep{Name: name, Spec: newDeps[name], AgeDays: -1}
			if o.DepAges {
				dep.AgeDays = npmAge(o.Regs.NPM, name)
			}
			d.DepsAdded = append(d.DepsAdded, dep)
		}
	}
	for _, name := range sortedKeys(oldDeps) {
		if _, ok := newDeps[name]; !ok {
			d.DepsRemoved = append(d.DepsRemoved, name)
		}
	}
	return nil
}

func npmAge(reg, name string) int {
	p, err := fetch.Packument(reg, name)
	if err != nil {
		return -1
	}
	var times map[string]time.Time
	if json.Unmarshal(p["time"], &times) != nil || times["created"].IsZero() {
		return -1
	}
	return int(time.Since(times["created"]).Hours() / 24)
}

func (d *Delta) npmMetadata(o, n *fetch.NPMVersion) {
	if o == nil || n == nil {
		return
	}
	if o.NPMUser != nil && n.NPMUser != nil && o.NPMUser.Name != n.NPMUser.Name {
		d.PublisherChange = &[2]string{o.NPMUser.Name, n.NPMUser.Name}
	}
	if a, b := names(o.Maint), names(n.Maint); a != b {
		d.MaintainersChanged = &[2]string{a, b}
	}
	has := func(r json.RawMessage) bool { return len(r) > 0 && string(r) != "null" }
	d.ProvenanceLost = has(o.Dist.Attestations) && !has(n.Dist.Attestations)
	if a, b := repoURL(o.Repo), repoURL(n.Repo); a != b {
		d.RepoChanged = &[2]string{a, b}
	}
}

func names(m []struct{ Name string }) string {
	var s []string
	for _, x := range m {
		s = append(s, x.Name)
	}
	sort.Strings(s)
	return strings.Join(s, ",")
}

func repoURL(r json.RawMessage) string {
	var s string
	if json.Unmarshal(r, &s) == nil {
		return s
	}
	var o struct{ URL string }
	json.Unmarshal(r, &o)
	return o.URL
}

var reBackend = regexp.MustCompile(`(?m)^\s*build-backend\s*=\s*["']([^"']+)["']`)

func (d *Delta) pypiManifest(oldDir, newDir string) {
	// install-time code: setup.py runs when an sdist is installed
	for _, f := range []string{"setup.py"} {
		o, oerr := os.ReadFile(filepath.Join(oldDir, f))
		n, nerr := os.ReadFile(filepath.Join(newDir, f))
		switch {
		case oerr != nil && nerr == nil:
			if d.ScriptsAdded == nil {
				d.ScriptsAdded = map[string]string{}
			}
			d.ScriptsAdded[f] = describe(f, n).SHA256
		case oerr == nil && nerr != nil:
			d.ScriptsRemoved = append(d.ScriptsRemoved, f)
		case oerr == nil && !bytes.Equal(o, n):
			if d.ScriptsChanged == nil {
				d.ScriptsChanged = map[string][2]string{}
			}
			d.ScriptsChanged[f] = [2]string{describe(f, o).SHA256, describe(f, n).SHA256}
		}
	}
	backend := func(dir string) string {
		b, _ := os.ReadFile(filepath.Join(dir, "pyproject.toml"))
		if m := reBackend.FindSubmatch(b); m != nil {
			return string(m[1])
		}
		return ""
	}
	if a, b := backend(oldDir), backend(newDir); a != b {
		d.BuildBackend = &[2]string{a, b}
	}
	oldReq, newReq := requires(oldDir), requires(newDir)
	for _, name := range sortedKeys(newReq) {
		if _, ok := oldReq[name]; !ok {
			d.DepsAdded = append(d.DepsAdded, Dep{Name: name, Spec: newReq[name], AgeDays: -1})
		}
	}
	for _, name := range sortedKeys(oldReq) {
		if _, ok := newReq[name]; !ok {
			d.DepsRemoved = append(d.DepsRemoved, name)
		}
	}
}

var reReqName = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)`)

// requires reads Requires-Dist from a wheel's METADATA or an sdist's PKG-INFO.
func requires(dir string) map[string]string {
	out := map[string]string{}
	files, _ := filepath.Glob(filepath.Join(dir, "*.dist-info", "METADATA"))
	files = append(files, filepath.Join(dir, "PKG-INFO"))
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(fh)
		for sc.Scan() {
			l := sc.Text()
			if l == "" { // end of headers
				break
			}
			if v, ok := strings.CutPrefix(l, "Requires-Dist:"); ok {
				v = strings.TrimSpace(v)
				if m := reReqName.FindString(v); m != "" {
					out[strings.ToLower(strings.NewReplacer("_", "-", ".", "-").Replace(m))] = v
				}
			}
		}
		fh.Close()
		if len(out) > 0 {
			break
		}
	}
	return out
}

// versionJump describes unusual version moves: a major jump of 2+, or going backwards.
func versionJump(old, new string) string {
	o, n := semver(old), semver(new)
	if o == nil || n == nil {
		return ""
	}
	switch {
	case slices.Compare(n, o) < 0:
		return fmt.Sprintf("backwards (%s -> %s)", old, new)
	case n[0]-o[0] >= 2:
		return fmt.Sprintf("major +%d (%s -> %s)", n[0]-o[0], old, new)
	}
	return ""
}

func semver(v string) []int {
	parts := strings.SplitN(strings.SplitN(v, "-", 2)[0], ".", 3)
	if len(parts) < 2 {
		return nil
	}
	var out []int
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil
		}
		out = append(out, n)
	}
	for len(out) < 3 {
		out = append(out, 0)
	}
	return out
}

func merge(a, b map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

func sortedKeys(m map[string]string) []string {
	k := make([]string, 0, len(m))
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}
