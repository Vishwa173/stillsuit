package static

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Scanners are the external rule engines run over added/changed files (guide §22: regex, Semgrep
// and YARA). Each is optional: an empty directory or a missing binary skips it with a note.
type Scanners struct {
	SemgrepDir string // rules/semgrep: *.yaml
	YaraDir    string // rules/yara: *.yar
}

// scanTarget is one added or changed file: its report path, its path in the new tree and, if it
// changed, its path in the old tree.
type scanTarget struct{ key, newRel, oldRel string }

const externalTimeout = 3 * time.Minute

// external runs Semgrep and YARA over the targets. Like the regex rules, a changed file only counts
// if a rule matches it more often than the old file.
func (d *Delta) external(sc Scanners, oldDir, newDir string, targets []scanTarget) {
	if len(targets) == 0 {
		return
	}
	type engine struct {
		name string
		dir  string
		run  func(dir, base string, rels []string) (map[string][]RuleHit, error)
	}
	for _, e := range []engine{{"semgrep", sc.SemgrepDir, runSemgrep}, {"yara", sc.YaraDir, runYara}} {
		if e.dir == "" {
			continue
		}
		if _, err := exec.LookPath(e.name); err != nil {
			d.Notes = append(d.Notes, e.name+" not installed: its rules were skipped")
			continue
		}
		var newRels, oldRels []string
		for _, t := range targets {
			newRels = append(newRels, t.newRel)
			if t.oldRel != "" {
				oldRels = append(oldRels, t.oldRel)
			}
		}
		newHits, err := e.run(e.dir, newDir, newRels)
		if err != nil {
			d.Notes = append(d.Notes, fmt.Sprintf("%s failed: %v", e.name, err))
			continue
		}
		oldHits := map[string][]RuleHit{}
		if len(oldRels) > 0 {
			if oldHits, err = e.run(e.dir, oldDir, oldRels); err != nil {
				d.Notes = append(d.Notes, fmt.Sprintf("%s (old version) failed: %v", e.name, err))
				continue
			}
		}
		for _, t := range targets {
			before := map[string]int{}
			for _, h := range oldHits[t.oldRel] {
				before[h.Rule] = h.Count
			}
			for _, h := range newHits[t.newRel] {
				if t.oldRel != "" && h.Count <= before[h.Rule] {
					continue
				}
				h.File = t.key
				d.RuleHits = append(d.RuleHits, h)
			}
		}
	}
}

// ruleFiles lists dir's files with one of the extensions, sorted.
func ruleFiles(dir string, exts ...string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		for _, x := range exts {
			if !e.IsDir() && strings.HasSuffix(e.Name(), x) {
				out = append(out, filepath.Join(dir, e.Name()))
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

// runSemgrep scans rels (relative to base) and returns hits per rel path, one per rule per file.
func runSemgrep(dir, base string, rels []string) (map[string][]RuleHit, error) {
	cfgs, err := ruleFiles(dir, ".yaml", ".yml")
	if err != nil || len(cfgs) == 0 {
		return nil, fmt.Errorf("no semgrep rules in %s", dir)
	}
	args := []string{"scan", "--json", "--quiet", "--metrics=off", "--disable-version-check",
		"--no-git-ignore", "--timeout", "30"}
	for _, c := range cfgs {
		abs, _ := filepath.Abs(c)
		args = append(args, "--config", abs)
	}
	args = append(args, "--")
	args = append(args, rels...)
	out, err := runIn(base, "semgrep", args...)
	if err != nil && len(out) == 0 {
		return nil, err
	}
	var res struct {
		Results []struct {
			CheckID string `json:"check_id"`
			Path    string `json:"path"`
			Start   struct {
				Line int `json:"line"`
			} `json:"start"`
			Extra struct {
				Severity string         `json:"severity"`
				Lines    string         `json:"lines"`
				Metadata map[string]any `json:"metadata"`
			} `json:"extra"`
		} `json:"results"`
	}
	if err := json.Unmarshal(out, &res); err != nil {
		return nil, fmt.Errorf("semgrep output: %w", err)
	}
	hits := map[string][]RuleHit{}
	idx := map[[2]string]int{}
	for _, r := range res.Results {
		id := r.CheckID[strings.LastIndex(r.CheckID, ".")+1:] // config paths prefix the id
		k := [2]string{r.Path, id}
		if i, ok := idx[k]; ok {
			hits[r.Path][i].Count++
			continue
		}
		sev := map[string]string{"ERROR": "high", "WARNING": "medium", "INFO": "low"}[r.Extra.Severity]
		meta := func(k string) string {
			if v, ok := r.Extra.Metadata[k].(string); ok {
				return v
			}
			return ""
		}
		if s := meta("severity"); s != "" {
			sev = s
		}
		idx[k] = len(hits[r.Path])
		hits[r.Path] = append(hits[r.Path], RuleHit{Rule: "semgrep:" + id, Severity: sev,
			Category: meta("category"), Attack: meta("attack"),
			Line: r.Start.Line, Snippet: lineOf(filepath.Join(base, r.Path), r.Start.Line), Count: 1})
	}
	return hits, nil
}

// runYara scans rels with every rule file and returns hits per rel path; Count is the number of
// string matches. Rule metadata: severity, category, attack.
func runYara(dir, base string, rels []string) (map[string][]RuleHit, error) {
	rules, err := ruleFiles(dir, ".yar", ".yara")
	if err != nil || len(rules) == 0 {
		return nil, fmt.Errorf("no yara rules in %s", dir)
	}
	list, err := os.CreateTemp("", "stillsuit-yara-*.txt")
	if err != nil {
		return nil, err
	}
	defer os.Remove(list.Name())
	for _, r := range rels {
		fmt.Fprintln(list, r)
	}
	list.Close()
	args := []string{"-w", "-s", "-m", "--scan-list"}
	for _, r := range rules {
		abs, _ := filepath.Abs(r)
		args = append(args, abs)
	}
	args = append(args, list.Name())
	out, err := runIn(base, "yara", args...)
	if err != nil {
		return nil, err
	}
	return parseYara(out), nil
}

// parseYara reads `yara -s -m` output:
//
//	RULE [severity="high",category="x"] path
//	0x1a:$s1: matched text
func parseYara(out []byte) map[string][]RuleHit {
	hits := map[string][]RuleHit{}
	var cur *RuleHit
	var curPath string
	flush := func() {
		if cur != nil {
			hits[curPath] = append(hits[curPath], *cur)
		}
		cur = nil
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	for sc.Scan() {
		l := sc.Text()
		if strings.HasPrefix(l, "0x") {
			if cur != nil {
				if cur.Count == 0 {
					if p := strings.SplitN(l, ":", 3); len(p) == 3 {
						cur.Snippet = oneLine(p[2])
					}
				}
				cur.Count++
			}
			continue
		}
		flush()
		name, rest, ok := strings.Cut(l, " ")
		if !ok {
			continue
		}
		meta := map[string]string{}
		if strings.HasPrefix(rest, "[") {
			end := strings.Index(rest, "] ")
			if end < 0 {
				continue
			}
			for _, kv := range strings.Split(rest[1:end], ",") {
				if k, v, ok := strings.Cut(kv, "="); ok {
					meta[k] = strings.Trim(v, `"`)
				}
			}
			rest = rest[end+2:]
		}
		curPath = rest
		cur = &RuleHit{Rule: "yara:" + name, Severity: meta["severity"], Category: meta["category"],
			Attack: meta["attack"]}
		if cur.Severity == "" {
			cur.Severity = "medium"
		}
	}
	flush()
	for p, hs := range hits { // a rule with only a condition (no strings) still counts once
		for i := range hs {
			hs[i].Count = max(hs[i].Count, 1)
		}
		hits[p] = hs
	}
	return hits
}

func runIn(dir, name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	done := make(chan struct{})
	var out []byte
	var err error
	go func() { out, err = cmd.Output(); close(done) }()
	select {
	case <-done:
	case <-time.After(externalTimeout):
		cmd.Process.Kill()
		<-done
		return nil, fmt.Errorf("%s timed out", name)
	}
	if err != nil {
		return out, fmt.Errorf("%s: %v: %s", name, err, oneLine(stderr.String()))
	}
	return out, nil
}

// lineOf returns line n (1-based) of file, shortened: Semgrep's own "lines" field says "requires
// login" in the open-source CLI.
func lineOf(file string, n int) string {
	f, err := os.Open(file)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), maxScanSize)
	for i := 1; sc.Scan(); i++ {
		if i == n {
			return oneLine(sc.Text())
		}
	}
	return ""
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
