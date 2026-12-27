// Package dataset builds the evaluation sets of guide §25.1 and freezes their dev/test splits:
//
//	H  hijacked updates: compromised versions of real packages, each with the benign version before it
//	N  new malicious packages: published to do harm, no baseline (absolute rules + static only)
//	B  benign updates: real releases of watch-list packages from one fixed month
//
// Only metadata is read here (dataset paths, manifests, registry release dates). Sample contents are
// never fetched outside the lab VM (guide §12 rules 1 and 4).
package dataset

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// Sample is one zip in the Datadog malicious-software-packages dataset.
type Sample struct {
	Eco     string // npm | pypi
	Label   string // compromised_lib | malicious_intent
	Name    string // registry name (@scope/name for scoped npm packages)
	Version string
	Found   time.Time // discovery date from the file name, not the publish date
	Path    string    // repo path: samples/<eco>/<label>/<dir>/<version>/<date>-<name>-v<version>.zip
}

var reSample = regexp.MustCompile(`^samples/(npm|pypi)/(compromised_lib|malicious_intent)/([^/]+)/([^/]+)/(\d{4}-\d{2}-\d{2})-[^/]*\.zip$`)

// ParsePaths reads `git ls-tree -r --name-only` output of the dataset repo. Paths that are not
// npm/PyPI samples (IDE extensions, AI skills, manifests) are ignored.
func ParsePaths(r io.Reader) ([]Sample, error) {
	var out []Sample
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		m := reSample.FindStringSubmatch(strings.TrimSpace(sc.Text()))
		if m == nil {
			continue
		}
		d, err := time.Parse("2006-01-02", m[5])
		if err != nil {
			continue
		}
		out = append(out, Sample{Eco: m[1], Label: m[2], Name: dirName(m[1], m[3]), Version: m[4], Found: d, Path: m[0]})
	}
	return out, sc.Err()
}

// dirName undoes the dataset's directory naming: a scoped npm package @ctrl/tinycolor is stored as
// "@ctrl@tinycolor".
func dirName(eco, dir string) string {
	if eco == "npm" && strings.HasPrefix(dir, "@") {
		if i := strings.Index(dir[1:], "@"); i >= 0 {
			return dir[:i+1] + "/" + dir[i+2:]
		}
	}
	return dir
}

// Manifest is a dataset manifest.json: name -> nil (every version malicious) or the bad versions.
type Manifest map[string][]string

// ParseManifest reads a manifest.json. JSON null becomes a nil slice with the key present.
func ParseManifest(b []byte) (Manifest, error) {
	var raw map[string]*[]string
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	m := make(Manifest, len(raw))
	for k, v := range raw {
		if v == nil {
			m[k] = nil
		} else {
			m[k] = *v
		}
	}
	return m, nil
}

// Malicious reports whether the manifest marks name@version as malicious.
func (m Manifest) Malicious(name, version string) bool {
	vs, ok := m[name]
	if !ok {
		return false
	}
	return vs == nil || slices.Contains(vs, version)
}

// Campaigns groups hijacked samples into campaigns by discovery date, per ecosystem: samples found
// within gapDays of the previous one join its cluster. Big waves (Shai-Hulud: hundreds of packages
// over three days) become one campaign, so a per-campaign split keeps a wave entirely in dev or in
// test. The ID is "<eco>-<first date>". Returns sample index -> campaign ID.
func Campaigns(ss []Sample, gapDays int) map[int]string {
	byEco := map[string][]int{}
	for i, s := range ss {
		byEco[s.Eco] = append(byEco[s.Eco], i)
	}
	out := map[int]string{}
	for eco, idx := range byEco {
		sort.SliceStable(idx, func(a, b int) bool { return ss[idx[a]].Found.Before(ss[idx[b]].Found) })
		var id string
		var last time.Time
		for _, i := range idx {
			if id == "" || ss[i].Found.Sub(last) > time.Duration(gapDays)*24*time.Hour {
				id = fmt.Sprintf("%s-%s", eco, ss[i].Found.Format("2006-01-02"))
			}
			last = ss[i].Found
			out[i] = id
		}
	}
	return out
}
