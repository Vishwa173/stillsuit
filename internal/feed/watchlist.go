package feed

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// WatchList is the packages worth a full sandbox run, most downloaded first (§17.3).
type WatchList struct {
	Names     []string
	Downloads map[string]int64 // keyed by name (PyPI: canonical)
}

// Has reports whether name is on the list.
func (w *WatchList) Has(name string) bool { _, ok := w.Downloads[name]; return ok }

// Save writes "name<TAB>weekly-or-monthly downloads" lines.
func (w *WatchList) Save(file string) error {
	var b strings.Builder
	for _, n := range w.Names {
		fmt.Fprintf(&b, "%s\t%d\n", n, w.Downloads[n])
	}
	return os.WriteFile(file, []byte(b.String()), 0o644)
}

// LoadWatchList reads a file written by Save.
func LoadWatchList(file string) (*WatchList, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	w := &WatchList{Downloads: map[string]int64{}}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		name, n, _ := strings.Cut(strings.TrimSpace(sc.Text()), "\t")
		if name == "" || strings.HasPrefix(name, "#") {
			continue
		}
		d, _ := strconv.ParseInt(n, 10, 64)
		w.Names = append(w.Names, name)
		w.Downloads[name] = d
	}
	return w, sc.Err()
}

// TopNPM builds the top-n npm list: names from the npm-high-impact package's top-download list
// (sorted by downloads), counts from the downloads API. The bulk endpoint takes only unscoped names,
// so a scoped name gets the count of the unscoped name ranked just above it (an upper bound).
func TopNPM(ctx context.Context, n int) (*WatchList, error) {
	var meta struct {
		DistTags map[string]string `json:"dist-tags"`
		Versions map[string]struct {
			Dist struct{ Tarball string } `json:"dist"`
		} `json:"versions"`
	}
	if err := getJSON(ctx, NPMRegistry+"/npm-high-impact", &meta); err != nil {
		return nil, err
	}
	tgz, err := getBytes(ctx, meta.Versions[meta.DistTags["latest"]].Dist.Tarball, 64<<20)
	if err != nil {
		return nil, err
	}
	names, err := highImpactNames(tgz, n)
	if err != nil {
		return nil, err
	}
	w := &WatchList{Names: names, Downloads: map[string]int64{}}
	var batch []string
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		m := map[string]*struct{ Downloads int64 }{}
		if err := getJSON(ctx, "https://api.npmjs.org/downloads/point/last-week/"+strings.Join(batch, ","), &m); err != nil {
			return err
		}
		for k, v := range m {
			if v != nil {
				w.Downloads[k] = v.Downloads
			}
		}
		batch = batch[:0]
		return sleep(ctx, 300*time.Millisecond)
	}
	for _, name := range names {
		if !strings.HasPrefix(name, "@") {
			batch = append(batch, url.PathEscape(name))
			if len(batch) == 128 {
				if err := flush(); err != nil {
					return nil, err
				}
			}
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	var above int64
	for _, name := range names {
		if d, ok := w.Downloads[name]; ok && d > 0 {
			above = d
			continue
		}
		w.Downloads[name] = above
	}
	return w, nil
}

var reJSString = regexp.MustCompile(`^\s*'([^']+)',?\s*$`)

// highImpactNames reads lib/top-download.js out of the npm-high-impact tarball. It is parsed as
// text, never run.
func highImpactNames(tgz []byte, n int) ([]string, error) {
	gz, err := gzip.NewReader(bytes.NewReader(tgz))
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil, fmt.Errorf("npm-high-impact: no lib/top-download.js")
		}
		if err != nil {
			return nil, err
		}
		if h.Name != "package/lib/top-download.js" {
			continue
		}
		var names []string
		sc := bufio.NewScanner(io.LimitReader(tr, 16<<20))
		for sc.Scan() && len(names) < n {
			if m := reJSString.FindStringSubmatch(sc.Text()); m != nil {
				names = append(names, m[1])
			}
		}
		return names, sc.Err()
	}
}

// TopPyPI builds the top-n PyPI list from hugovk's top-pypi-packages (30-day download counts).
func TopPyPI(ctx context.Context, n int) (*WatchList, error) {
	var d struct {
		Rows []struct {
			Project   string `json:"project"`
			Downloads int64  `json:"download_count"`
		} `json:"rows"`
	}
	if err := getJSON(ctx, "https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json", &d); err != nil {
		return nil, err
	}
	w := &WatchList{Downloads: map[string]int64{}}
	for _, r := range d.Rows {
		if len(w.Names) == n {
			break
		}
		c := Canonical(r.Project)
		w.Names = append(w.Names, c)
		w.Downloads[c] = r.Downloads
	}
	if len(w.Names) == 0 {
		return nil, fmt.Errorf("top-pypi-packages: empty list")
	}
	return w, nil
}
