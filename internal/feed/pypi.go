package feed

import (
	"context"
	"encoding/xml"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/Vishwa173/stillsuit/internal/fetch"
)

// Default PyPI endpoints.
const (
	PyPIRSSURL = "https://pypi.org/rss/updates.xml"
	PyPIJSON   = "https://pypi.org/pypi"
)

// PyPIRSS polls the global updates feed (the latest 100 uploads, about 13 minutes' worth when
// measured in Dec 2026, so once a minute is safe) and, every SweepEvery, walks the watch-list
// through the JSON API to catch anything the feed missed while the watcher was down (§17.2).
type PyPIRSS struct {
	RSS, JSON  string
	Watch      Filter
	Names      []string      // the watch-list, for the sweep
	Interval   time.Duration // default 1m
	SweepEvery time.Duration // default 6h
	SweepBatch int           // projects per Next call during a sweep (default 50)

	last      time.Time // newest pubDate processed
	polled    time.Time
	sweepAt   time.Time // when the current sweep started; zero: none running
	sweepPos  int
	lastSweep time.Time
	Items     int64 // RSS items seen, for the soak log
}

// Name implements Feed.
func (f *PyPIRSS) Name() string { return "pypi-rss" }

// Checkpoint implements Feed: "<newest pubDate>|<last full sweep>".
func (f *PyPIRSS) Checkpoint() string {
	return f.last.UTC().Format(time.RFC3339) + "|" + f.lastSweep.UTC().Format(time.RFC3339)
}

// Resume restores a checkpoint; empty starts from now with a sweep due in SweepEvery.
func (f *PyPIRSS) Resume(cp string) {
	f.last, f.lastSweep = time.Now(), time.Now()
	a, b, _ := strings.Cut(cp, "|")
	if t, err := time.Parse(time.RFC3339, a); err == nil {
		f.last = t
	}
	if t, err := time.Parse(time.RFC3339, b); err == nil {
		f.lastSweep = t
	}
}

type rss struct {
	Items []struct {
		Title   string `xml:"title"`
		PubDate string `xml:"pubDate"`
	} `xml:"channel>item"`
}

// Next implements Feed: one RSS poll, or one batch of the sweep.
func (f *PyPIRSS) Next(ctx context.Context) ([]Release, error) {
	if f.last.IsZero() {
		f.Resume("")
	}
	if f.sweepAt.IsZero() && time.Since(f.lastSweep) >= orDefault(f.SweepEvery, 6*time.Hour) {
		f.sweepAt, f.sweepPos = time.Now(), 0
	}
	if !f.sweepAt.IsZero() && time.Until(f.polled.Add(orDefault(f.Interval, time.Minute))) > 0 {
		return f.sweep(ctx)
	}
	if err := sleep(ctx, time.Until(f.polled.Add(orDefault(f.Interval, time.Minute)))); err != nil {
		return nil, err
	}
	f.polled = time.Now()
	b, err := getBytes(ctx, orStr(f.RSS, PyPIRSSURL), 16<<20)
	if err != nil {
		return nil, err
	}
	var doc rss
	if err := xml.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	newest := f.last
	var out []Release
	for _, it := range doc.Items {
		f.Items++
		t, err := http.ParseTime(it.PubDate)
		if err != nil || !t.After(f.last) {
			continue
		}
		if t.After(newest) {
			newest = t
		}
		name, ver, ok := strings.Cut(strings.TrimSpace(it.Title), " ")
		if !ok || !f.Watch(Canonical(name)) || fetch.Prerelease("pypi", ver) {
			continue
		}
		rs, err := PyPIReleases(ctx, orStr(f.JSON, PyPIJSON), name, ver, time.Time{})
		if err != nil {
			return out, err // f.last not advanced: retried next poll
		}
		out = append(out, rs...)
	}
	f.last = newest
	return out, nil
}

func (f *PyPIRSS) sweep(ctx context.Context) ([]Release, error) {
	n := f.SweepBatch
	if n == 0 {
		n = 50
	}
	since := f.lastSweep.Add(-time.Hour) // overlap; the queue drops duplicates
	var out []Release
	for ; n > 0 && f.sweepPos < len(f.Names); n-- {
		rs, err := PyPIReleases(ctx, orStr(f.JSON, PyPIJSON), f.Names[f.sweepPos], "", since)
		f.sweepPos++
		if err != nil {
			continue // a removed project shouldn't stop the sweep
		}
		out = append(out, rs...)
	}
	if f.sweepPos >= len(f.Names) {
		f.lastSweep, f.sweepAt = f.sweepAt, time.Time{}
	}
	return out, nil
}

var reCanon = regexp.MustCompile(`[-_.]+`)

// Canonical is a PyPI project name normalised per PEP 503.
func Canonical(s string) string { return strings.ToLower(reCanon.ReplaceAllString(s, "-")) }

func orStr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

type pypiFile struct {
	PackageType string            `json:"packagetype"`
	Size        int64             `json:"size"`
	Uploaded    time.Time         `json:"upload_time_iso_8601"`
	Yanked      bool              `json:"yanked"`
	URL         string            `json:"url"`
	Digests     map[string]string `json:"digests"`
}

// PyPIReleases reads a project's JSON and returns version (or, if empty, every non-pre-release
// version first uploaded after since), each with its previous version's facts.
func PyPIReleases(ctx context.Context, api, name, version string, since time.Time) ([]Release, error) {
	var p struct {
		Info struct {
			Name string `json:"name"`
		} `json:"info"`
		Releases map[string][]pypiFile `json:"releases"`
	}
	if err := getJSON(ctx, api+"/"+url.PathEscape(Canonical(name))+"/json", &p); err != nil {
		return nil, err
	}
	var versions []string
	for v, files := range p.Releases {
		if len(files) > 0 {
			versions = append(versions, v)
		}
	}
	var out []Release
	for _, v := range versions {
		if version != "" && v != version {
			continue
		}
		r, ok := pypiRelease(p.Info.Name, v, p.Releases[v])
		if !ok || (version == "" && (!r.Published.After(since) || fetch.Prerelease("pypi", v))) {
			continue
		}
		if pv := fetch.Previous("pypi", versions, v); pv != "" {
			pr, _ := pypiRelease(p.Info.Name, pv, p.Releases[pv])
			r.Prev = &Prev{Version: pv, Size: pr.Size, InstallScript: pr.InstallScript}
		}
		out = append(out, r)
	}
	return out, nil
}

// pypiRelease describes one version: first upload time, sdist size (wheel if no sdist), and
// InstallScript when there is no wheel (pip then runs setup.py / the build backend at install).
func pypiRelease(name, v string, files []pypiFile) (Release, bool) {
	r := Release{Ecosystem: "pypi", Name: name, Version: v, InstallScript: true}
	live := false
	for _, f := range files {
		if f.Yanked {
			continue
		}
		live = true
		if r.Published.IsZero() || f.Uploaded.Before(r.Published) {
			r.Published = f.Uploaded
		}
		switch f.PackageType {
		case "bdist_wheel":
			r.InstallScript = false
			if r.Tarball == "" {
				r.Tarball, r.Integrity, r.Size = f.URL, "sha256-"+f.Digests["sha256"], f.Size
			}
		case "sdist":
			r.Tarball, r.Integrity, r.Size = f.URL, "sha256-"+f.Digests["sha256"], f.Size
		}
	}
	return r, live
}
