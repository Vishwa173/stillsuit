package feed

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Vishwa173/stillsuit/internal/fetch"
)

// Default npm endpoints (checked Dec 2026: the replication API after the May 2025 changes).
const (
	NPMReplicate = "https://replicate.npmjs.com/registry"
	NPMRegistry  = "https://registry.npmjs.org"
)

// NPMChanges follows the CouchDB-style changes feed (guide §17.1). Each change names a package, so a
// watched one's packument is fetched and its versions published within Window are returned.
type NPMChanges struct {
	Replicate, Registry string
	Watch               Filter
	Window              time.Duration // only versions published this recently (default 2h)
	Interval            time.Duration // poll interval once caught up (default 30s)
	Limit               int           // changes per request (default 1000)

	since   int64
	Changes int64 // changes seen, for the soak log
	Watched int64 // of which on the watch-list
}

// Name implements Feed.
func (f *NPMChanges) Name() string { return "npm-changes" }

// Checkpoint implements Feed: the last sequence number processed.
func (f *NPMChanges) Checkpoint() string { return strconv.FormatInt(f.since, 10) }

// Resume restores a checkpoint; empty starts from the feed's current end (no history replay).
func (f *NPMChanges) Resume(ctx context.Context, cp string) error {
	if cp != "" {
		n, err := strconv.ParseInt(cp, 10, 64)
		if err != nil {
			return fmt.Errorf("npm checkpoint %q: %w", cp, err)
		}
		f.since = n
		return nil
	}
	var root struct {
		UpdateSeq int64 `json:"update_seq"`
	}
	if err := getJSON(ctx, strings.TrimSuffix(f.replicate(), "/registry")+"/", &root); err != nil {
		return err
	}
	f.since = root.UpdateSeq
	return nil
}

func (f *NPMChanges) replicate() string {
	if f.Replicate == "" {
		return NPMReplicate
	}
	return f.Replicate
}

// Next implements Feed.
func (f *NPMChanges) Next(ctx context.Context) ([]Release, error) {
	limit := f.Limit
	if limit == 0 {
		limit = 1000
	}
	var page struct {
		Results []struct {
			ID      string `json:"id"`
			Deleted bool   `json:"deleted"`
		} `json:"results"`
		LastSeq int64 `json:"last_seq"`
	}
	u := fmt.Sprintf("%s/_changes?since=%d&limit=%d", f.replicate(), f.since, limit)
	if err := getJSON(ctx, u, &page); err != nil {
		return nil, err
	}
	var names []string
	seen := map[string]bool{}
	for _, r := range page.Results {
		f.Changes++
		if r.Deleted || seen[r.ID] || !f.Watch(r.ID) {
			continue
		}
		seen[r.ID] = true
		f.Watched++
		names = append(names, r.ID)
	}
	var out []Release
	reg := f.Registry
	if reg == "" {
		reg = NPMRegistry
	}
	since := time.Now().Add(-orDefault(f.Window, 2*time.Hour))
	for _, n := range names {
		rs, err := NPMReleases(ctx, reg, n, since)
		if err != nil {
			return out, err // checkpoint not advanced: these changes are retried
		}
		out = append(out, rs...)
	}
	if page.LastSeq > f.since {
		f.since = page.LastSeq
	}
	if len(page.Results) < limit && len(out) == 0 { // caught up: wait before polling again
		return nil, sleep(ctx, orDefault(f.Interval, 30*time.Second))
	}
	return out, nil
}

func orDefault(d, def time.Duration) time.Duration {
	if d == 0 {
		return def
	}
	return d
}

// NPMPoll polls the packuments of a fixed list (the guide's fallback when the changes feed
// misbehaves; with the lab registry it is how `make lab-check` proves the feed-to-report path).
type NPMPoll struct {
	Registry string
	Names    []string
	Interval time.Duration // default 5m

	last time.Time // versions published after this are new
}

// Name implements Feed.
func (f *NPMPoll) Name() string { return "npm-poll" }

// Checkpoint implements Feed: when the last poll started.
func (f *NPMPoll) Checkpoint() string { return f.last.UTC().Format(time.RFC3339Nano) }

// Resume restores a checkpoint; empty means "from now".
func (f *NPMPoll) Resume(cp string) {
	f.last = time.Now()
	if t, err := time.Parse(time.RFC3339Nano, cp); err == nil {
		f.last = t
	}
}

// Next implements Feed.
func (f *NPMPoll) Next(ctx context.Context) ([]Release, error) {
	if f.last.IsZero() {
		f.Resume("")
	}
	if wait := time.Until(f.last.Add(orDefault(f.Interval, 5*time.Minute))); wait > 0 {
		if err := sleep(ctx, wait); err != nil {
			return nil, err
		}
	}
	start := time.Now()
	var out []Release
	for _, n := range f.Names {
		rs, err := NPMReleases(ctx, f.Registry, n, f.last)
		if err != nil {
			return out, err
		}
		out = append(out, rs...)
	}
	f.last = start
	return out, nil
}

// NPMReleases reads name's packument from reg and returns the non-pre-release versions published
// after since, each with its previous version's facts.
func NPMReleases(ctx context.Context, reg, name string, since time.Time) ([]Release, error) {
	var p struct {
		Versions map[string]*fetch.NPMVersion `json:"versions"`
		Time     map[string]string            `json:"time"`
	}
	if err := getJSON(ctx, reg+"/"+strings.Replace(url.PathEscape(name), "%40", "@", 1), &p); err != nil {
		return nil, err
	}
	versions := make([]string, 0, len(p.Versions))
	for v := range p.Versions {
		versions = append(versions, v)
	}
	var out []Release
	for v, meta := range p.Versions {
		t, err := time.Parse(time.RFC3339, p.Time[v])
		if err != nil || !t.After(since) || fetch.Prerelease("npm", v) {
			continue
		}
		r := npmRelease(name, v, meta, t)
		if pv := fetch.Previous("npm", versions, v); pv != "" {
			pr := npmRelease(name, pv, p.Versions[pv], time.Time{})
			r.Prev = &Prev{Version: pv, Publisher: pr.Publisher, HasProv: pr.HasProv, Size: pr.Size,
				InstallScript: pr.InstallScript}
		}
		out = append(out, r)
	}
	return out, nil
}

func npmRelease(name, v string, m *fetch.NPMVersion, t time.Time) Release {
	r := Release{Ecosystem: "npm", Name: name, Version: v, Published: t, Tarball: m.Dist.Tarball,
		Integrity: m.Dist.Integrity, Size: m.Dist.UnpackedSize}
	if m.NPMUser != nil {
		r.Publisher = m.NPMUser.Name
	}
	r.HasProv = len(m.Dist.Attestations) > 0 && string(m.Dist.Attestations) != "null"
	for _, s := range []string{"preinstall", "install", "postinstall"} {
		if m.Scripts[s] != "" {
			r.InstallScript = true
		}
	}
	return r
}
