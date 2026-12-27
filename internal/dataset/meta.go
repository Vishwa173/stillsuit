package dataset

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Release is one published version with its publish time.
type Release struct {
	Version   string
	Published time.Time
}

// Meta looks up release history and advisories. Both endpoints are public metadata services:
// deps.dev answers one small JSON per package (an npm packument can be tens of MB), and OSV includes
// the OpenSSF malicious-packages records as MAL- advisories.
type Meta struct {
	HTTP    *http.Client
	DepsDev string // https://api.deps.dev/v3
	OSV     string // https://api.osv.dev/v1

	mu    sync.Mutex
	cache map[string][]Release
}

// NewMeta uses the public endpoints.
func NewMeta() *Meta {
	return &Meta{HTTP: &http.Client{Timeout: 60 * time.Second}, DepsDev: "https://api.deps.dev/v3",
		OSV: "https://api.osv.dev/v1", cache: map[string][]Release{}}
}

// ErrNotFound means the registry service doesn't know the package.
var ErrNotFound = fmt.Errorf("package not found")

func (m *Meta) do(ctx context.Context, req *http.Request) ([]byte, error) {
	var last error
	for attempt := range 4 {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt*attempt) * time.Second):
			}
			if req.GetBody != nil {
				req.Body, _ = req.GetBody()
			}
		}
		resp, err := m.HTTP.Do(req.WithContext(ctx))
		if err != nil {
			last = err
			continue
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		resp.Body.Close()
		switch {
		case err != nil:
			last = err
		case resp.StatusCode == http.StatusNotFound:
			return nil, ErrNotFound
		case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
			last = fmt.Errorf("%s: %s", req.URL, resp.Status)
		case resp.StatusCode != http.StatusOK:
			return nil, fmt.Errorf("%s: %s", req.URL, resp.Status)
		default:
			return b, nil
		}
	}
	return nil, last
}

// Releases lists a package's versions with publish times (deps.dev; cached per package).
func (m *Meta) Releases(ctx context.Context, eco, name string) ([]Release, error) {
	key := eco + "/" + name
	m.mu.Lock()
	if rs, ok := m.cache[key]; ok {
		m.mu.Unlock()
		return rs, nil
	}
	m.mu.Unlock()
	req, _ := http.NewRequest("GET", fmt.Sprintf("%s/systems/%s/packages/%s", m.DepsDev, eco, url.PathEscape(name)), nil)
	b, err := m.do(ctx, req)
	if err != nil {
		return nil, err
	}
	var d struct {
		Versions []struct {
			VersionKey struct {
				Version string `json:"version"`
			} `json:"versionKey"`
			PublishedAt time.Time `json:"publishedAt"`
		} `json:"versions"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, fmt.Errorf("deps.dev %s: %w", key, err)
	}
	rs := make([]Release, 0, len(d.Versions))
	for _, v := range d.Versions {
		rs = append(rs, Release{v.VersionKey.Version, v.PublishedAt})
	}
	m.mu.Lock()
	m.cache[key] = rs
	m.mu.Unlock()
	return rs, nil
}

// PkgVersion names one release.
type PkgVersion struct{ Eco, Name, Version string }

// MalAdvisories returns the releases that have an OSV MAL- (malicious package) advisory, keyed by
// position in vs. Queried in batches of 1,000 (the querybatch limit).
func (m *Meta) MalAdvisories(ctx context.Context, vs []PkgVersion) (map[int][]string, error) {
	osvEco := map[string]string{"npm": "npm", "pypi": "PyPI"}
	out := map[int][]string{}
	for start := 0; start < len(vs); start += 1000 {
		end := min(start+1000, len(vs))
		type q struct {
			Package struct {
				Ecosystem string `json:"ecosystem"`
				Name      string `json:"name"`
			} `json:"package"`
			Version string `json:"version"`
		}
		var body struct {
			Queries []q `json:"queries"`
		}
		for _, v := range vs[start:end] {
			var x q
			x.Package.Ecosystem, x.Package.Name, x.Version = osvEco[v.Eco], v.Name, v.Version
			body.Queries = append(body.Queries, x)
		}
		jb, _ := json.Marshal(body)
		req, _ := http.NewRequest("POST", m.OSV+"/querybatch", bytes.NewReader(jb))
		req.Header.Set("Content-Type", "application/json")
		b, err := m.do(ctx, req)
		if err != nil {
			return nil, fmt.Errorf("osv querybatch: %w", err)
		}
		var res struct {
			Results []struct {
				Vulns []struct {
					ID string `json:"id"`
				} `json:"vulns"`
			} `json:"results"`
		}
		if err := json.Unmarshal(b, &res); err != nil {
			return nil, fmt.Errorf("osv querybatch: %w", err)
		}
		if len(res.Results) != end-start {
			return nil, fmt.Errorf("osv querybatch: %d results for %d queries", len(res.Results), end-start)
		}
		for i, r := range res.Results {
			for _, v := range r.Vulns {
				if strings.HasPrefix(v.ID, "MAL-") {
					out[start+i] = append(out[start+i], v.ID)
				}
			}
		}
	}
	return out, nil
}
