// Package feed finds new releases on npm and PyPI (guide §17): the npm replication changes feed, a
// packument poller (the fallback, also used against the lab registry), and PyPI's RSS feed with a
// periodic sweep of the watch-list.
package feed

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Release is one new version, with what triage needs to know before running anything (§17.3).
type Release struct {
	Ecosystem     string    `json:"ecosystem"`
	Name          string    `json:"name"`
	Version       string    `json:"version"`
	Published     time.Time `json:"published"`
	Publisher     string    `json:"publisher,omitempty"` // npm _npmUser; PyPI doesn't say
	Tarball       string    `json:"tarball,omitempty"`
	Integrity     string    `json:"integrity,omitempty"` // npm sha512-...; PyPI sha256
	HasProv       bool      `json:"has_prov"`
	Size          int64     `json:"size"`
	InstallScript bool      `json:"install_script"` // npm pre/install/postinstall; PyPI: sdist only, no wheel
	Prev          *Prev     `json:"prev,omitempty"` // the previous non-pre-release version
}

// Prev holds the previous release's facts, for the "what changed" triage signals.
type Prev struct {
	Version       string `json:"version"`
	Publisher     string `json:"publisher,omitempty"`
	HasProv       bool   `json:"has_prov"`
	Size          int64  `json:"size"`
	InstallScript bool   `json:"install_script"`
}

// Feed yields new releases. Next blocks for at most one poll and may return an empty slice; the
// caller persists Checkpoint after every call so a restart resumes where it left off.
type Feed interface {
	Name() string
	Next(ctx context.Context) ([]Release, error)
	Checkpoint() string
}

// Filter decides which packages a feed looks at (the watch-list).
type Filter func(name string) bool

var client = &http.Client{Timeout: 2 * time.Minute}

// UserAgent identifies the watcher to the registries.
const UserAgent = "stillsuit-watcher (supply-chain research)"

func getJSON(ctx context.Context, url string, v any) error {
	b, err := getBytes(ctx, url, 256<<20)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", url, err)
	}
	return nil
}

func getBytes(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, limit))
}

// sleep waits d or until ctx ends.
func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
