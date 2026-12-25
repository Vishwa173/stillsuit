// Package triage decides which releases are worth a sandbox run first (guide §17.3): priority is
// log10(downloads) plus bonuses for risk signals visible before running anything, and a burst of
// releases from one publisher (worm behaviour) jumps the queue.
package triage

import (
	"math"
	"slices"
	"sync"
	"time"

	"github.com/Vishwa173/stillsuit/internal/feed"
)

// Bonuses for signals visible from metadata alone. A popular package scores ~8-9 from downloads,
// so one strong signal moves an unpopular release above a quiet popular one.
const (
	BonusPublisherChanged = 4
	BonusProvenanceLost   = 4
	BonusInstallScript    = 3
	BonusSizeJump         = 2
	BurstPriority         = 100 // above anything downloads can give
)

// Burst parameters: 5+ packages from one publisher within 10 minutes (Shai-Hulud's mass publish).
const (
	BurstPackages = 5
	BurstWindow   = 10 * time.Minute
)

// Score returns a release's priority and the signals behind it.
func Score(r *feed.Release, downloads int64) (float64, []string) {
	p := math.Log10(float64(downloads) + 1)
	var sig []string
	if pv := r.Prev; pv != nil {
		if pv.Publisher != "" && r.Publisher != "" && pv.Publisher != r.Publisher {
			p += BonusPublisherChanged
			sig = append(sig, "publisher_changed:"+pv.Publisher+"->"+r.Publisher)
		}
		if pv.HasProv && !r.HasProv {
			p += BonusProvenanceLost
			sig = append(sig, "provenance_lost")
		}
		if r.InstallScript && !pv.InstallScript {
			p += BonusInstallScript
			sig = append(sig, "install_script_added")
		}
		if pv.Size > 0 && r.Size > 3*pv.Size && patch(pv.Version, r.Version) {
			p += BonusSizeJump
			sig = append(sig, "size_jump")
		}
	}
	return p, sig
}

// patch reports whether new only bumps the last number of old's major.minor.
func patch(old, new string) bool {
	a, b := split(old), split(new)
	return len(a) >= 2 && len(b) >= 2 && a[0] == b[0] && a[1] == b[1]
}

func split(v string) []string {
	var out []string
	cur := ""
	for _, c := range v {
		if c == '.' || c == '-' || c == '+' {
			out = append(out, cur)
			cur = ""
			continue
		}
		cur += string(c)
	}
	return append(out, cur)
}

// Bursts remembers recent releases per publisher.
type Bursts struct {
	mu   sync.Mutex
	seen map[string][]entry // publisher -> releases in the window
}

type entry struct {
	name string
	id   int64
	at   time.Time
}

// Observe records a release (by its store ID) and, when the publisher has now released BurstPackages
// distinct packages within BurstWindow, returns every release ID in the burst so the caller can raise
// them. Later releases in the same burst are returned again; raising is idempotent.
func (b *Bursts) Observe(publisher, name string, id int64, at time.Time) []int64 {
	if publisher == "" {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.seen == nil {
		b.seen = map[string][]entry{}
	}
	var keep []entry
	for _, e := range b.seen[publisher] {
		if at.Sub(e.at) <= BurstWindow && e.at.Sub(at) <= BurstWindow {
			keep = append(keep, e)
		}
	}
	keep = append(keep, entry{name, id, at})
	b.seen[publisher] = keep
	names := map[string]bool{}
	for _, e := range keep {
		names[e.name] = true
	}
	if len(names) < BurstPackages {
		return nil
	}
	ids := make([]int64, 0, len(keep))
	for _, e := range keep {
		ids = append(ids, e.id)
	}
	slices.Sort(ids)
	return ids
}
