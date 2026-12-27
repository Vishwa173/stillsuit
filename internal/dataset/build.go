package dataset

import (
	"context"
	"fmt"
	"hash/fnv"
	"math/rand"
	"sort"
	"sync"
	"time"

	"github.com/Vishwa173/stillsuit/internal/fetch"
)

// Item is one row of a frozen split file.
type Item struct {
	ID       string // H-0001, N-0001, B-0001
	Set      string // H | N | B
	Eco      string
	Name     string
	Version  string // the version under test
	Baseline string // benign version before it; empty for N
	Group    string // H: campaign; N: discovery month; B: publish month
	Date     string // H, N: discovery date; B: publish date
	Sample   string // dataset path of the zip (H, N)
	Split    string // dev | test
}

// rng gives each named group its own stream from one seed, so adding a group doesn't reshuffle
// the others.
func rng(seed int64, name string) *rand.Rand {
	h := fnv.New64a()
	h.Write([]byte(name))
	return rand.New(rand.NewSource(seed ^ int64(h.Sum64())))
}

// forEach runs f over n items with par workers.
func forEach(n, par int, f func(i int)) {
	var wg sync.WaitGroup
	ch := make(chan int)
	for range par {
		wg.Go(func() {
			for i := range ch {
				f(i)
			}
		})
	}
	for i := range n {
		ch <- i
	}
	close(ch)
	wg.Wait()
}

// Dropped counts candidates left out, by reason (logged and written to the split header).
type Dropped map[string]int

// HOptions configures BuildH.
type HOptions struct {
	GapDays        int // campaign clustering gap (default 3)
	CapPerCampaign int // at most this many versions per campaign (default 20): one wave can't dominate
	Seed           int64
}

// BuildH picks hijacked updates: compromised_lib samples with a benign predecessor on the registry
// that the manifest doesn't also mark as malicious.
func BuildH(ctx context.Context, m *Meta, samples []Sample, mans map[string]Manifest, o HOptions) ([]Item, Dropped, error) {
	if o.GapDays == 0 {
		o.GapDays = 3
	}
	if o.CapPerCampaign == 0 {
		o.CapPerCampaign = 20
	}
	drop := Dropped{}
	// one sample per release (some versions appear twice with different discovery dates)
	seen := map[string]bool{}
	var cs []Sample
	sort.SliceStable(samples, func(a, b int) bool { return samples[a].Found.Before(samples[b].Found) })
	for _, s := range samples {
		k := s.Eco + "\x00" + s.Name + "\x00" + s.Version
		if s.Label != "compromised_lib" || seen[k] {
			continue
		}
		seen[k] = true
		cs = append(cs, s)
	}
	camp := Campaigns(cs, o.GapDays)

	base := make([]string, len(cs))
	why := make([]string, len(cs))
	forEach(len(cs), 8, func(i int) {
		s := cs[i]
		rs, err := m.Releases(ctx, s.Eco, s.Name)
		if err != nil {
			why[i] = "registry history unavailable"
			return
		}
		var benign []string
		for _, r := range rs {
			if !mans[s.Eco].Malicious(s.Name, r.Version) {
				benign = append(benign, r.Version)
			}
		}
		if base[i] = fetch.Previous(s.Eco, benign, s.Version); base[i] == "" {
			why[i] = "no benign predecessor"
		}
	})

	byCamp := map[string][]Item{}
	for i, s := range cs {
		if why[i] != "" {
			drop[why[i]]++
			continue
		}
		byCamp[camp[i]] = append(byCamp[camp[i]], Item{Set: "H", Eco: s.Eco, Name: s.Name, Version: s.Version,
			Baseline: base[i], Group: camp[i], Date: s.Found.Format("2006-01-02"), Sample: s.Path})
	}
	var out []Item
	for c, items := range byCamp {
		sortItems(items)
		if len(items) > o.CapPerCampaign {
			r := rng(o.Seed, c)
			r.Shuffle(len(items), func(a, b int) { items[a], items[b] = items[b], items[a] })
			drop["over campaign cap"] += len(items) - o.CapPerCampaign
			items = items[:o.CapPerCampaign]
		}
		out = append(out, items...)
	}
	// a predecessor the manifest doesn't list may still be a bad version (waves bump patch twice)
	var q []PkgVersion
	for _, it := range out {
		q = append(q, PkgVersion{it.Eco, it.Name, it.Baseline})
	}
	mal, err := m.MalAdvisories(ctx, q)
	if err != nil {
		return nil, nil, err
	}
	kept := out[:0]
	for i, it := range out {
		if len(mal[i]) > 0 {
			drop["baseline has an OSV MAL advisory"]++
			continue
		}
		kept = append(kept, it)
	}
	number(kept, "H")
	return kept, drop, nil
}

// NOptions configures BuildN.
type NOptions struct {
	From, To time.Time      // discovery window, inclusive months
	PerEco   map[string]int // how many per ecosystem (default npm 100, pypi 100)
	Seed     int64
}

// BuildN picks new malicious packages: malicious_intent samples spread across months, newest month
// first, one version per package. No network: they have no baseline.
func BuildN(samples []Sample, o NOptions) ([]Item, Dropped) {
	if o.PerEco == nil {
		o.PerEco = map[string]int{"npm": 100, "pypi": 100}
	}
	drop := Dropped{}
	var out []Item
	for _, eco := range []string{"npm", "pypi"} {
		byMonth := map[string][]Sample{}
		names := map[string]bool{}
		for _, s := range samples {
			if s.Eco != eco || s.Label != "malicious_intent" || s.Found.Before(o.From) || s.Found.After(o.To) {
				continue
			}
			byMonth[s.Found.Format("2006-01")] = append(byMonth[s.Found.Format("2006-01")], s)
		}
		months := make([]string, 0, len(byMonth))
		for mo, ss := range byMonth {
			months = append(months, mo)
			sort.Slice(ss, func(a, b int) bool { return ss[a].Path < ss[b].Path })
			rng(o.Seed, eco+mo).Shuffle(len(ss), func(a, b int) { ss[a], ss[b] = ss[b], ss[a] })
		}
		sort.Sort(sort.Reverse(sort.StringSlice(months)))
		// round-robin over months, newest first, so every month in the window is represented
		next := map[string]int{}
		for taken := 0; taken < o.PerEco[eco]; {
			progress := false
			for _, mo := range months {
				if taken == o.PerEco[eco] {
					break
				}
				ss := byMonth[mo]
				for next[mo] < len(ss) {
					s := ss[next[mo]]
					next[mo]++
					if names[s.Name] {
						drop["same package already taken"]++
						continue
					}
					names[s.Name] = true
					out = append(out, Item{Set: "N", Eco: eco, Name: s.Name, Version: s.Version, Group: mo,
						Date: s.Found.Format("2006-01-02"), Sample: s.Path})
					taken++
					progress = true
					break
				}
			}
			if !progress {
				drop[fmt.Sprintf("%s: window has fewer than %d", eco, o.PerEco[eco])]++
				break
			}
		}
	}
	number(out, "N")
	return out, drop
}

// BOptions configures BuildB.
type BOptions struct {
	Month string // "2026-11": releases published in this month
}

// BuildB picks benign updates: for every watch-list package, its latest non-pre-release version
// published in the month, diffed against the version before it. Anything the Datadog manifest or an
// OSV MAL- advisory marks as malicious is left out.
func BuildB(ctx context.Context, m *Meta, lists map[string][]string, mans map[string]Manifest, o BOptions) ([]Item, Dropped, error) {
	start, err := time.Parse("2006-01", o.Month)
	if err != nil {
		return nil, nil, fmt.Errorf("month: %w", err)
	}
	end := start.AddDate(0, 1, 0)
	drop := Dropped{}
	type cand struct{ eco, name string }
	var cs []cand
	for _, eco := range []string{"npm", "pypi"} {
		for _, n := range lists[eco] {
			cs = append(cs, cand{eco, n})
		}
	}
	items := make([]*Item, len(cs))
	why := make([]string, len(cs))
	forEach(len(cs), 8, func(i int) {
		c := cs[i]
		rs, err := m.Releases(ctx, c.eco, c.name)
		if err != nil {
			why[i] = "registry history unavailable"
			return
		}
		var best Release
		all := make([]string, 0, len(rs))
		for _, r := range rs {
			all = append(all, r.Version)
			if r.Published.Before(start) || !r.Published.Before(end) || fetch.Prerelease(c.eco, r.Version) {
				continue
			}
			if best.Version == "" || r.Published.After(best.Published) {
				best = r
			}
		}
		if best.Version == "" {
			why[i] = "no release that month"
			return
		}
		if mans[c.eco].Malicious(c.name, best.Version) {
			why[i] = "in Datadog manifest"
			return
		}
		b := fetch.Previous(c.eco, all, best.Version)
		if b == "" {
			why[i] = "first release"
			return
		}
		items[i] = &Item{Set: "B", Eco: c.eco, Name: c.name, Version: best.Version, Baseline: b, Group: o.Month,
			Date: best.Published.UTC().Format("2006-01-02")}
	})
	var out []Item
	for i, it := range items {
		if it == nil {
			drop[why[i]]++
			continue
		}
		out = append(out, *it)
	}
	// later reported as malicious (either version of the pair)
	var q []PkgVersion
	for _, it := range out {
		q = append(q, PkgVersion{it.Eco, it.Name, it.Version}, PkgVersion{it.Eco, it.Name, it.Baseline})
	}
	mal, err := m.MalAdvisories(ctx, q)
	if err != nil {
		return nil, nil, err
	}
	kept := out[:0]
	for i, it := range out {
		if len(mal[2*i]) > 0 || len(mal[2*i+1]) > 0 {
			drop["OSV MAL advisory"]++
			continue
		}
		kept = append(kept, it)
	}
	number(kept, "B")
	return kept, drop, nil
}

func sortItems(items []Item) {
	sort.Slice(items, func(a, b int) bool {
		x, y := items[a], items[b]
		if x.Eco != y.Eco {
			return x.Eco < y.Eco
		}
		if x.Group != y.Group {
			return x.Group < y.Group
		}
		if x.Name != y.Name {
			return x.Name < y.Name
		}
		return x.Version < y.Version
	})
}

// number sorts items and gives them stable IDs.
func number(items []Item, set string) {
	sortItems(items)
	for i := range items {
		items[i].ID = fmt.Sprintf("%s-%04d", set, i+1)
	}
}
