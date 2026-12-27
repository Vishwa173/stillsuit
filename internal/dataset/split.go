package dataset

import (
	"bufio"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strings"
)

// SplitRandom marks round(frac·n) items dev and the rest test (sets N and B, guide §25.1).
func SplitRandom(items []Item, frac float64, seed int64, salt string) {
	idx := make([]int, len(items))
	for i := range idx {
		idx[i] = i
	}
	rng(seed, salt).Shuffle(len(idx), func(a, b int) { idx[a], idx[b] = idx[b], idx[a] })
	nDev := int(math.Round(frac * float64(len(items))))
	for k, i := range idx {
		items[i].Split = "test"
		if k < nDev {
			items[i].Split = "dev"
		}
	}
}

// SplitByGroup puts whole groups in dev or test (set H by campaign, guide §25.1): campaigns are
// shuffled and moved to dev until dev holds at least frac of the items, so no campaign is seen
// while tuning and then scored again in test. At least one group always lands on each side.
func SplitByGroup(items []Item, frac float64, seed int64, salt string) {
	count := map[string]int{}
	for _, it := range items {
		count[it.Group]++
	}
	groups := make([]string, 0, len(count))
	for g := range count {
		groups = append(groups, g)
	}
	sort.Strings(groups)
	rng(seed, salt).Shuffle(len(groups), func(a, b int) { groups[a], groups[b] = groups[b], groups[a] })
	dev := map[string]bool{}
	n := 0
	for k, g := range groups {
		if float64(n) >= frac*float64(len(items)) || k == len(groups)-1 {
			break
		}
		dev[g] = true
		n += count[g]
	}
	for i := range items {
		items[i].Split = "test"
		if dev[items[i].Group] {
			items[i].Split = "dev"
		}
	}
}

var columns = []string{"id", "set", "eco", "name", "version", "baseline", "group", "date", "split", "sample"}

// Write saves a split file: "# key: value" header lines (provenance), then a TSV with a header row.
func Write(file string, header [][2]string, items []Item) error {
	var b strings.Builder
	for _, h := range header {
		fmt.Fprintf(&b, "# %s: %s\n", h[0], h[1])
	}
	b.WriteString(strings.Join(columns, "\t"))
	b.WriteByte('\n')
	for _, it := range items {
		b.WriteString(strings.Join([]string{it.ID, it.Set, it.Eco, it.Name, it.Version, it.Baseline, it.Group,
			it.Date, it.Split, it.Sample}, "\t"))
		b.WriteByte('\n')
	}
	return os.WriteFile(file, []byte(b.String()), 0o644)
}

// Read loads a split file written by Write.
func Read(r io.Reader) ([]Item, error) {
	var out []Item
	sc := bufio.NewScanner(r)
	head := false
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if !head {
			if strings.Join(f, "\t") != strings.Join(columns, "\t") {
				return nil, fmt.Errorf("unexpected header %q", line)
			}
			head = true
			continue
		}
		if len(f) != len(columns) {
			return nil, fmt.Errorf("%q: %d fields, want %d", line, len(f), len(columns))
		}
		out = append(out, Item{ID: f[0], Set: f[1], Eco: f[2], Name: f[3], Version: f[4], Baseline: f[5],
			Group: f[6], Date: f[7], Split: f[8], Sample: f[9]})
	}
	return out, sc.Err()
}

// ReadFile is Read on a file.
func ReadFile(file string) ([]Item, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	items, err := Read(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return items, nil
}
