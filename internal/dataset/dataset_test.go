package dataset

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const paths = `README.md
samples/npm/manifest.json
samples/npm/compromised_lib/@ctrl@tinycolor/4.1.1/2025-09-15-@ctrl_tinycolor-v4.1.1.zip
samples/npm/compromised_lib/@ctrl@tinycolor/4.1.2/2025-09-16-@ctrl_tinycolor-v4.1.2.zip
samples/npm/compromised_lib/chalkish/2.0.1/2025-09-08-chalkish-v2.0.1.zip
samples/npm/compromised_lib/firstonly/1.0.0/2025-11-24-firstonly-v1.0.0.zip
samples/npm/malicious_intent/typo-a/1.0.0/2026-11-02-typo-a-v1.0.0.zip
samples/npm/malicious_intent/typo-a/1.0.1/2026-11-03-typo-a-v1.0.1.zip
samples/npm/malicious_intent/typo-b/0.0.1/2026-10-02-typo-b-v0.0.1.zip
samples/npm/malicious_intent/typo-c/9.9.9/2026-09-02-typo-c-v9.9.9.zip
samples/pypi/compromised_lib/ultralytics/8.3.41/2024-12-05-ultralytics-v8.3.41.zip
samples/pypi/malicious_intent/reqests/1.0/2026-11-20-reqests-v1.0.zip
ide_extensions/foo/1.0/2026-01-01-foo.zip
`

func TestParsePaths(t *testing.T) {
	ss, err := ParsePaths(strings.NewReader(paths))
	if err != nil || len(ss) != 10 {
		t.Fatalf("%d samples, %v", len(ss), err)
	}
	s := ss[0]
	if s.Eco != "npm" || s.Label != "compromised_lib" || s.Name != "@ctrl/tinycolor" || s.Version != "4.1.1" ||
		s.Found.Format("2006-01-02") != "2025-09-15" {
		t.Fatalf("%+v", s)
	}
}

func TestManifest(t *testing.T) {
	m, err := ParseManifest([]byte(`{"typo-a": null, "chalkish": ["2.0.1"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !m.Malicious("typo-a", "7.7.7") || !m.Malicious("chalkish", "2.0.1") || m.Malicious("chalkish", "2.0.0") ||
		m.Malicious("other", "1.0.0") {
		t.Fatal("Malicious")
	}
}

func TestCampaigns(t *testing.T) {
	ss, _ := ParsePaths(strings.NewReader(paths))
	c := Campaigns(ss, 3)
	got := map[string]string{}
	for i, s := range ss {
		got[s.Name+"@"+s.Version] = c[i]
	}
	// 09-15 and 09-16 join; 09-08 is 7 days earlier; PyPI clusters separately
	want := map[string]string{"@ctrl/tinycolor@4.1.1": "npm-2025-09-15", "@ctrl/tinycolor@4.1.2": "npm-2025-09-15",
		"chalkish@2.0.1": "npm-2025-09-08", "ultralytics@8.3.41": "pypi-2024-12-05"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %s, want %s", k, got[k], v)
		}
	}
}

// fakeMeta serves deps.dev package histories and an OSV querybatch that flags one release.
func fakeMeta(t *testing.T, hist map[string][]string, mal map[string]bool) *Meta {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/osv/querybatch" {
			var q struct {
				Queries []struct {
					Package struct{ Name string } `json:"package"`
					Version string                `json:"version"`
				} `json:"queries"`
			}
			json.NewDecoder(r.Body).Decode(&q)
			var res struct {
				Results []map[string]any `json:"results"`
			}
			for _, x := range q.Queries {
				m := map[string]any{}
				if mal[x.Package.Name+"@"+x.Version] {
					m["vulns"] = []map[string]string{{"id": "MAL-2026-1"}, {"id": "GHSA-x"}}
				}
				res.Results = append(res.Results, m)
			}
			json.NewEncoder(w).Encode(res)
			return
		}
		// /deps/systems/<eco>/packages/<name>
		name := r.URL.Path[strings.Index(r.URL.Path, "/packages/")+len("/packages/"):]
		vs, ok := hist[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		var d struct {
			Versions []map[string]any `json:"versions"`
		}
		for _, v := range vs { // "1.0.0=2026-11-03"
			ver, date, _ := strings.Cut(v, "=")
			d.Versions = append(d.Versions, map[string]any{"versionKey": map[string]string{"version": ver},
				"publishedAt": date + "T10:00:00Z"})
		}
		json.NewEncoder(w).Encode(d)
	}))
	t.Cleanup(srv.Close)
	m := NewMeta()
	m.DepsDev, m.OSV = srv.URL+"/deps", srv.URL+"/osv"
	return m
}

func TestBuildH(t *testing.T) {
	ss, _ := ParsePaths(strings.NewReader(paths))
	m := fakeMeta(t, map[string][]string{
		"@ctrl/tinycolor": {"4.0.0=2025-01-01", "4.1.0=2025-05-01", "4.1.1=2025-09-15", "4.1.2=2025-09-15"},
		"chalkish":        {"2.0.0=2025-01-01", "2.0.1=2025-09-08"},
		"firstonly":       {"1.0.0=2025-11-24"},
		"ultralytics":     {"8.3.40=2024-12-01", "8.3.41=2024-12-04"},
	}, map[string]bool{"chalkish@2.0.0": true})
	mans := map[string]Manifest{"npm": {"@ctrl/tinycolor": {"4.1.1", "4.1.2"}}, "pypi": {}}
	items, drop, err := BuildH(context.Background(), m, ss, mans, HOptions{Seed: 1})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, it := range items {
		got[it.Name+"@"+it.Version] = it.Baseline
	}
	// 4.1.2's predecessor 4.1.1 is itself in the manifest, so both diff against 4.1.0
	want := map[string]string{"@ctrl/tinycolor@4.1.1": "4.1.0", "@ctrl/tinycolor@4.1.2": "4.1.0", "ultralytics@8.3.41": "8.3.40"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	if drop["no benign predecessor"] != 1 || drop["baseline has an OSV MAL advisory"] != 1 {
		t.Fatalf("dropped %v", drop)
	}
	if items[0].ID != "H-0001" {
		t.Fatalf("IDs: %+v", items[0])
	}
}

func TestBuildN(t *testing.T) {
	ss, _ := ParsePaths(strings.NewReader(paths))
	from, _ := time.Parse("2006-01", "2026-10")
	to := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	items, drop := BuildN(ss, NOptions{From: from, To: to, PerEco: map[string]int{"npm": 3, "pypi": 1}, Seed: 1})
	var names []string
	for _, it := range items {
		names = append(names, it.Name)
	}
	// typo-c is outside the window; typo-a once; only two npm packages exist in it
	if strings.Join(names, ",") != "typo-b,typo-a,reqests" { // sorted by month
		t.Fatalf("got %v (dropped %v)", names, drop)
	}
	if drop["npm: window has fewer than 3"] != 1 {
		t.Fatalf("dropped %v", drop)
	}
	again, _ := BuildN(ss, NOptions{From: from, To: to, PerEco: map[string]int{"npm": 3, "pypi": 1}, Seed: 1})
	if !reflect.DeepEqual(items, again) {
		t.Fatal("not deterministic")
	}
}

func TestBuildB(t *testing.T) {
	m := fakeMeta(t, map[string][]string{
		"chalk":    {"5.4.0=2026-10-01", "5.4.1=2026-11-03", "5.5.0-beta.1=2026-11-20", "5.4.2=2026-11-10"},
		"quiet":    {"1.0.0=2025-01-01"},
		"newbie":   {"0.1.0=2026-11-05"},
		"badday":   {"1.0.0=2026-01-01", "1.0.1=2026-11-11"},
		"requests": {"2.32.4=2026-06-01", "2.32.5=2026-11-02"},
	}, map[string]bool{"badday@1.0.1": true})
	lists := map[string][]string{"npm": {"chalk", "quiet", "newbie", "badday", "gone"}, "pypi": {"requests"}}
	items, drop, err := BuildB(context.Background(), m, lists, map[string]Manifest{}, BOptions{Month: "2026-11"})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, it := range items {
		got = append(got, fmt.Sprintf("%s %s %s->%s", it.ID, it.Name, it.Baseline, it.Version))
	}
	want := []string{"B-0001 chalk 5.4.1->5.4.2", "B-0002 requests 2.32.4->2.32.5"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	wantDrop := Dropped{"no release that month": 1, "first release": 1, "OSV MAL advisory": 1, "registry history unavailable": 1}
	if !reflect.DeepEqual(drop, wantDrop) {
		t.Fatalf("dropped %v", drop)
	}
}

func TestSplits(t *testing.T) {
	var items []Item
	for i := range 100 {
		items = append(items, Item{ID: fmt.Sprint(i), Group: fmt.Sprintf("g%d", i/10)})
	}
	SplitRandom(items, 0.3, 7, "B")
	dev := 0
	for _, it := range items {
		if it.Split == "dev" {
			dev++
		}
	}
	if dev != 30 {
		t.Fatalf("random: %d dev", dev)
	}
	SplitByGroup(items, 0.3, 7, "H")
	side := map[string]string{}
	dev = 0
	for _, it := range items {
		if s, ok := side[it.Group]; ok && s != it.Split {
			t.Fatalf("group %s split across dev and test", it.Group)
		}
		side[it.Group] = it.Split
		if it.Split == "dev" {
			dev++
		}
	}
	if dev != 30 {
		t.Fatalf("by group: %d dev (groups of 10, so exactly 3 groups)", dev)
	}
	// a single group still leaves test non-empty
	one := []Item{{Group: "a"}, {Group: "a"}}
	SplitByGroup(one, 0.3, 7, "H")
	if one[0].Split != "test" {
		t.Fatal("only group went to dev")
	}
}

func TestWriteRead(t *testing.T) {
	f := filepath.Join(t.TempDir(), "H.tsv")
	in := []Item{{ID: "H-0001", Set: "H", Eco: "npm", Name: "@a/b", Version: "1.0.1", Baseline: "1.0.0",
		Group: "npm-2025-09-15", Date: "2025-09-15", Split: "dev", Sample: "samples/npm/x.zip"},
		{ID: "N-0001", Set: "N", Eco: "pypi", Name: "x", Version: "1", Split: "test"}}
	if err := Write(f, [][2]string{{"seed", "1"}}, in); err != nil {
		t.Fatal(err)
	}
	out, err := ReadFile(f)
	if err != nil || !reflect.DeepEqual(in, out) {
		t.Fatalf("%v %+v", err, out)
	}
}
