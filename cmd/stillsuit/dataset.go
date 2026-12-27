package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Vishwa173/stillsuit/internal/dataset"
	"github.com/Vishwa173/stillsuit/internal/feed"
)

// datasetCmd builds the evaluation sets and freezes their splits (guide §25.1). It reads only
// metadata: the Datadog repo's file list and manifests (a blobless clone, so no sample is
// downloaded), release dates from deps.dev and MAL- advisories from OSV.
func datasetCmd(args []string) error {
	if len(args) == 0 || args[0] != "build" {
		return fmt.Errorf("usage: stillsuit dataset build -datadog CLONE -lists DIR [flags]")
	}
	fs := flag.NewFlagSet("dataset build", flag.ContinueOnError)
	dd := fs.String("datadog", "", "blobless clone of DataDog/malicious-software-packages-dataset")
	lists := fs.String("lists", "eval/splits", "dir with the watch-lists npm.tsv and pypi.tsv (set B)")
	out := fs.String("out", "eval/splits", "where H.tsv, N.tsv and B.tsv go")
	month := fs.String("month", "2026-11", "set B: releases published in this month")
	nFrom := fs.String("n-from", "2025-06", "set N: first discovery month")
	nTo := fs.String("n-to", "2026-11", "set N: last discovery month")
	nPer := fs.Int("n-per-eco", 100, "set N: packages per ecosystem")
	hCap := fs.Int("h-cap", 20, "set H: versions per campaign at most")
	gap := fs.Int("gap", 3, "set H: days between discoveries that still count as one campaign")
	dev := fs.Float64("dev", 0.3, "fraction for the dev split")
	seed := fs.Int64("seed", 20261227, "random seed (recorded in every split file)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *dd == "" {
		return fmt.Errorf("-datadog is required")
	}
	git := func(a ...string) ([]byte, error) {
		cmd := exec.Command("git", append([]string{"-C", *dd}, a...)...)
		cmd.Stderr = os.Stderr
		return cmd.Output()
	}
	head, err := git("rev-parse", "HEAD")
	if err != nil {
		return fmt.Errorf("datadog clone: %w", err)
	}
	commit := strings.TrimSpace(string(head))
	ls, err := git("ls-tree", "-r", "--name-only", "HEAD", "samples/npm", "samples/pypi")
	if err != nil {
		return err
	}
	samples, err := dataset.ParsePaths(bytes.NewReader(ls))
	if err != nil {
		return err
	}
	mans := map[string]dataset.Manifest{}
	for _, eco := range []string{"npm", "pypi"} {
		b, err := git("show", "HEAD:samples/"+eco+"/manifest.json")
		if err != nil {
			return err
		}
		if mans[eco], err = dataset.ParseManifest(b); err != nil {
			return fmt.Errorf("%s manifest: %w", eco, err)
		}
	}
	wl := map[string][]string{}
	for _, eco := range []string{"npm", "pypi"} {
		w, err := feed.LoadWatchList(filepath.Join(*lists, eco+".tsv"))
		if err != nil {
			return fmt.Errorf("watch-list: %w", err)
		}
		wl[eco] = w.Names
	}
	from, err := time.Parse("2006-01", *nFrom)
	if err != nil {
		return err
	}
	to, err := time.Parse("2006-01", *nTo)
	if err != nil {
		return err
	}
	to = to.AddDate(0, 1, -1)

	ctx := context.Background()
	m := dataset.NewMeta()
	fmt.Fprintf(os.Stderr, "datadog %s: %d npm/PyPI samples\n", commit[:12], len(samples))

	h, hDrop, err := dataset.BuildH(ctx, m, samples, mans, dataset.HOptions{GapDays: *gap, CapPerCampaign: *hCap, Seed: *seed})
	if err != nil {
		return err
	}
	dataset.SplitByGroup(h, *dev, *seed, "H")
	n, nDrop := dataset.BuildN(samples, dataset.NOptions{From: from, To: to,
		PerEco: map[string]int{"npm": *nPer, "pypi": *nPer}, Seed: *seed})
	dataset.SplitRandom(n, *dev, *seed, "N")
	b, bDrop, err := dataset.BuildB(ctx, m, wl, mans, dataset.BOptions{Month: *month})
	if err != nil {
		return err
	}
	dataset.SplitRandom(b, *dev, *seed, "B")

	common := [][2]string{
		{"built", time.Now().UTC().Format(time.RFC3339)},
		{"seed", fmt.Sprint(*seed)},
		{"dev fraction", fmt.Sprint(*dev)},
		{"datadog dataset", "github.com/DataDog/malicious-software-packages-dataset@" + commit},
		{"frozen", "do not edit or rebuild after tuning starts (guide §25.1); dev = tune, test = scored once"},
	}
	sets := []struct {
		file  string
		items []dataset.Item
		drop  dataset.Dropped
		extra [][2]string
	}{
		{"H.tsv", h, hDrop, [][2]string{{"set", "H: hijacked updates (compromised_lib), benign predecessor as baseline"},
			{"split", "by campaign"}, {"campaign", fmt.Sprintf("discoveries <= %d days apart, per ecosystem; at most %d versions each", *gap, *hCap)}}},
		{"N.tsv", n, nDrop, [][2]string{{"set", "N: new malicious packages (malicious_intent), no baseline"},
			{"split", "random"}, {"window", fmt.Sprintf("discovered %s .. %s, %d per ecosystem, newest month first", *nFrom, *nTo, *nPer)}}},
		{"B.tsv", b, bDrop, [][2]string{{"set", "B: benign updates, latest release of each watch-list package in the month"},
			{"split", "random"}, {"month", *month}, {"watch-lists", "npm.tsv, pypi.tsv in this dir"},
			{"excluded", "Datadog manifest entries and OSV MAL- advisories (either version)"}}},
	}
	for _, s := range sets {
		hdr := append(append([][2]string{}, s.extra...), common...)
		hdr = append(hdr, [2]string{"counts", counts(s.items)}, [2]string{"dropped", drops(s.drop)})
		if err := dataset.Write(filepath.Join(*out, s.file), hdr, s.items); err != nil {
			return err
		}
		fmt.Printf("%s  %s\n      dropped: %s\n", s.file, counts(s.items), drops(s.drop))
	}
	return nil
}

func counts(items []dataset.Item) string {
	c := map[string]int{}
	groups := map[string]bool{}
	for _, it := range items {
		c[it.Eco+" "+it.Split]++
		groups[it.Group] = true
	}
	return fmt.Sprintf("%d items, %d groups (npm dev %d test %d, pypi dev %d test %d)", len(items), len(groups),
		c["npm dev"], c["npm test"], c["pypi dev"], c["pypi test"])
}

func drops(d dataset.Dropped) string {
	if len(d) == 0 {
		return "none"
	}
	ks := make([]string, 0, len(d))
	for k := range d {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	var parts []string
	for _, k := range ks {
		parts = append(parts, fmt.Sprintf("%s %d", k, d[k]))
	}
	return strings.Join(parts, ", ")
}
