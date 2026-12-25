package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Vishwa173/stillsuit/internal/fetch"
	"github.com/Vishwa173/stillsuit/internal/profile"
	"github.com/Vishwa173/stillsuit/internal/static"
)

// staticCmd fetches two versions through the lab proxy and prints their static diff.
//
//	stillsuit static [-rules F] [-cache DIR] [-o FILE] npm|pypi NAME OLD NEW
func staticCmd(args []string) error {
	fs := flag.NewFlagSet("static", flag.ContinueOnError)
	rulesFile := fs.String("rules", "rules/static.yaml", "static rules")
	cache := fs.String("cache", "/var/lib/stillsuit/cache", "artifact cache")
	out := fs.String("o", "", "write the delta as JSON here")
	ages := fs.Bool("dep-ages", true, "look up added npm dependencies' age")
	semgrepDir := fs.String("semgrep", "rules/semgrep", "Semgrep rules dir (empty: skip)")
	yaraDir := fs.String("yara", "rules/yara", "YARA rules dir (empty: skip)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 4 {
		return errors.New("usage: stillsuit static [-rules F] [-cache DIR] [-o FILE] npm|pypi NAME OLD NEW")
	}
	eco, name, oldV, newV := fs.Arg(0), fs.Arg(1), fs.Arg(2), fs.Arg(3)
	rules, err := static.LoadRules(*rulesFile)
	if err != nil {
		return err
	}
	regs := fetch.DefaultRegistries() // lab/fixtures inherits root/pypi, so it serves both
	oldA, err := fetch.Fetch(regs, eco, name, oldV, *cache)
	if err != nil {
		return err
	}
	newA, err := fetch.Fetch(regs, eco, name, newV, *cache)
	if err != nil {
		return err
	}
	work, err := os.MkdirTemp("", "stillsuit-static-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	d, err := static.Diff(oldA, newA, work, static.Options{Rules: rules, Regs: regs, DepAges: *ages,
		Scanners: static.Scanners{SemgrepDir: *semgrepDir, YaraDir: *yaraDir}})
	if err != nil {
		return err
	}
	if *out != "" {
		b, _ := json.MarshalIndent(d, "", "  ")
		if err := os.WriteFile(*out, append(b, '\n'), 0o644); err != nil {
			return err
		}
	}
	printStatic(d)
	return nil
}

func printStatic(d *static.Delta) {
	fmt.Printf("static diff %s %s: %s (%s) -> %s (%s), size x%.2f\n", d.Ecosystem, d.Name, d.Old, d.OldKind, d.New, d.NewKind, d.SizeRatio)
	fmt.Printf("  files: +%d ~%d -%d\n", len(d.FilesAdded), len(d.FilesChanged), len(d.FilesRemoved))
	for _, k := range sortedMapKeys(d.ScriptsAdded) {
		fmt.Printf("  SCRIPT ADDED    %s: %s\n", k, d.ScriptsAdded[k])
	}
	for k, v := range d.ScriptsChanged {
		fmt.Printf("  SCRIPT CHANGED  %s: %q -> %q\n", k, v[0], v[1])
	}
	if d.BuildBackend != nil {
		fmt.Printf("  BUILD BACKEND   %q -> %q\n", d.BuildBackend[0], d.BuildBackend[1])
	}
	for _, x := range d.DepsAdded {
		fmt.Printf("  DEP ADDED       %s %s (age %d days)\n", x.Name, x.Spec, x.AgeDays)
	}
	for _, p := range d.PthAdded {
		fmt.Printf("  PTH ADDED       %s\n", p)
	}
	for _, f := range d.Binaries {
		fmt.Printf("  BINARY          %s (%s, %d bytes)\n", f.Path, f.Binary, f.Size)
	}
	for _, f := range d.Obfuscated {
		fmt.Printf("  OBFUSCATED?     %s (entropy %.2f, longest line %d)\n", f.Path, f.Entropy, f.MaxLine)
	}
	if d.PublisherChange != nil {
		fmt.Printf("  PUBLISHER       %s -> %s\n", d.PublisherChange[0], d.PublisherChange[1])
	}
	if d.MaintainersChanged != nil {
		fmt.Printf("  MAINTAINERS     %s -> %s\n", d.MaintainersChanged[0], d.MaintainersChanged[1])
	}
	if d.ProvenanceLost {
		fmt.Println("  PROVENANCE LOST")
	}
	if d.RepoChanged != nil {
		fmt.Printf("  REPOSITORY      %s -> %s\n", d.RepoChanged[0], d.RepoChanged[1])
	}
	if d.VersionJump != "" {
		fmt.Printf("  VERSION JUMP    %s\n", d.VersionJump)
	}
	for _, h := range d.RuleHits {
		fmt.Printf("  RULE %-6s %-20s %s:%d (x%d)  %s\n", h.Severity, h.Rule, h.File, h.Line, h.Count, h.Snippet)
	}
	for _, s := range d.Skipped {
		fmt.Printf("  SKIPPED ENTRY   %s (%s)\n", s.Name, s.Reason)
	}
	for _, n := range d.Notes {
		fmt.Printf("  NOTE            %s\n", n)
	}
}

func sortedMapKeys(m map[string]string) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}

// diffCmd computes a behaviour diff from run directories (each must hold profile.json).
//
//	stillsuit diff -base RUN,RUN... -new RUN,RUN... [-long RUN,...] [-o FILE]
func diffCmd(args []string) error {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	base := fs.String("base", "", "baseline run dirs, comma-separated")
	nw := fs.String("new", "", "new-version run dirs, comma-separated")
	long := fs.String("long", "", "long-range baseline run dirs (guide §21.4)")
	out := fs.String("o", "", "write the diff as JSON here")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *base == "" || *nw == "" {
		return errors.New("usage: stillsuit diff -base RUN,... -new RUN,... [-long RUN,...] [-o FILE]")
	}
	load := func(list string) ([]*profile.Profile, error) {
		var ps []*profile.Profile
		for _, d := range strings.Split(list, ",") {
			if d == "" {
				continue
			}
			b, err := os.ReadFile(filepath.Join(d, "profile.json"))
			if err != nil {
				return nil, err
			}
			var p profile.Profile
			if err := json.Unmarshal(b, &p); err != nil {
				return nil, fmt.Errorf("%s: %w", d, err)
			}
			if p.Incomplete {
				fmt.Fprintf(os.Stderr, "warning: %s dropped events; its profile is incomplete\n", p.Run)
			}
			ps = append(ps, &p)
		}
		return ps, nil
	}
	b, err := load(*base)
	if err != nil {
		return err
	}
	n, err := load(*nw)
	if err != nil {
		return err
	}
	l, err := load(*long)
	if err != nil {
		return err
	}
	d, err := profile.DiffVersions(b, n, l)
	if err != nil {
		return err
	}
	if *out != "" {
		j, _ := json.MarshalIndent(d, "", "  ")
		if err := os.WriteFile(*out, append(j, '\n'), 0o644); err != nil {
			return err
		}
	}
	fmt.Printf("behaviour diff: %d baseline runs, %d new runs\n", len(b), len(n))
	if len(d.Delta) == 0 {
		fmt.Println("  no new behaviour")
	}
	for _, c := range d.Delta {
		tag := ""
		if !c.Stable {
			tag = fmt.Sprintf("  (unstable %d/%d)", c.Seen, c.Runs)
		}
		fmt.Printf("  NEW %-3s %-15s %s%s\n", c.Env, c.Kind, c.Feature, tag)
	}
	for _, c := range d.Absolute {
		fmt.Printf("  ABS %-3s %-15s %s\n", c.Env, c.Kind, c.Feature)
	}
	if len(d.Incomplete) > 0 {
		fmt.Printf("  incomplete (dropped events): %s\n", strings.Join(d.Incomplete, ", "))
	}
	if len(l) > 0 {
		fmt.Printf("  drift vs long-range baseline: %d features\n", len(d.Drift))
	}
	for _, e := range d.Missing {
		fmt.Printf("  no baseline for env %s: absolute rules only\n", e)
	}
	return nil
}
