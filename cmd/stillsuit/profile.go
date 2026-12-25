package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Vishwa173/stillsuit/internal/profile"
)

// profileCmd builds profile.json for run directories, or compares two runs' profiles.
//
//	stillsuit profile [-sensitive FILE] RUNDIR...
//	stillsuit profile [-sensitive FILE] -compare RUNDIR_A RUNDIR_B   (exit 1 if they differ)
func profileCmd(args []string) error {
	fs := flag.NewFlagSet("profile", flag.ContinueOnError)
	sensFile := fs.String("sensitive", "rules/sensitive-paths.yaml", "sensitive-path list")
	compare := fs.Bool("compare", false, "compare two runs' profiles")
	quiet := fs.Bool("q", false, "only write profile.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	sens, err := profile.LoadGlobs(*sensFile)
	if err != nil {
		return err
	}
	dirs := fs.Args()
	if len(dirs) == 0 || *compare && len(dirs) != 2 {
		return errors.New("usage: stillsuit profile [-sensitive FILE] [-compare] RUNDIR [RUNDIR]")
	}
	var profs []*profile.Profile
	for _, d := range dirs {
		p, err := profile.Build(d, sens)
		if err != nil {
			return fmt.Errorf("%s: %w", d, err)
		}
		b, _ := json.MarshalIndent(p, "", "  ")
		if err := os.WriteFile(filepath.Join(d, "profile.json"), append(b, '\n'), 0o644); err != nil {
			return err
		}
		profs = append(profs, p)
		if !*quiet && !*compare {
			fmt.Printf("%s  %s (%s)\n", p.Run, p.Target, p.Variant)
			for _, k := range profile.Kinds {
				fmt.Printf("  %-15s %d\n", k, len(p.Features[k]))
			}
			fmt.Printf("  counters        %+v\n", p.Counters)
		}
	}
	if !*compare {
		return nil
	}
	onlyA, onlyB := profile.Diff(profs[0], profs[1])
	if len(onlyA)+len(onlyB) == 0 {
		fmt.Printf("identical: %s and %s\n", profs[0].Run, profs[1].Run)
		return nil
	}
	for _, f := range onlyA {
		fmt.Println("- " + f)
	}
	for _, f := range onlyB {
		fmt.Println("+ " + f)
	}
	return fmt.Errorf("profiles differ: %d only in %s, %d only in %s", len(onlyA), profs[0].Run, len(onlyB), profs[1].Run)
}
