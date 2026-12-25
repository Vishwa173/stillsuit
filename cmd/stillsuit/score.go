package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/Vishwa173/stillsuit/internal/profile"
	"github.com/Vishwa173/stillsuit/internal/score"
	"github.com/Vishwa173/stillsuit/internal/static"
)

// scoreCmd applies rules/rules.yaml to stored diffs and prints the report (guide §22).
//
//	stillsuit score [-rules F] [-behaviour F] [-static F] [-o VERDICT.json] [-report REPORT.md] [-q]
func scoreCmd(args []string) error {
	fs := flag.NewFlagSet("score", flag.ContinueOnError)
	rulesFile := fs.String("rules", "rules/rules.yaml", "scoring rules")
	bFile := fs.String("behaviour", "", "behaviour diff JSON (stillsuit diff -o)")
	sFile := fs.String("static", "", "static diff JSON (stillsuit static -o)")
	out := fs.String("o", "", "write the verdict as JSON here")
	rep := fs.String("report", "", "write the Markdown report here")
	quiet := fs.Bool("q", false, "print only the tier line")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *bFile == "" && *sFile == "" || fs.NArg() > 0 {
		return errors.New("usage: stillsuit score [-rules F] [-behaviour F] [-static F] [-o F] [-report F] [-q]")
	}
	rs, err := score.Load(*rulesFile)
	if err != nil {
		return err
	}
	var bd *profile.BehaviourDiff
	var sd *static.Delta
	if *bFile != "" {
		bd = &profile.BehaviourDiff{}
		if err := readJSONFile(*bFile, bd); err != nil {
			return err
		}
	}
	if *sFile != "" {
		sd = &static.Delta{}
		if err := readJSONFile(*sFile, sd); err != nil {
			return err
		}
	}
	v := score.Evaluate(rs, bd, sd)
	if *out != "" {
		b, _ := json.MarshalIndent(v, "", "  ")
		if err := os.WriteFile(*out, append(b, '\n'), 0o644); err != nil {
			return err
		}
	}
	if *rep != "" {
		f, err := os.Create(*rep)
		if err != nil {
			return err
		}
		score.Report(f, v, bd, sd)
		if err := f.Close(); err != nil {
			return err
		}
	}
	if *quiet {
		fmt.Printf("%s score=%g rules=%s\n", v.Tier, v.Score, v.RulesSHA)
	} else {
		score.Report(os.Stdout, v, bd, sd)
	}
	return nil
}

func readJSONFile(file string, v any) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	return nil
}
