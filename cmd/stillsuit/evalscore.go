package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/Vishwa173/stillsuit/internal/dataset"
	"github.com/Vishwa173/stillsuit/internal/eval"
	"github.com/Vishwa173/stillsuit/internal/profile"
	"github.com/Vishwa173/stillsuit/internal/score"
	"github.com/Vishwa173/stillsuit/internal/static"
	"github.com/Vishwa173/stillsuit/internal/store"
)

// evalScore is the harness (guide §25.2–25.4): it re-scores what the eval runs stored, under every
// configuration of the results table, with the rules file given (so rules can be tuned on dev and
// the effect seen at once, with no new sandbox runs).
//
//	stillsuit eval score [-split dev|test] [-final] [-configs full,...] [-rules F] [-items F.tsv] [-disagree]
//
// The test split is refused without -final (Day 11, rules frozen), like `eval status`.
func evalScore(args []string) error {
	fl := flag.NewFlagSet("eval score", flag.ContinueOnError)
	dbFile := fl.String("db", stateDir+"/eval.db", "evaluation database")
	rulesFile := fl.String("rules", "rules/rules.yaml", "scoring rules")
	splits := fl.String("splits", "eval/splits", "frozen splits (for campaigns)")
	split := fl.String("split", "dev", "dev | test")
	final := fl.Bool("final", false, "allow -split test (Day 11 only: rules frozen)")
	configs := fl.String("configs", strings.Join(eval.Configs, ","), "rows of the table")
	items := fl.String("items", "", "also write every item's tier per configuration as TSV here")
	disagree := fl.Bool("disagree", false, "list items where full Stillsuit and GuardDog disagree")
	noInert := fl.Bool("exclude-inert", false, "leave out H and N samples that never installed (eval.Inert)")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if *split != "dev" && *split != "test" {
		return fmt.Errorf("-split %q: want dev or test", *split)
	}
	if *split == "test" && !*final {
		return errors.New("the test split is scored once, after the rules are frozen: add -final (Day 11)")
	}
	rs, err := score.Load(*rulesFile)
	if err != nil {
		return err
	}
	groups := map[string]string{}
	for _, set := range []string{"H", "N", "B"} {
		its, err := dataset.ReadFile(filepath.Join(*splits, set+".tsv"))
		if errors.Is(err, fs.ErrNotExist) {
			continue // a DB built from fewer sets (the lab check)
		} else if err != nil {
			return err
		}
		for _, it := range its {
			groups[it.ID] = it.Group
		}
	}
	db, err := store.Open(*dbFile)
	if err != nil {
		return err
	}
	defer db.Close()
	rows, err := db.EvalRows()
	if err != nil {
		return err
	}

	cfgs := strings.Split(*configs, ",")
	out := map[string][]eval.Outcome{}
	missing := map[string]int{}
	var pending, notScanned, loadErrs int
	inertN := map[string]int{}
	for _, r := range rows {
		if r.Split != *split {
			continue
		}
		base := eval.Outcome{Item: r.ID, Set: r.Set, Split: r.Split, Group: groups[r.ID], Eco: r.Eco}
		// Every item stays in the denominator: one that could not be scanned (a failed job, or one
		// too big to unpack) is review in every row, as the pipeline would report it, so a miss
		// can't hide as a failure.
		if r.State == store.Failed || (r.State == store.Done && r.ReportDir == "") {
			notScanned++
			for _, c := range cfgs {
				o := base
				o.Tier = score.Review
				out[c] = append(out[c], o)
			}
			continue
		}
		if r.State != store.Done {
			pending++
			continue
		}
		in, gd, err := loadInputs(r.ReportDir, cfgs)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", r.ID, err)
			loadErrs++
			continue
		}
		if r.Set != "B" {
			if base.Inert, err = inert(db, in.Behaviour.New); err != nil {
				return err
			}
		}
		if base.Inert {
			inertN[r.Set]++
			if *noInert {
				continue
			}
		}
		for _, c := range cfgs {
			o := base
			if c == eval.GuardDog {
				t, ok := gd.Tier()
				if !ok {
					missing[c]++
					continue
				}
				o.Tier, o.Score = t, gd.RiskScore.Score
			} else {
				bd, sd, err := eval.Ablate(c, in)
				if err != nil {
					fmt.Fprintf(os.Stderr, "%s %s: %v\n", r.ID, c, err)
					missing[c]++
					continue
				}
				v := score.Evaluate(rs, bd, sd)
				o.Tier, o.Score = v.Tier, v.Score
			}
			out[c] = append(out[c], o)
		}
	}

	fmt.Printf("split %s, rules %s (%s); %d not scanned (counted as review), %d not done yet, %d unreadable\n",
		*split, *rulesFile, rs.SHA[:12], notScanned, pending, loadErrs)
	verb := "included"
	if *noInert {
		verb = "excluded"
	}
	fmt.Printf("inert (never installed): H %d, N %d, %s\n\n", inertN["H"], inertN["N"], verb)
	printTable(os.Stdout, cfgs, out, missing)
	if *disagree {
		ds := eval.Disagreements(out[eval.Full], out[eval.GuardDog])
		fmt.Printf("\nfull vs GuardDog: %d disagreements (flagged = suspicious or worse)\n", len(ds))
		for _, d := range ds {
			fmt.Printf("  %-7s %-4s stillsuit %-10s guarddog %s\n", d.Item, d.Eco, d.Stillsuit, d.GuardDog)
		}
	}
	if *items != "" {
		if err := writeItems(*items, cfgs, out); err != nil {
			return err
		}
	}
	return nil
}

// loadInputs reads one item's stored diffs and the extras the configurations need.
func loadInputs(dir string, cfgs []string) (eval.Inputs, eval.GuardDogResult, error) {
	var in eval.Inputs
	var gd eval.GuardDogResult
	in.Behaviour = &profile.BehaviourDiff{}
	if err := readJSONFile(filepath.Join(dir, "behaviour.json"), in.Behaviour); err != nil {
		return in, gd, err
	}
	in.Static = &static.Delta{}
	if err := readJSONFile(filepath.Join(dir, "static.json"), in.Static); err != nil {
		return in, gd, err
	}
	for _, c := range cfgs {
		switch c {
		case eval.NoHistory:
			if f := filepath.Join(dir, StaticAbsFile); exists(f) {
				in.StaticAbs = &static.Delta{}
				if err := readJSONFile(f, in.StaticAbs); err != nil {
					return in, gd, err
				}
			}
		case eval.GuardDog:
			if f := filepath.Join(dir, GuardDogFile); exists(f) {
				if err := readJSONFile(f, &gd); err != nil {
					return in, gd, err
				}
			} else {
				gd.Error = "not run"
			}
		}
	}
	return in, gd, nil
}

// inert reads the new version's run logs and applies eval.Inert.
func inert(db *store.DB, runs []string) (bool, error) {
	dirs, err := db.RunDirs(runs)
	if err != nil {
		return false, err
	}
	var outs []string
	for _, id := range runs {
		b, err := os.ReadFile(filepath.Join(dirs[id], "output.log"))
		if err != nil {
			return false, nil // no log: can't tell, so not inert
		}
		outs = append(outs, string(b))
	}
	return eval.Inert(outs), nil
}

func exists(f string) bool { _, err := os.Stat(f); return err == nil }

// printTable prints the guide's §25.4 table, with Wilson 95% intervals.
func printTable(w io.Writer, cfgs []string, out map[string][]eval.Outcome, missing map[string]int) {
	fmt.Fprintf(w, "%-15s %-30s %-18s %-14s %-30s %-30s %-30s %-30s %s\n", "configuration", "recall H (versions)",
		"H campaign boot.", "H campaigns", "recall N", "FPR B (>= suspicious)", "FPR B (malicious)", "FPR B (>= review)", "unscored")
	for _, c := range cfgs {
		r := eval.Summarise(c, out[c])
		boot := "-"
		if r.HN > 0 {
			boot = fmt.Sprintf("[%.1f–%.1f]", 100*r.HBoot.Lo, 100*r.HBoot.Hi)
		}
		fmt.Fprintf(w, "%-15s %-30s %-18s %-14s %-30s %-30s %-30s %-30s %d\n", c,
			frac(r.HK, r.HN, r.HInt), boot, fmt.Sprintf("%g/%g", r.HCampaigns, r.HCampaignsN),
			frac(r.NK, r.NN, r.N), frac(r.BK, r.BN, r.BSusp), frac(r.BMalK, r.BN, r.BMal),
			frac(r.BRevK, r.BN, r.BReview), missing[c])
	}
}

func frac(k, n int, i eval.Interval) string {
	if n == 0 {
		return "-"
	}
	return i.String()
}

func writeItems(file string, cfgs []string, out map[string][]eval.Outcome) error {
	tier := map[string]map[string]string{} // item -> cfg -> tier
	var order []eval.Outcome
	for _, c := range cfgs {
		for _, o := range out[c] {
			if tier[o.Item] == nil {
				tier[o.Item] = map[string]string{}
				order = append(order, o)
			}
			tier[o.Item][c] = o.Tier
		}
	}
	var b strings.Builder
	b.WriteString("item\tset\tsplit\teco\tgroup\t" + strings.Join(cfgs, "\t") + "\n")
	for _, o := range order {
		b.WriteString(strings.Join([]string{o.Item, o.Set, o.Split, o.Eco, o.Group}, "\t"))
		for _, c := range cfgs {
			b.WriteString("\t" + tier[o.Item][c])
		}
		b.WriteString("\n")
	}
	return os.WriteFile(file, []byte(b.String()), 0o644)
}
