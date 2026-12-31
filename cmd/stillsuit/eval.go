package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Vishwa173/stillsuit/internal/dataset"
	"github.com/Vishwa173/stillsuit/internal/eval"
	"github.com/Vishwa173/stillsuit/internal/fetch"
	"github.com/Vishwa173/stillsuit/internal/pipeline"
	"github.com/Vishwa173/stillsuit/internal/store"
)

// evalCmd runs the evaluation sets through the pipeline (guide §25) inside the lab VM.
//
//	stillsuit eval run     queue every item of the frozen splits and scan until the queue is empty
//	stillsuit eval status  progress per set and split; verdicts for the dev split only
//	stillsuit eval score   the harness: re-score stored diffs under every table configuration
//
// Test-split verdicts are stored (the ablations re-score stored profiles) but never printed until
// `eval status -final`, which belongs to Day 11, after the rules are frozen.
func evalCmd(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: stillsuit eval run|status|score [flags]")
	}
	switch args[0] {
	case "run":
		return evalRun(args[1:])
	case "status":
		return evalStatus(args[1:])
	case "score":
		return evalScore(args[1:])
	}
	return fmt.Errorf("unknown eval command %q", args[0])
}

func evalRun(args []string) error {
	fs := flag.NewFlagSet("eval run", flag.ContinueOnError)
	pf := addPipeFlags(fs)
	fs.Set("db", stateDir+"/eval.db")
	fs.Set("reports", stateDir+"/eval-reports")
	fs.Set("j", "2")
	splits := fs.String("splits", "eval/splits", "dir with the frozen H.tsv, N.tsv, B.tsv")
	sets := fs.String("sets", "H,N,B", "which sets to queue")
	samples := fs.String("samples", stateDir+"/samples/datadog", "dataset checkout holding the sample zips (lab/samples.sh)")
	tmp := fs.String("tmp", stateDir+"/eval-tmp", "private dir for decrypted samples (one subdir per job, removed after)")
	workers := fs.Int("workers", 2, "jobs at once (each runs -j sandboxes)")
	queueOnly := fs.Bool("queue-only", false, "queue the items and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	lg := log.New(os.Stderr, "", log.Ltime)
	p, err := pf.open(lg)
	if err != nil {
		return err
	}
	defer p.DB.Close()

	queued := 0
	for _, set := range strings.Split(*sets, ",") {
		items, err := dataset.ReadFile(filepath.Join(*splits, set+".tsv"))
		if err != nil {
			return err
		}
		for _, it := range items {
			if err := queueItem(p.DB, it); err != nil {
				return fmt.Errorf("%s: %w", it.ID, err)
			}
			queued++
		}
	}
	lg.Printf("%d items in the queue (sets %s)", queued, *sets)
	if *queueOnly {
		return nil
	}
	if n, err := p.DB.Recover(); err != nil {
		return err
	} else if n > 0 {
		lg.Printf("requeued %d interrupted jobs", n)
	}
	if err := os.MkdirAll(*tmp, 0o700); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var wg sync.WaitGroup
	for range *workers {
		wg.Go(func() {
			// like the watcher: never cancelled mid-job; SIGTERM only stops new claims
			for ctx.Err() == nil {
				j, err := p.DB.Claim(context.Background())
				if errors.Is(err, store.ErrEmpty) {
					// retries wait out a backoff (not_before) and other workers may still be busy:
					// only stop when nothing is outstanding at all
					if n, err := p.DB.Outstanding(); err == nil && n == 0 {
						return
					}
					select {
					case <-ctx.Done():
					case <-time.After(15 * time.Second):
					}
					continue
				}
				if err != nil {
					lg.Printf("claim: %v", err)
					time.Sleep(15 * time.Second)
					continue
				}
				evalJob(p, j, *samples, *tmp, lg)
			}
		})
	}
	wg.Wait()
	lg.Printf("queue empty or stopped; `stillsuit eval status` for progress")
	return nil
}

// queueItem adds an item's release and job (dev before test, so dev results are ready to tune on
// first). Queuing again is a no-op.
func queueItem(db *store.DB, it dataset.Item) error {
	rid, _, err := db.AddRelease(&store.Release{Ecosystem: it.Eco, Name: it.Name, Version: it.Version,
		Signals: fmt.Sprintf(`["eval:%s"]`, it.ID)})
	if err != nil {
		return err
	}
	prio := 1.0
	if it.Split == "dev" {
		prio = 2
	}
	jid, err := db.Enqueue(rid, prio)
	if err != nil {
		return err
	}
	return db.AddEvalItem(store.EvalItem{ID: it.ID, Set: it.Set, Split: it.Split, Baseline: it.Baseline,
		Sample: it.Sample, JobID: jid})
}

// evalJob scans one item from local files: the sample zip (H, N) or the cached registry tarball (B),
// and the registry tarball of the baseline (H, B).
func evalJob(p *pipeline.Pipeline, j *store.Job, samples, tmp string, lg *log.Logger) {
	start := time.Now()
	it, err := p.DB.EvalItemForJob(j.ID)
	fail := func(permanent bool, err error) {
		lg.Printf("job %d %s attempt %d failed: %v", j.ID, j.Release.Name, j.Attempts, err)
		if ferr := p.DB.Fail(j.ID, j.Attempts, permanent, err); ferr != nil {
			lg.Printf("fail: %v", ferr)
		}
	}
	if err != nil {
		fail(true, err)
		return
	}
	r := j.Release
	var newA, oldA *fetch.Artifact
	if it.Sample != "" {
		zip := filepath.Join(samples, it.Sample)
		if _, err := os.Stat(zip); err != nil {
			fail(true, fmt.Errorf("sample not fetched (lab/samples.sh): %w", err))
			return
		}
		dir, err := os.MkdirTemp(tmp, it.ID+"-")
		if err != nil {
			fail(false, err)
			return
		}
		defer os.RemoveAll(dir)
		if newA, err = fetch.OpenSample(zip, r.Ecosystem, r.Name, r.Version, dir); errors.Is(err, fetch.ErrLimit) {
			if _, err := p.Unscannable(j, it.Baseline, err); err != nil {
				fail(false, err)
			} else {
				lg.Printf("EVAL %s %s %s: unscannable (%v): review", it.ID, r.Ecosystem, r.Name, err)
			}
			return
		} else if err != nil {
			fail(true, err)
			return
		}
	} else if newA, err = fetch.Fetch(p.Regs, r.Ecosystem, r.Name, r.Version, p.Cache); err != nil {
		fail(false, fmt.Errorf("fetch %s: %w", r.Version, err))
		return
	}
	if it.Baseline != "" {
		if oldA, err = fetch.Fetch(p.Regs, r.Ecosystem, r.Name, it.Baseline, p.Cache); err != nil {
			fail(false, fmt.Errorf("fetch baseline %s: %w", it.Baseline, err))
			return
		}
		// registry metadata (publisher, provenance) exists for B but not for removed samples: drop it
		// on both sides so it can't add false positives that H could never get credit for
		oldA.NPM = nil
	}
	newA.NPM = nil
	// before the scan: the decrypted sample is removed when this job returns
	extras, xerrs := computeExtras(p, oldA, newA)
	for _, e := range xerrs {
		lg.Printf("job %d %s: %v", j.ID, it.ID, e)
	}
	res, err := p.ScanArtifacts(context.Background(), j, oldA, newA)
	if err != nil {
		fail(false, err)
		return
	}
	if res.ReportDir == "" { // unscannable: no report dir
		lg.Printf("EVAL %s %s %s: unscannable: review", it.ID, r.Ecosystem, r.Name)
		return
	}
	if err := extras.write(res.ReportDir); err != nil {
		lg.Printf("job %d %s: write extras: %v", j.ID, it.ID, err)
	}
	shown := "scored (test split: hidden until Day 11)"
	if it.Split == "dev" {
		shown = fmt.Sprintf("%s score=%g", res.Verdict.Tier, res.Verdict.Score)
	}
	lg.Printf("EVAL %s %s %s %s -> %s: %s (%s)", it.ID, r.Ecosystem, r.Name, orNone(it.Baseline), r.Version, shown,
		time.Since(start).Round(time.Second))
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

// flagged is the guide's detection threshold: suspicious or worse (§25.2).
func flagged(tier string) bool { return tier == "suspicious" || tier == "malicious" }

func evalStatus(args []string) error {
	fs := flag.NewFlagSet("eval status", flag.ContinueOnError)
	dbFile := fs.String("db", stateDir+"/eval.db", "evaluation database")
	final := fs.Bool("final", false, "also show test-split verdicts (Day 11 only: rules frozen)")
	if err := fs.Parse(args); err != nil {
		return err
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
	type key struct{ set, split string }
	states := map[key]map[string]int{}
	hits := map[key][2]int{} // flagged, scored
	errs := map[string]int{}
	for _, r := range rows {
		k := key{r.Set, r.Split}
		if states[k] == nil {
			states[k] = map[string]int{}
		}
		states[k][r.State]++
		if r.State == store.Done {
			h := hits[k]
			h[1]++
			if flagged(r.Tier) {
				h[0]++
			}
			hits[k] = h
		}
		if r.State == store.Failed {
			e := r.Error
			if i := strings.IndexAny(e, ":\n"); i > 0 {
				e = e[:i]
			}
			errs[e]++
		}
	}
	keys := make([]key, 0, len(states))
	for k := range states {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(a, b int) bool {
		if keys[a].set != keys[b].set {
			return keys[a].set < keys[b].set
		}
		return keys[a].split < keys[b].split
	})
	fmt.Printf("%-3s %-5s %-50s %s\n", "set", "split", "jobs", "flagged >= suspicious (95% Wilson)")
	for _, k := range keys {
		var st []string
		for _, s := range []string{store.Done, store.Queued, store.Fetching, store.Static, store.Sandbox, store.Scoring,
			store.Failed, store.Skipped} {
			if n := states[k][s]; n > 0 {
				st = append(st, fmt.Sprintf("%s %d", s, n))
			}
		}
		res := "hidden (test split)"
		if k.split == "dev" || *final {
			h := hits[k]
			res = eval.Wilson(h[0], h[1], eval.Z95).String()
			if k.set == "B" {
				res = "FPR " + res
			} else {
				res = "recall " + res
			}
		}
		fmt.Printf("%-3s %-5s %-50s %s\n", k.set, k.split, strings.Join(st, ", "), res)
	}
	if t, err := db.Throughput(); err == nil && t.Done > 0 {
		fmt.Printf("\nthroughput: %d jobs in %.1f h = %.1f jobs/h; per job p50 %.0f s, p95 %.0f s; "+
			"%d sandbox runs, %d dropped events (%.2f%%)\n", t.Done, t.Hours, t.JobsPerHour, t.P50Secs, t.P95Secs,
			t.Runs, t.Dropped, 100*float64(t.Dropped)/float64(max(t.Runs, 1)))
	}
	if len(errs) > 0 {
		fmt.Println("\nfailures:")
		for e, n := range errs {
			fmt.Printf("  %4d  %s\n", n, e)
		}
	}
	return nil
}
