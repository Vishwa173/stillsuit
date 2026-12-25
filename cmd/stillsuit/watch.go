package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Vishwa173/stillsuit/internal/feed"
	"github.com/Vishwa173/stillsuit/internal/fetch"
	"github.com/Vishwa173/stillsuit/internal/pipeline"
	"github.com/Vishwa173/stillsuit/internal/score"
	"github.com/Vishwa173/stillsuit/internal/static"
	"github.com/Vishwa173/stillsuit/internal/store"
	"github.com/Vishwa173/stillsuit/internal/triage"
)

const stateDir = "/var/lib/stillsuit"

// pipeFlags are shared by scan and watch.
type pipeFlags struct {
	db, cache, reports, runner, staticRules, rules, semgrep, yara *string
	parallel                                                      *int
}

func addPipeFlags(fs *flag.FlagSet) *pipeFlags {
	return &pipeFlags{
		db:          fs.String("db", stateDir+"/stillsuit.db", "state database"),
		cache:       fs.String("cache", stateDir+"/cache", "artifact cache"),
		reports:     fs.String("reports", stateDir+"/reports", "report directory"),
		runner:      fs.String("runner", "lab/run.sh", "sandbox runner script"),
		staticRules: fs.String("static-rules", "rules/static.yaml", "static rules"),
		rules:       fs.String("rules", "rules/rules.yaml", "scoring rules"),
		semgrep:     fs.String("semgrep", "rules/semgrep", "Semgrep rules dir (empty: skip)"),
		yara:        fs.String("yara", "rules/yara", "YARA rules dir (empty: skip)"),
		parallel:    fs.Int("j", 3, "sandbox runs at once"),
	}
}

func (f *pipeFlags) open(lg *log.Logger) (*pipeline.Pipeline, error) {
	db, err := store.Open(*f.db)
	if err != nil {
		return nil, err
	}
	sr, err := static.LoadRules(*f.staticRules)
	if err != nil {
		return nil, err
	}
	rs, err := score.Load(*f.rules)
	if err != nil {
		return nil, err
	}
	runner, err := filepath.Abs(*f.runner)
	if err != nil {
		return nil, err
	}
	return &pipeline.Pipeline{DB: db, Regs: fetch.DefaultRegistries(), Cache: *f.cache, Reports: *f.reports,
		RunScript: runner, StaticRules: sr, Scanners: static.Scanners{SemgrepDir: *f.semgrep, YaraDir: *f.yara},
		Rules: rs, Parallel: *f.parallel, Log: lg}, nil
}

// scanCmd: the whole pipeline for one release (guide §23.2), recorded in the queue like a watched one.
//
//	stillsuit scan [-baseline VERSION] npm:name@version | pypi:name==version
func scanCmd(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	pf := addPipeFlags(fs)
	baseline := fs.String("baseline", "", "version to diff against (default: the previous release)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: stillsuit scan [-baseline V] npm:name@version | pypi:name==version")
	}
	eco, name, ver, err := fetch.ParseSpec(fs.Arg(0))
	if err != nil {
		return err
	}
	lg := log.New(os.Stderr, "", log.Ltime)
	p, err := pf.open(lg)
	if err != nil {
		return err
	}
	defer p.DB.Close()
	rid, _, err := p.DB.AddRelease(&store.Release{Ecosystem: eco, Name: name, Version: ver, Signals: `["manual"]`})
	if err != nil {
		return err
	}
	jid, err := p.DB.Enqueue(rid, triage.BurstPriority)
	if err != nil {
		return err
	}
	j, err := p.DB.Start(jid)
	if err != nil {
		return err
	}
	start := time.Now()
	res, err := p.Process(context.Background(), j, *baseline)
	if err != nil {
		p.DB.Fail(j.ID, store.MaxAttempts, true, err)
		return err
	}
	if res.Skipped != "" {
		fmt.Printf("skipped: %s\n", res.Skipped)
		return nil
	}
	v := res.Verdict
	fmt.Printf("%s %s -> %s: %s score=%g rules=%s (%s)\nreport: %s\n", fs.Arg(0), res.Baseline, ver, v.Tier, v.Score,
		v.RulesSHA, time.Since(start).Round(time.Second), res.ReportDir)
	return nil
}

// statusCmd prints the queue, recent verdicts and failures.
func statusCmd(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	dbFile := fs.String("db", stateDir+"/stillsuit.db", "state database")
	n := fs.Int("n", 10, "recent verdicts to show")
	if err := fs.Parse(args); err != nil {
		return err
	}
	db, err := store.Open(*dbFile)
	if err != nil {
		return err
	}
	defer db.Close()
	s, err := db.Stats(time.Hour)
	if err != nil {
		return err
	}
	fmt.Printf("releases %d, runs %d; jobs %v; verdicts %v; done in the last hour %d (median %.0fs)\n",
		s.Releases, s.Runs, s.States, s.Tiers, s.DoneInWindow, s.MedianScanSecs)
	for _, k := range []string{"feed.npm-changes", "feed.pypi-rss", "feed.npm-poll"} {
		if v, _ := db.Get(k); v != "" {
			fmt.Printf("checkpoint %s = %s\n", k, v)
		}
	}
	rec, err := db.Recent(*n)
	if err != nil {
		return err
	}
	for _, r := range rec {
		fmt.Println("  " + r)
	}
	fails, err := db.Failures(5)
	if err != nil {
		return err
	}
	for _, f := range fails {
		fmt.Println("  FAILED " + f)
	}
	return nil
}

// watchlistCmd builds the watch-lists (top npm by weekly downloads, top PyPI by 30-day downloads).
func watchlistCmd(args []string) error {
	fs := flag.NewFlagSet("watchlist", flag.ContinueOnError)
	dir := fs.String("dir", stateDir+"/watch", "where npm.tsv and pypi.tsv go")
	nNPM := fs.Int("npm", 3000, "top npm packages")
	nPyPI := fs.Int("pypi", 1000, "top PyPI projects")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return refreshWatchLists(context.Background(), *dir, *nNPM, *nPyPI)
}

func refreshWatchLists(ctx context.Context, dir string, nNPM, nPyPI int) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if nNPM > 0 {
		w, err := feed.TopNPM(ctx, nNPM)
		if err != nil {
			return fmt.Errorf("npm list: %w", err)
		}
		if err := w.Save(filepath.Join(dir, "npm.tsv")); err != nil {
			return err
		}
		fmt.Printf("npm: %d packages (top: %s %d/week)\n", len(w.Names), w.Names[0], w.Downloads[w.Names[0]])
	}
	if nPyPI > 0 {
		w, err := feed.TopPyPI(ctx, nPyPI)
		if err != nil {
			return fmt.Errorf("pypi list: %w", err)
		}
		if err := w.Save(filepath.Join(dir, "pypi.tsv")); err != nil {
			return err
		}
		fmt.Printf("pypi: %d projects (top: %s %d/30 days)\n", len(w.Names), w.Names[0], w.Downloads[w.Names[0]])
	}
	return nil
}

// watchCmd: continuous mode (guide §23.2). Feeds -> triage -> queue -> one worker running the pipeline.
func watchCmd(args []string) error {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	pf := addPipeFlags(fs)
	listDir := fs.String("lists", stateDir+"/watch", "watch-list dir (stillsuit watchlist)")
	noNPM := fs.Bool("no-npm", false, "don't follow the npm changes feed")
	noPyPI := fs.Bool("no-pypi", false, "don't follow PyPI")
	pollNames := fs.String("poll", "", "also poll these npm packages on the lab registry (comma-separated)")
	pollEvery := fs.Duration("poll-every", 5*time.Minute, "poll interval for -poll")
	statsEvery := fs.Duration("stats-every", 10*time.Minute, "how often to log a stats line (soak log)")
	statsFile := fs.String("stats", stateDir+"/watch-stats.jsonl", "stats lines are appended here")
	if err := fs.Parse(args); err != nil {
		return err
	}
	lg := log.New(os.Stderr, "", 0) // journald adds timestamps
	p, err := pf.open(lg)
	if err != nil {
		return err
	}
	defer p.DB.Close()
	if n, err := p.DB.Recover(); err != nil {
		return err
	} else if n > 0 {
		lg.Printf("recovered %d interrupted jobs", n)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	lists := map[string]*feed.WatchList{}
	for _, eco := range []string{"npm", "pypi"} {
		if (eco == "npm" && *noNPM) || (eco == "pypi" && *noPyPI) {
			continue
		}
		file := filepath.Join(*listDir, eco+".tsv")
		if st, err := os.Stat(file); err != nil || time.Since(st.ModTime()) > 7*24*time.Hour {
			lg.Printf("refreshing the %s watch-list (weekly)", eco)
			n := map[string][2]int{"npm": {3000, 0}, "pypi": {0, 1000}}[eco]
			if err := refreshWatchLists(ctx, *listDir, n[0], n[1]); err != nil {
				lg.Printf("watch-list refresh failed (keeping the old one): %v", err)
			}
		}
		w, err := feed.LoadWatchList(file)
		if err != nil {
			return fmt.Errorf("%s watch-list: %w (run stillsuit watchlist)", eco, err)
		}
		lists[eco] = w
		lg.Printf("watching %d %s packages", len(w.Names), eco)
	}

	var feeds []feed.Feed
	var npmF *feed.NPMChanges
	var pypiF *feed.PyPIRSS
	if w := lists["npm"]; w != nil {
		npmF = &feed.NPMChanges{Watch: w.Has}
		cp, _ := p.DB.Get("feed." + npmF.Name())
		if err := npmF.Resume(ctx, cp); err != nil {
			return err
		}
		feeds = append(feeds, npmF)
	}
	if w := lists["pypi"]; w != nil {
		pypiF = &feed.PyPIRSS{Watch: w.Has, Names: w.Names}
		cp, _ := p.DB.Get("feed." + pypiF.Name())
		pypiF.Resume(cp)
		feeds = append(feeds, pypiF)
	}
	if *pollNames != "" {
		pf := &feed.NPMPoll{Registry: p.Regs.NPM, Names: strings.Split(*pollNames, ","), Interval: *pollEvery}
		cp, _ := p.DB.Get("feed." + pf.Name())
		pf.Resume(cp)
		feeds = append(feeds, pf)
	}
	if len(feeds) == 0 {
		return errors.New("no feeds enabled")
	}

	var bursts triage.Bursts
	enqueue := func(rs []feed.Release) {
		for i := range rs {
			r := &rs[i]
			var dl int64
			if w := lists[r.Ecosystem]; w != nil {
				key := r.Name
				if r.Ecosystem == "pypi" {
					key = feed.Canonical(r.Name)
				}
				dl = w.Downloads[key]
			}
			prio, sig := triage.Score(r, dl)
			sj, _ := json.Marshal(sig)
			id, isNew, err := p.DB.AddRelease(&store.Release{Ecosystem: r.Ecosystem, Name: r.Name, Version: r.Version,
				PublishedAt: r.Published, Publisher: r.Publisher, Tarball: r.Tarball, Integrity: r.Integrity,
				HasProv: r.HasProv, Signals: string(sj)})
			if err != nil {
				lg.Printf("store %s: %v", fetch.SpecString(r.Ecosystem, r.Name, r.Version), err)
				continue
			}
			if !isNew {
				continue
			}
			if _, err := p.DB.Enqueue(id, prio); err != nil {
				lg.Printf("enqueue: %v", err)
				continue
			}
			lg.Printf("queued %s priority %.1f %v", fetch.SpecString(r.Ecosystem, r.Name, r.Version), prio, sig)
			if ids := bursts.Observe(r.Publisher, r.Name, id, r.Published); ids != nil {
				lg.Printf("BURST: %s published %d releases within %s; raising them", r.Publisher, len(ids), triage.BurstWindow)
				for _, rid := range ids {
					p.DB.Raise(rid, triage.BurstPriority)
				}
			}
		}
	}

	var wg sync.WaitGroup
	for _, f := range feeds {
		wg.Add(1)
		go func() {
			defer wg.Done()
			backoff := time.Minute
			for ctx.Err() == nil {
				rs, err := f.Next(ctx)
				enqueue(rs)
				if cerr := p.DB.Put("feed."+f.Name(), f.Checkpoint()); cerr != nil {
					lg.Printf("%s checkpoint: %v", f.Name(), cerr)
				}
				if err != nil && ctx.Err() == nil {
					lg.Printf("%s: %v (retrying in %s)", f.Name(), err, backoff)
					select {
					case <-ctx.Done():
					case <-time.After(backoff):
					}
					backoff = min(2*backoff, 15*time.Minute)
					continue
				}
				backoff = time.Minute
			}
		}()
	}

	// stats for the soak log
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(*statsEvery)
		defer t.Stop()
		for {
			logStats(lg, p.DB, *statsFile, npmF, pypiF)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()

	// the worker: never cancelled mid-job, so a sandbox run is never killed half-way (systemd gives
	// it TimeoutStopSec to finish); a crash instead is handled by Recover on the next start
	for ctx.Err() == nil {
		j, err := p.DB.Claim(context.Background())
		if errors.Is(err, store.ErrEmpty) {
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
		spec := fetch.SpecString(j.Release.Ecosystem, j.Release.Name, j.Release.Version)
		start := time.Now()
		res, err := p.Process(context.Background(), j, "")
		switch {
		case err != nil:
			lg.Printf("job %d %s attempt %d failed: %v", j.ID, spec, j.Attempts, err)
			if ferr := p.DB.Fail(j.ID, j.Attempts, false, err); ferr != nil {
				lg.Printf("fail: %v", ferr)
			}
		case res.Skipped != "":
			lg.Printf("job %d %s skipped: %s", j.ID, spec, res.Skipped)
		default:
			lg.Printf("VERDICT %s %s -> %s: %s score=%g (%s) %s", spec, res.Baseline, j.Release.Version,
				res.Verdict.Tier, res.Verdict.Score, time.Since(start).Round(time.Second), res.ReportDir)
		}
	}
	lg.Printf("stopping")
	wg.Wait()
	return nil
}

type statsLine struct {
	Time       time.Time      `json:"time"`
	Jobs       map[string]int `json:"jobs"`
	Tiers      map[string]int `json:"tiers"`
	Releases   int            `json:"releases"`
	Runs       int            `json:"runs"`
	DoneHour   int            `json:"done_last_hour"`
	MedianSecs float64        `json:"median_scan_s"`
	NPMChanges int64          `json:"npm_changes"`
	NPMWatched int64          `json:"npm_watched"`
	PyPIItems  int64          `json:"pypi_items"`
	HeapMB     float64        `json:"heap_mb"`
	Goroutines int            `json:"goroutines"`
	DiskFreeGB float64        `json:"disk_free_gb"`
}

func logStats(lg *log.Logger, db *store.DB, file string, npmF *feed.NPMChanges, pypiF *feed.PyPIRSS) {
	s, err := db.Stats(time.Hour)
	if err != nil {
		lg.Printf("stats: %v", err)
		return
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	l := statsLine{Time: time.Now().UTC(), Jobs: s.States, Tiers: s.Tiers, Releases: s.Releases, Runs: s.Runs,
		DoneHour: s.DoneInWindow, MedianSecs: s.MedianScanSecs, HeapMB: float64(ms.HeapAlloc) / (1 << 20),
		Goroutines: runtime.NumGoroutine()}
	if npmF != nil {
		l.NPMChanges, l.NPMWatched = npmF.Changes, npmF.Watched
	}
	if pypiF != nil {
		l.PyPIItems = pypiF.Items
	}
	var st syscall.Statfs_t
	if syscall.Statfs(stateDir, &st) == nil {
		l.DiskFreeGB = float64(st.Bavail) * float64(st.Bsize) / (1 << 30)
	}
	b, _ := json.Marshal(l)
	lg.Printf("STATS %s", b)
	if f, err := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
		f.Write(append(b, '\n'))
		f.Close()
	}
}
