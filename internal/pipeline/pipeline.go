// Package pipeline takes one queued release through the whole scan (guide §23.1): pick a baseline,
// fetch both versions, static diff, sandbox runs (dev and CI, repeated), behaviour diff, score,
// report. Each stage is recorded in the job's state, so a crash resumes from the queue.
package pipeline

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Vishwa173/stillsuit/internal/fetch"
	"github.com/Vishwa173/stillsuit/internal/profile"
	"github.com/Vishwa173/stillsuit/internal/score"
	"github.com/Vishwa173/stillsuit/internal/static"
	"github.com/Vishwa173/stillsuit/internal/store"
)

// Envs are the sandbox variants every version runs in (guide §19.1).
var Envs = []string{"dev", "ci"}

// Pipeline holds what a scan needs. The fields mirror `stillsuit static` and `score` flags.
type Pipeline struct {
	DB          *store.DB
	Regs        fetch.Registries
	Cache       string // artifact cache
	Reports     string // report dirs: <Reports>/<eco>/<name>/<old>-<new>/
	RunScript   string // lab/run.sh (the sandbox runner)
	StaticRules []*static.Rule
	Scanners    static.Scanners
	Rules       *score.Rules
	Parallel    int // sandbox runs at once (default 3)
	Repeats     int // runs per version per env (default 2)
	Log         *log.Logger
}

// Result is a finished scan.
type Result struct {
	Baseline  string
	ReportDir string
	Verdict   *score.Verdict
	Skipped   string // why there was nothing to scan
}

// Process runs job j; baseline overrides the automatic choice. The job's final state (done,
// skipped, or the error for the caller to pass to store.Fail) is recorded by the caller for errors
// and by Process for success.
func (p *Pipeline) Process(ctx context.Context, j *store.Job, baseline string) (*Result, error) {
	r := j.Release
	eco, name, ver := r.Ecosystem, r.Name, r.Version
	if baseline == "" {
		vs, err := fetch.Versions(p.Regs, eco, name)
		if err != nil {
			return nil, fmt.Errorf("versions: %w", err)
		}
		baseline = fetch.Previous(eco, vs, ver)
		if baseline == "" {
			why := "first release: nothing to diff against"
			return &Result{Skipped: why}, p.DB.Skip(j.ID, why)
		}
	}
	if err := p.DB.SetBaseline(j.ID, baseline); err != nil {
		return nil, err
	}
	p.logf("job %d %s: baseline %s", j.ID, fetch.SpecString(eco, name, ver), baseline)

	oldA, err := fetch.Fetch(p.Regs, eco, name, baseline, p.Cache)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", baseline, err)
	}
	newA, err := fetch.Fetch(p.Regs, eco, name, ver, p.Cache)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", ver, err)
	}
	return p.analyse(ctx, j, oldA, newA, false)
}

// ScanArtifacts runs a job on artifacts the caller already holds (the evaluation harness: dataset
// samples and cached registry tarballs). Both versions install from their local files, so one diff
// never mixes a registry install with a file install. A nil oldA means no baseline (guide §25.1
// set N): no baseline runs, so only the absolute and static rules can fire.
func (p *Pipeline) ScanArtifacts(ctx context.Context, j *store.Job, oldA, newA *fetch.Artifact) (*Result, error) {
	base := ""
	if oldA != nil {
		base = oldA.Version
	}
	if err := p.DB.SetBaseline(j.ID, base); err != nil {
		return nil, err
	}
	return p.analyse(ctx, j, oldA, newA, true)
}

// analyse is the shared back half: static diff, sandbox runs, behaviour diff, score, report.
func (p *Pipeline) analyse(ctx context.Context, j *store.Job, oldA, newA *fetch.Artifact, files bool) (*Result, error) {
	eco, name, ver := newA.Ecosystem, newA.Name, newA.Version
	baseline, baseTarget, newTarget := "", "", ""
	if oldA != nil {
		baseline = oldA.Version
	}
	if files {
		newTarget = newA.File
		if oldA != nil {
			baseTarget = oldA.File
		}
	}
	if err := p.DB.SetState(j.ID, store.Static); err != nil {
		return nil, err
	}
	work, err := os.MkdirTemp("", "stillsuit-static-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	sd, err := static.Diff(oldA, newA, work, static.Options{Rules: p.StaticRules, Regs: p.Regs, DepAges: true,
		Scanners: p.Scanners})
	if errors.Is(err, fetch.ErrLimit) {
		return p.Unscannable(j, baseline, fmt.Errorf("static diff: %w", err))
	}
	if err != nil {
		return nil, fmt.Errorf("static diff: %w", err)
	}

	if err := p.DB.SetState(j.ID, store.Sandbox); err != nil {
		return nil, err
	}
	baseRuns, newRuns, err := p.sandbox(ctx, eco, name, baseline, ver, baseTarget, newTarget)
	if err != nil {
		return nil, err
	}

	if err := p.DB.SetState(j.ID, store.Scoring); err != nil {
		return nil, err
	}
	bp, err := loadProfiles(baseRuns)
	if err != nil {
		return nil, err
	}
	np, err := loadProfiles(newRuns)
	if err != nil {
		return nil, err
	}
	bd, err := profile.DiffVersions(bp, np, nil)
	if err != nil {
		return nil, err
	}
	v := score.Evaluate(p.Rules, bd, sd)
	pair := baseline + "-" + ver
	if baseline == "" {
		pair = "none-" + ver
	}
	dir := filepath.Join(p.Reports, eco, safe(name), pair)
	if err := writeReport(dir, bd, sd, v); err != nil {
		return nil, err
	}
	hits, _ := json.Marshal(v.Hits)
	if err := p.DB.Finish(j.ID, store.Verdict{Tier: v.Tier, Score: v.Score, RulesSHA: v.RulesSHA, ReportDir: dir,
		Hits: string(hits)}); err != nil {
		return nil, err
	}
	return &Result{Baseline: baseline, ReportDir: dir, Verdict: v}, nil
}

// Unscannable records a release that is too big to unpack safely (fetch.ErrLimit) as review
// instead of a failed job. As a failure it would never get a verdict, so padding a malicious
// release past the extraction limits would skip the scan entirely (fail-open). It has no report
// dir: nothing was analysed.
func (p *Pipeline) Unscannable(j *store.Job, baseline string, cause error) (*Result, error) {
	v := &score.Verdict{Ecosystem: j.Release.Ecosystem, Name: j.Release.Name, Old: baseline, New: j.Release.Version,
		Tier: score.Review, RulesSHA: p.Rules.SHA, Hits: []score.Hit{{Rule: UnscannableRule, Severity: "medium",
			Description: "too large to unpack safely, so not analysed: a human should look",
			Source:      "pipeline", Evidence: []score.Evidence{{Kind: "error", Feature: cause.Error(), Stable: true}}}}}
	hits, _ := json.Marshal(v.Hits)
	if err := p.DB.Finish(j.ID, store.Verdict{Tier: v.Tier, RulesSHA: v.RulesSHA, Hits: string(hits)}); err != nil {
		return nil, err
	}
	p.logf("job %d %s: unscannable, review: %v", j.ID, fetch.SpecString(v.Ecosystem, v.Name, v.New), cause)
	return &Result{Baseline: baseline, Verdict: v}, nil
}

// UnscannableRule names the hit of a release too big to analyse.
const UnscannableRule = "UNSCANNABLE"

func (p *Pipeline) logf(format string, a ...any) {
	if p.Log != nil {
		p.Log.Printf(format, a...)
	}
}

// sandbox returns the run dirs for both versions: complete stored baseline runs are reused (the
// previous version was usually scanned as the new one last time); the new version always runs.
// A target is a local artifact to install instead of name@version from the registry; base "" means
// there is no baseline to run.
func (p *Pipeline) sandbox(ctx context.Context, eco, name, base, ver, baseTarget, newTarget string) (baseRuns, newRuns []string, err error) {
	reps := p.Repeats
	if reps == 0 {
		reps = 2
	}
	type task struct{ version, env, target string }
	var tasks []task
	for _, env := range Envs {
		if base != "" {
			have, err := p.DB.Runs(eco, name, base, env)
			if err != nil {
				return nil, nil, err
			}
			for i := 0; i < len(have) && i < reps; i++ {
				baseRuns = append(baseRuns, have[i].Dir)
			}
			for i := len(have); i < reps; i++ {
				tasks = append(tasks, task{base, env, baseTarget})
			}
		}
		for range reps {
			tasks = append(tasks, task{ver, env, newTarget})
		}
	}
	par := p.Parallel
	if par == 0 {
		par = 3
	}
	sem := make(chan struct{}, par)
	var mu sync.Mutex
	var wg sync.WaitGroup
	var errs []error
	for _, t := range tasks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			dir, err := p.run(ctx, eco, name, t.version, t.env, t.target)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, fmt.Errorf("run %s %s: %w", t.version, t.env, err))
				return
			}
			if t.version == ver {
				newRuns = append(newRuns, dir)
			} else {
				baseRuns = append(baseRuns, dir)
			}
		}()
	}
	wg.Wait()
	return baseRuns, newRuns, errors.Join(errs...)
}

// run executes one sandbox run with the runner script and records it. target is a local artifact,
// or "" to install name@version from the registry.
func (p *Pipeline) run(ctx context.Context, eco, name, version, env, target string) (string, error) {
	switch {
	case target != "":
	case eco == "pypi":
		target = name + "==" + version
	default:
		target = name + "@" + version
	}
	args := []string{eco, target}
	if env == "ci" {
		args = append(args, "--ci")
	}
	start := time.Now()
	out, err := exec.CommandContext(ctx, p.RunScript, args...).Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return "", fmt.Errorf("%w: %s", err, lastLine(string(ee.Stderr)))
		}
		return "", err
	}
	dir, _, _ := strings.Cut(lastLine(string(out)), " ")
	var meta struct {
		ID      string `json:"id"`
		Exit    int    `json:"exit"`
		MS      int64  `json:"ms"`
		Dropped *int64 `json:"dropped"`
	}
	b, err := os.ReadFile(filepath.Join(dir, "meta.json"))
	if err != nil {
		return "", fmt.Errorf("runner output %q: %w", lastLine(string(out)), err)
	}
	if err := json.Unmarshal(b, &meta); err != nil {
		return "", err
	}
	dropped := int64(-1) // tracer gave no count: treat as incomplete, never reuse as a baseline
	if meta.Dropped != nil {
		dropped = *meta.Dropped
	}
	p.logf("  run %s %s %s: exit %d, %dms, dropped %d (%s)", name, version, env, meta.Exit, meta.MS, dropped,
		time.Since(start).Round(time.Second))
	return dir, p.DB.AddRun(store.Run{ID: meta.ID, Ecosystem: eco, Name: name, Version: version, Env: env, Dir: dir,
		Exit: meta.Exit, DurationMS: meta.MS, Dropped: dropped})
}

func lastLine(s string) string {
	var last string
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		if t := strings.TrimSpace(sc.Text()); t != "" {
			last = t
		}
	}
	return last
}

func loadProfiles(dirs []string) ([]*profile.Profile, error) {
	var ps []*profile.Profile
	for _, d := range dirs {
		b, err := os.ReadFile(filepath.Join(d, "profile.json"))
		if err != nil {
			return nil, err
		}
		var pr profile.Profile
		if err := json.Unmarshal(b, &pr); err != nil {
			return nil, fmt.Errorf("%s: %w", d, err)
		}
		ps = append(ps, &pr)
	}
	return ps, nil
}

func writeReport(dir string, bd *profile.BehaviourDiff, sd *static.Delta, v *score.Verdict) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for f, x := range map[string]any{"behaviour.json": bd, "static.json": sd, "verdict.json": v} {
		b, _ := json.MarshalIndent(x, "", "  ")
		if err := os.WriteFile(filepath.Join(dir, f), append(b, '\n'), 0o644); err != nil {
			return err
		}
	}
	f, err := os.Create(filepath.Join(dir, "report.md"))
	if err != nil {
		return err
	}
	score.Report(f, v, bd, sd)
	return f.Close()
}

// safe makes a package name usable as one path segment (@scope/name -> @scope_name).
func safe(name string) string { return strings.ReplaceAll(name, "/", "_") }
