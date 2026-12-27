// Package web serves the read-only dashboard (guide §23.3) with html/template: a live feed of
// verdicts with tier filters, a release page (report, behaviour diff side by side, process tree)
// and a stats page. No frontend build, no JavaScript.
//
// Everything shown can come from a malicious package (names, paths, URLs in the report), so it is
// only ever rendered through html/template's escaping, and the Markdown report through goldmark
// with its defaults: raw HTML dropped, dangerous link schemes removed.
package web

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"time"

	"github.com/Vishwa173/stillsuit/internal/profile"
	"github.com/Vishwa173/stillsuit/internal/store"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
)

//go:embed templates/*.html
var files embed.FS

// Tiers in display order.
var Tiers = []string{"malicious", "suspicious", "review", "clean"}

// Server is the dashboard.
type Server struct {
	DB *store.DB
	// ShowTest shows test-split verdicts of an evaluation database. Off until the rules are frozen
	// (guide §25.1): looking at test results while tuning would leak them into the rules.
	ShowTest bool
	Log      *log.Logger

	tmpl *template.Template
	md   goldmark.Markdown
}

// Handler returns the dashboard's routes.
func (s *Server) Handler() (http.Handler, error) {
	t, err := template.New("").Funcs(template.FuncMap{
		"ago":   ago,
		"pct":   func(a, b int) float64 { return pct(a, b) },
		"width": func(n, max int) int { return int(pct(n, max)) },
		"short": func(s string, n int) string { return shorten(s, n) },
	}).ParseFS(files, "templates/*.html")
	if err != nil {
		return nil, err
	}
	s.tmpl = t
	s.md = goldmark.New(goldmark.WithExtensions(extension.Table))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.feed)
	mux.HandleFunc("GET /job/{id}", s.job)
	mux.HandleFunc("GET /stats", s.stats)
	return secure(mux), nil
}

// secure adds headers that keep the page inert even if escaping were ever bypassed.
func secure(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; form-action 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		h.ServeHTTP(w, r)
	})
}

func (s *Server) render(w http.ResponseWriter, name string, data any) {
	var buf bytes.Buffer
	if err := s.tmpl.ExecuteTemplate(&buf, name, data); err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	buf.WriteTo(w)
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	if s.Log != nil {
		s.Log.Printf("dashboard: %v", err)
	}
	http.Error(w, "internal error", http.StatusInternalServerError)
}

var reEvalItem = regexp.MustCompile(`"eval:([HNB]-\d+)"`)

// row is a verdict as the feed shows it.
type row struct {
	store.VerdictRow
	Item   string // evaluation item ID, if any
	Hidden bool   // test-split verdict, not shown
	Rules  []string
}

func (s *Server) hidden() (map[int64]bool, error) {
	if s.ShowTest {
		return map[int64]bool{}, nil
	}
	return s.DB.TestJobs()
}

func (s *Server) feed(w http.ResponseWriter, r *http.Request) {
	tier := r.URL.Query().Get("tier")
	if tier != "" && !slices.Contains(Tiers, tier) {
		http.Error(w, "unknown tier", http.StatusBadRequest)
		return
	}
	hide, err := s.hidden()
	if err != nil {
		s.fail(w, err)
		return
	}
	vs, err := s.DB.Verdicts(tier, 300)
	if err != nil {
		s.fail(w, err)
		return
	}
	var rows []row
	for _, v := range vs {
		x := row{VerdictRow: v, Hidden: hide[v.JobID]}
		if m := reEvalItem.FindStringSubmatch(v.Signals); m != nil {
			x.Item = m[1]
		}
		if x.Hidden {
			if tier != "" {
				continue // a tier filter would reveal the tier
			}
		} else {
			x.Rules = ruleIDs(v.Hits)
		}
		rows = append(rows, x)
	}
	active, err := s.DB.Active(25)
	if err != nil {
		s.fail(w, err)
		return
	}
	st, err := s.DB.Stats(time.Hour)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, "feed.html", map[string]any{"Title": "Feed", "Refresh": 15, "Tier": tier, "Tiers": Tiers, "Rows": rows, "Active": active,
		"States": st.States, "HiddenCount": len(hide)})
}

// ruleIDs lists the rule IDs in a verdict's hits JSON.
func ruleIDs(hits string) []string {
	var hs []struct {
		Rule string `json:"rule"`
	}
	json.Unmarshal([]byte(hits), &hs)
	seen := map[string]bool{}
	var out []string
	for _, h := range hs {
		if h.Rule != "" && !seen[h.Rule] {
			seen[h.Rule] = true
			out = append(out, h.Rule)
		}
	}
	return out
}

// Feature is one behaviour feature in the side-by-side diff.
type Feature struct {
	Name          string
	InBase, InNew bool
}

// KindDiff is one feature kind in one environment.
type KindDiff struct {
	Kind     string
	Features []Feature
	Added    int
}

// EnvDiff is the side-by-side diff of one environment (dev or CI).
type EnvDiff struct {
	Env             string
	BaseRuns, Runs  int
	Kinds           []KindDiff
	NoBaseline      bool
}

func (s *Server) job(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	j, err := s.DB.Job(id)
	if errors.Is(err, store.ErrNoJob) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	hide, err := s.hidden()
	if err != nil {
		s.fail(w, err)
		return
	}
	data := map[string]any{"Title": j.Name, "Refresh": 0, "Job": j, "Hidden": hide[id], "HiddenCount": 0}
	if m := reEvalItem.FindStringSubmatch(j.Signals); m != nil {
		data["Item"] = m[1]
	}
	if j.Verdict != nil && !hide[id] {
		dir := j.Verdict.ReportDir
		if b, err := os.ReadFile(filepath.Join(dir, "report.md")); err == nil {
			var buf bytes.Buffer
			if err := s.md.Convert(b, &buf); err == nil {
				data["Report"] = template.HTML(buf.String()) // goldmark output: raw HTML already dropped
			}
		}
		var bd profile.BehaviourDiff
		if b, err := os.ReadFile(filepath.Join(dir, "behaviour.json")); err == nil && json.Unmarshal(b, &bd) == nil {
			envs, newRun, err := s.sideBySide(&bd)
			if err != nil {
				s.fail(w, err)
				return
			}
			data["Envs"] = envs
			if newRun != "" {
				tree, trunc, err := ProcessTree(newRun)
				if err != nil {
					s.fail(w, err)
					return
				}
				data["Tree"], data["TreeTruncated"], data["TreeRun"] = tree, trunc, filepath.Base(newRun)
			}
		}
	}
	s.render(w, "job.html", data)
}

// sideBySide unions each side's run profiles per environment. It also returns the directory of the
// first new-version run, whose process tree the page shows.
func (s *Server) sideBySide(bd *profile.BehaviourDiff) ([]EnvDiff, string, error) {
	dirs, err := s.DB.RunDirs(append(append([]string{}, bd.Baseline...), bd.New...))
	if err != nil {
		return nil, "", err
	}
	type side struct {
		runs  int
		feats map[string]map[string]bool // kind -> feature
	}
	load := func(ids []string, into map[string]*side) (first string) {
		for _, id := range ids {
			d := dirs[id]
			b, err := os.ReadFile(filepath.Join(d, "profile.json"))
			if err != nil {
				continue
			}
			var p profile.Profile
			if json.Unmarshal(b, &p) != nil {
				continue
			}
			if first == "" {
				first = d
			}
			sd := into[p.Variant]
			if sd == nil {
				sd = &side{feats: map[string]map[string]bool{}}
				into[p.Variant] = sd
			}
			sd.runs++
			for k, fs := range p.Features {
				if sd.feats[k] == nil {
					sd.feats[k] = map[string]bool{}
				}
				for _, f := range fs {
					sd.feats[k][f] = true
				}
			}
		}
		return first
	}
	base, nw := map[string]*side{}, map[string]*side{}
	load(bd.Baseline, base)
	first := load(bd.New, nw)
	var envs []string
	for e := range nw {
		envs = append(envs, e)
	}
	sort.Strings(envs)
	var out []EnvDiff
	for _, e := range envs {
		ed := EnvDiff{Env: e, Runs: nw[e].runs}
		b := base[e]
		if b == nil {
			b = &side{feats: map[string]map[string]bool{}}
			ed.NoBaseline = true
		}
		ed.BaseRuns = b.runs
		for _, k := range profile.Kinds {
			all := map[string]Feature{}
			for f := range b.feats[k] {
				all[f] = Feature{Name: f, InBase: true}
			}
			for f := range nw[e].feats[k] {
				x := all[f]
				x.Name, x.InNew = f, true
				all[f] = x
			}
			if len(all) == 0 {
				continue
			}
			kd := KindDiff{Kind: k}
			for _, f := range all {
				kd.Features = append(kd.Features, f)
				if f.InNew && !f.InBase {
					kd.Added++
				}
			}
			// new-only first, then shared, then gone; alphabetical within
			rank := func(f Feature) int {
				switch {
				case f.InNew && !f.InBase:
					return 0
				case f.InNew:
					return 1
				}
				return 2
			}
			sort.Slice(kd.Features, func(i, j int) bool {
				a, c := kd.Features[i], kd.Features[j]
				if rank(a) != rank(c) {
					return rank(a) < rank(c)
				}
				return a.Name < c.Name
			})
			ed.Kinds = append(ed.Kinds, kd)
		}
		out = append(out, ed)
	}
	return out, first, nil
}

func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	st, err := s.DB.Stats(time.Hour)
	if err != nil {
		s.fail(w, err)
		return
	}
	hours, err := s.DB.Hourly(24)
	if err != nil {
		s.fail(w, err)
		return
	}
	maxH := 1
	for _, h := range hours {
		maxH = max(maxH, h.Count)
	}
	runs, dropped, err := s.DB.RunHealth()
	if err != nil {
		s.fail(w, err)
		return
	}
	hide, err := s.hidden()
	if err != nil {
		s.fail(w, err)
		return
	}
	tiers := st.Tiers
	if len(hide) > 0 {
		tiers = nil // per-tier counts would include the hidden test split
	}
	var states []string
	for k := range st.States {
		states = append(states, k)
	}
	sort.Strings(states)
	s.render(w, "stats.html", map[string]any{"Title": "Stats", "Refresh": 60, "S": st, "States": states, "Tiers": Tiers, "TierCounts": tiers,
		"Hours": hours, "MaxHour": maxH, "Runs": runs, "Dropped": dropped, "HiddenCount": len(hide)})
}

func pct(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return 100 * float64(a) / float64(b)
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	d := time.Since(t).Round(time.Second)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
	return t.UTC().Format("2006-01-02")
}

func shorten(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

