package score

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/Vishwa173/stillsuit/internal/profile"
	"github.com/Vishwa173/stillsuit/internal/static"
)

// Report writes the Markdown report a maintainer would read (guide §22.3). bd and sd may be nil.
// Domains in network evidence are defanged (example[.]com) so the report can be pasted without
// creating live links.
func Report(w io.Writer, v *Verdict, bd *profile.BehaviourDiff, sd *static.Delta) {
	name := v.Name
	if name == "" {
		name = "release"
	}
	fmt.Fprintf(w, "## %s %s → %s · %s\n\n", name, v.Old, v.New, strings.ToUpper(v.Tier))
	meta := []string{}
	if v.Ecosystem != "" {
		meta = append(meta, v.Ecosystem)
	}
	meta = append(meta, fmt.Sprintf("score %g", v.Score), "rules "+v.RulesSHA)
	if sd != nil {
		if sd.PublisherChange != nil {
			meta = append(meta, fmt.Sprintf("published by %q (previous: %q)", sd.PublisherChange[1], sd.PublisherChange[0]))
		}
		if sd.ProvenanceLost {
			meta = append(meta, fmt.Sprintf("no provenance (%s had it)", sd.Old))
		}
	}
	fmt.Fprintln(w, strings.Join(meta, " · "))
	if v.Incomplete {
		fmt.Fprintf(w, "\n**Incomplete:** runs %s dropped events, so behaviour may be missing.\n",
			strings.Join(bd.Incomplete, ", "))
	}
	for _, e := range v.Missing {
		fmt.Fprintf(w, "\n**No baseline for env %s:** only absolute rules applied there.\n", e)
	}

	var behaviour, stat []Hit
	for _, h := range mergeEnvs(v.Hits) {
		if h.Source == SrcStatic {
			stat = append(stat, h)
		} else {
			behaviour = append(behaviour, h)
		}
	}
	for _, sev := range []string{Critical, High, Medium, Low} {
		var hs []Hit
		for _, h := range behaviour {
			if h.Severity == sev {
				hs = append(hs, h)
			}
		}
		if len(hs) == 0 {
			continue
		}
		fmt.Fprintf(w, "\n### %s\n\n", strings.ToUpper(sev[:1])+sev[1:])
		for _, h := range hs {
			writeHit(w, h)
		}
	}
	if len(stat) > 0 {
		fmt.Fprintf(w, "\n### Static changes\n\n")
		for _, h := range stat {
			writeHit(w, h)
		}
	}
	if len(v.Hits) == 0 {
		fmt.Fprintf(w, "\nNo rule fired.\n")
	}

	fmt.Fprintln(w)
	if bd != nil {
		fmt.Fprintf(w, "Evidence: baseline runs %s; new runs %s\n", strings.Join(bd.Baseline, ", "),
			strings.Join(bd.New, ", "))
	}
	if att := attacks(v.Hits); len(att) > 0 {
		fmt.Fprintf(w, "ATT&CK: %s\n", strings.Join(att, ", "))
	}
}

func writeHit(w io.Writer, h Hit) {
	env := ""
	if h.Env != "" {
		env = " (" + h.Env + ")"
	}
	tag := ""
	if h.Unstable {
		tag = " · unstable, half weight"
	}
	fmt.Fprintf(w, "- **%s**%s: %s%s\n", h.Rule, env, h.Description, tag)
	seen := map[string]bool{}
	for _, e := range h.Evidence {
		f := e.Feature
		if e.Kind == profile.DNS || e.Kind == profile.HTTP || e.Kind == profile.Honey {
			f = Defang(f) // file names like index.js look like domains too, so only network kinds
		}
		line := e.Kind + ": " + f
		if e.Runs > 0 && !e.Stable {
			line += fmt.Sprintf(" (seen in %d/%d runs)", e.Seen, e.Runs)
		}
		if seen[line] {
			continue
		}
		seen[line] = true
		fmt.Fprintf(w, "  - `%s`\n", strings.ReplaceAll(line, "`", "'"))
	}
}

// mergeEnvs folds a rule's hits in several envs into one, so the report says "(ci, dev)" once.
// Env holds the joined names; evidence is the union.
func mergeEnvs(hs []Hit) []Hit {
	var out []Hit
	at := map[string]int{}
	for _, h := range hs {
		i, ok := at[h.Rule]
		if !ok {
			at[h.Rule] = len(out)
			h.Evidence = append([]Evidence(nil), h.Evidence...)
			out = append(out, h)
			continue
		}
		m := &out[i]
		if h.Env != "" {
			m.Env = strings.TrimPrefix(m.Env+", "+h.Env, ", ")
		}
		m.Unstable = m.Unstable && h.Unstable
		m.Evidence = append(m.Evidence, h.Evidence...)
	}
	return out
}

func attacks(hs []Hit) []string {
	set := map[string]bool{}
	for _, h := range hs {
		if h.Attack != "" {
			set[h.Attack] = true
		}
	}
	out := make([]string, 0, len(set))
	for a := range set {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

// Defang rewrites domain names (labels joined by dots, ending in a letter label) as
// example[.]com. File paths, IPs and version numbers are left alone.
func Defang(s string) string {
	var b strings.Builder
	for i, f := range strings.Split(s, " ") {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(defangWord(f))
	}
	return b.String()
}

func defangWord(w string) string {
	if strings.HasPrefix(w, "/") || strings.HasPrefix(w, "~") || strings.HasPrefix(w, "$") {
		return w
	}
	host, rest := w, ""
	if i := strings.IndexAny(w, "/:?"); i >= 0 {
		host, rest = w[:i], w[i:]
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return w
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 || strings.ContainsAny(tld, "0123456789") {
		return w
	}
	for _, l := range labels {
		if l == "" {
			return w
		}
	}
	return strings.Join(labels, "[.]") + rest
}
