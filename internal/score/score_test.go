package score

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Vishwa173/stillsuit/internal/profile"
	"github.com/Vishwa173/stillsuit/internal/static"
)

func realRules(t *testing.T) *Rules {
	t.Helper()
	rs, err := Load("../../rules/rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func ch(env, kind, f string, stable bool) profile.Change {
	seen := 2
	if !stable {
		seen = 1
	}
	return profile.Change{Env: env, Kind: kind, Feature: f, Seen: seen, Runs: 2, Stable: stable}
}

func ruleIDs(v *Verdict) string {
	var ids []string
	for _, h := range v.Hits {
		ids = append(ids, h.Rule)
	}
	return strings.Join(ids, ",")
}

// The fixture shapes from guide §24.1, as diffs, against the real rules file.
func TestFixtureShapes(t *testing.T) {
	rs := realRules(t)
	sh := "install /usr/bin/sh -c node run.js"
	npmScript := &static.Delta{Ecosystem: "npm", Name: "x", Old: "1.0.0", New: "1.0.1",
		ScriptsAdded: map[string]string{"postinstall": "node run.js"}}
	cases := []struct {
		name  string
		bd    *profile.BehaviourDiff
		sd    *static.Delta
		want  string
		rules string
	}{
		{"clean", &profile.BehaviourDiff{}, &static.Delta{Ecosystem: "npm"}, Clean, ""},
		{"postinstall-reader", &profile.BehaviourDiff{Delta: []profile.Change{
			ch("dev", "exec", sh, true), ch("dev", "sensitive_read", "install ~/.npmrc", true)}},
			npmScript, Suspicious, "SENSITIVE_READ_NEW,INSTALL_SCRIPT_ADDED,NEW_EXEC_SHELLOUT"},
		{"exfil", &profile.BehaviourDiff{Absolute: []profile.Change{
			ch("dev", "honey", "npm_token -> http (base64)", true)}}, npmScript, Malicious, ""},
		{"encrypted exfil", &profile.BehaviourDiff{Delta: []profile.Change{
			ch("ci", "sensitive_read", "install ~/.npmrc", true),
			ch("ci", "http", "POST collector.stillsuit-test.example/u", true)}}, nil, Malicious, ""},
		{"persistence", &profile.BehaviourDiff{
			Delta:    []profile.Change{ch("dev", "exec", sh, true)},
			Absolute: []profile.Change{ch("dev", "honey", "decoy modified ~/.claude/settings.json", true)}},
			npmScript, Suspicious, ""},
		{"raw-ip", &profile.BehaviourDiff{Delta: []profile.Change{
			ch("dev", "exec", sh, true), ch("dev", "connect", "install 203.0.113.7:4444", true)}},
			npmScript, Suspicious, "INSTALL_SCRIPT_ADDED,NEW_EXEC_SHELLOUT,RAW_IP_CONNECT"},
		{"dropper", &profile.BehaviourDiff{Delta: []profile.Change{
			ch("dev", "exec", sh, true), ch("dev", "exec", "install ~/.cache/.sys/stage2", true),
			ch("dev", "dns", "cdn.stillsuit-test.example", true)}}, npmScript, Suspicious, ""},
		{"only static script", nil, npmScript, Review, "INSTALL_SCRIPT_ADDED"},
		{"localhost connect ignored", &profile.BehaviourDiff{Delta: []profile.Change{
			ch("dev", "connect", "import 127.0.0.1:8080", true)}}, nil, Clean, ""},
		{"registry dns ignored", &profile.BehaviourDiff{Delta: []profile.Change{
			ch("dev", "dns", "registry.lab", true)}}, nil, Clean, ""},
	}
	for _, c := range cases {
		v := Evaluate(rs, c.bd, c.sd)
		if v.Tier != c.want {
			t.Errorf("%s: tier %s (score %g, hits %s), want %s", c.name, v.Tier, v.Score, ruleIDs(v), c.want)
		}
		if c.rules != "" && ruleIDs(v) != c.rules {
			t.Errorf("%s: hits %s, want %s", c.name, ruleIDs(v), c.rules)
		}
	}
}

func TestUnstableHalfWeight(t *testing.T) {
	rs := realRules(t)
	bd := &profile.BehaviourDiff{Delta: []profile.Change{ch("dev", "sensitive_read", "install ~/.npmrc", false)}}
	v := Evaluate(rs, bd, nil)
	if v.Score != 3 || !v.Hits[0].Unstable || v.Tier != Review {
		t.Fatalf("unstable read: score %g tier %s, want 3 review", v.Score, v.Tier)
	}
	// stable in one env beats unstable in the other; the rule still counts once
	bd.Delta = append(bd.Delta, ch("ci", "sensitive_read", "install ~/.npmrc", true))
	if v := Evaluate(rs, bd, nil); v.Score != 6 {
		t.Fatalf("score %g, want 6 (rule counted once, best env)", v.Score)
	}
}

func TestIncompleteForcesReview(t *testing.T) {
	v := Evaluate(realRules(t), &profile.BehaviourDiff{Incomplete: []string{"r1"}}, nil)
	if v.Tier != Review {
		t.Fatalf("tier %s, want review", v.Tier)
	}
}

func TestCombinationNeedsSameEnv(t *testing.T) {
	rs := realRules(t)
	bd := &profile.BehaviourDiff{Delta: []profile.Change{
		ch("dev", "sensitive_read", "install ~/.npmrc", true),
		ch("ci", "http", "GET x.example/", true)}}
	if v := Evaluate(rs, bd, nil); v.Tier == Malicious {
		t.Fatalf("read in dev + request in ci must not combine: %s", ruleIDs(v))
	}
}

func TestParseErrors(t *testing.T) {
	for name, y := range map[string]string{
		"bad threshold": "thresholds: {review: 8, suspicious: 3}\nrules: []",
		"dup id":        "thresholds: {review: 3, suspicious: 8}\nrules: [{id: A, severity: low, source: delta, kind: dns}, {id: A, severity: low, source: delta, kind: dns}]",
		"forward ref":   "thresholds: {review: 3, suspicious: 8}\nrules: [{id: C, severity: high, requires: [A]}, {id: A, severity: low, source: delta, kind: dns}]",
		"bad regex":     "thresholds: {review: 3, suspicious: 8}\nrules: [{id: A, severity: low, source: delta, kind: dns, match: '('}]",
		"no kind":       "thresholds: {review: 3, suspicious: 8}\nrules: [{id: A, severity: low, source: delta}]",
	} {
		if _, err := Parse([]byte(y)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestReportAndDefang(t *testing.T) {
	rs := realRules(t)
	bd := &profile.BehaviourDiff{Baseline: []string{"b1"}, New: []string{"n1"}, Absolute: []profile.Change{
		ch("ci", "honey", "npm_token -> http:POST collector.evil.example/up (base64)", true),
		ch("dev", "honey", "npm_token -> http:POST collector.evil.example/up (base64)", true)}}
	sd := &static.Delta{Ecosystem: "npm", Name: "acme", Old: "1.0.0", New: "1.0.1",
		ScriptsAdded: map[string]string{"postinstall": "node index.js"}}
	v := Evaluate(rs, bd, sd)
	var b bytes.Buffer
	Report(&b, v, bd, sd)
	out := b.String()
	if n := strings.Count(out, "**HONEYTOKEN_EXFIL** (ci, dev)"); n != 1 {
		t.Errorf("want one merged HONEYTOKEN_EXFIL bullet for ci and dev, got %d:\n%s", n, out)
	}
	if n := strings.Count(out, "collector[.]evil"); n != 1 {
		t.Errorf("merged evidence should be de-duplicated, got %d copies", n)
	}
	for _, want := range []string{"## acme 1.0.0 → 1.0.1 · MALICIOUS", "### Critical", "collector[.]evil[.]example",
		"### Static changes", "postinstall: node index.js", "ATT&CK: T1041, T1195.001"} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
	for in, want := range map[string]string{"~/.npmrc": "~/.npmrc", "1.2.3": "1.2.3", "a.example:443": "a[.]example:443",
		"10.0.0.1:80": "10.0.0.1:80"} {
		if got := Defang(in); got != want {
			t.Errorf("Defang(%q) = %q, want %q", in, got, want)
		}
	}
}
