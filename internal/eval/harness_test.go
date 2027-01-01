package eval

import (
	"encoding/json"
	"testing"

	"github.com/Vishwa173/stillsuit/internal/profile"
	"github.com/Vishwa173/stillsuit/internal/score"
	"github.com/Vishwa173/stillsuit/internal/static"
)

func ch(env, kind, f string) profile.Change {
	return profile.Change{Env: env, Kind: kind, Feature: f, Seen: 2, Runs: 2, Stable: true}
}

func inputs() Inputs {
	return Inputs{
		Behaviour: &profile.BehaviourDiff{Baseline: []string{"b1"}, New: []string{"n1", "n2"},
			Delta: []profile.Change{ch("dev", profile.Exec, "install sh"), ch("ci", profile.Connect, "install 1.2.3.4:443")},
			Absolute: []profile.Change{ch("ci", profile.Honey, "npm -> http (base64)"),
				ch("dev", profile.WriteOutside, "install ~/.bashrc")},
			Missing: []string{"ci"}},
		Static:    &static.Delta{Old: "1.0.0", New: "1.0.1", ScriptsAdded: map[string]string{"postinstall": "node x"}},
		StaticAbs: &static.Delta{New: "1.0.1", ScriptsAdded: map[string]string{"postinstall": "node x"}},
	}
}

func TestAblate(t *testing.T) {
	in := inputs()
	bd, sd, _ := Ablate(StaticOnly, in)
	if bd != nil || sd != in.Static {
		t.Fatal("static-only")
	}
	bd, sd, _ = Ablate(DynOnly, in)
	if bd != in.Behaviour || sd != nil {
		t.Fatal("dynamic-only")
	}
	bd, _, _ = Ablate(NoHoney, in)
	if len(bd.Absolute) != 1 || bd.Absolute[0].Kind != profile.WriteOutside || len(bd.Delta) != 2 {
		t.Fatalf("no-honeytokens: %+v", bd)
	}
	bd, _, _ = Ablate(NoCI, in)
	if len(bd.Delta) != 1 || len(bd.Absolute) != 1 || len(bd.Missing) != 0 {
		t.Fatalf("no-ci: %+v", bd)
	}
	if len(in.Behaviour.Delta) != 2 || len(in.Behaviour.Missing) != 1 {
		t.Fatal("ablation changed the stored diff")
	}
	bd, sd, err := Ablate(NoHistory, in)
	if err != nil {
		t.Fatal(err)
	}
	// like set N: only absolute features, static against nothing
	if len(bd.Baseline) != 0 || len(bd.Delta) != 0 || len(bd.Absolute) != 2 || sd != in.StaticAbs ||
		len(bd.Missing) != 2 {
		t.Fatalf("no-history: %+v %+v", bd, sd)
	}
	in.StaticAbs = nil
	if _, _, err := Ablate(NoHistory, in); err == nil {
		t.Fatal("no-history without static-abs.json should fail, not fall back to the diff")
	}
	// N items have no baseline: no-history is the same as full
	n := Inputs{Behaviour: &profile.BehaviourDiff{New: []string{"n1"}}, Static: &static.Delta{New: "1.0.0"}}
	if bd, sd, err := Ablate(NoHistory, n); err != nil || bd != n.Behaviour || sd != n.Static {
		t.Fatalf("no-history on N: %v", err)
	}
}

func TestSummarise(t *testing.T) {
	os := []Outcome{
		{Item: "H-1", Set: "H", Group: "a", Tier: score.Malicious},
		{Item: "H-2", Set: "H", Group: "a", Tier: score.Clean},
		{Item: "H-3", Set: "H", Group: "b", Tier: score.Review},
		{Item: "N-1", Set: "N", Tier: score.Suspicious},
		{Item: "B-1", Set: "B", Tier: score.Clean},
		{Item: "B-2", Set: "B", Tier: score.Review},
		{Item: "B-3", Set: "B", Tier: score.Suspicious},
		{Item: "B-4", Set: "B", Tier: score.Malicious},
	}
	r := Summarise(Full, os)
	if r.HK != 1 || r.HN != 3 || r.HCampaigns != 1 || r.HCampaignsN != 2 || r.HMacro != 0.25 {
		t.Fatalf("H: %+v", r)
	}
	if r.NK != 1 || r.NN != 1 {
		t.Fatalf("N: %+v", r)
	}
	if r.BK != 2 || r.BMalK != 1 || r.BRevK != 3 || r.BN != 4 {
		t.Fatalf("B: %+v", r)
	}
	gd := []Outcome{{Item: "H-1", Set: "H", Tier: score.Clean}, {Item: "H-2", Set: "H", Tier: score.Clean},
		{Item: "B-1", Set: "B", Tier: score.Suspicious}}
	ds := Disagreements(os, gd)
	if len(ds) != 2 || ds[0].Item != "B-1" || ds[1].Item != "H-1" {
		t.Fatalf("disagreements: %+v", ds)
	}
}

func TestGuardDogTier(t *testing.T) {
	for label, want := range map[string]string{"high_risk": score.Malicious, "suspicious": score.Suspicious,
		"low": score.Review, "no_risks_detected": score.Clean} {
		var g GuardDogResult
		js := `{"issues": 3, "results": {"threat-x": [{"location": "a.js:1"}], "capability-y": {}},
			"risk_score": {"score": 8.8, "label": "` + label + `"}}`
		if err := json.Unmarshal([]byte(js), &g); err != nil {
			t.Fatal(err)
		}
		if got, ok := g.Tier(); !ok || got != want {
			t.Errorf("%s: got %q %v", label, got, ok)
		}
		if r := g.Rules(); len(r) != 1 || r[0] != "threat-x" {
			t.Errorf("rules: %v", r)
		}
	}
	if _, ok := (GuardDogResult{Error: "timeout"}).Tier(); ok {
		t.Error("a failed scan must not count as clean")
	}
}

func TestInert(t *testing.T) {
	failed := "npm ERR! 404 Not Found - GET http://registry.lab:4873/gone\nstillsuit: install exit 1\nstillsuit: nothing installed\n"
	ok := "added 3 packages\nstillsuit: install exit 0\nstillsuit: package x\n"
	slow := "stillsuit: install exit 124\n"
	for name, c := range map[string]struct {
		outs []string
		want bool
	}{
		"all runs failed":   {[]string{failed, failed, failed, failed}, true},
		"one run installed": {[]string{failed, ok, failed, failed}, false},
		"timeout ran code":  {[]string{failed, slow}, false},
		"no install line":   {[]string{"crashed early\n"}, false},
		"no runs":           {nil, false},
	} {
		if got := Inert(c.outs); got != c.want {
			t.Errorf("%s: got %v", name, got)
		}
	}
}
