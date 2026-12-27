package profile

import (
	"strings"
	"testing"
)

func prof(run, variant string, feats map[string][]string) *Profile {
	return &Profile{Run: run, Variant: variant, Features: feats}
}

func TestDiffVersions(t *testing.T) {
	common := []string{"install /usr/bin/node $BIN", "install /usr/bin/sh -c node build.js"}
	base := []*Profile{
		prof("b1d", "dev", map[string][]string{Exec: common}),
		prof("b1d'", "dev", map[string][]string{Exec: common}),
		prof("b1c", "ci", map[string][]string{Exec: common, DNS: {"api.github.com"}}),
	}
	evil := append([]string{"install /usr/bin/curl"}, common...)
	nw := []*Profile{
		prof("n1", "dev", map[string][]string{Exec: common}),
		prof("n2", "dev", map[string][]string{Exec: common, DNS: {"random-delay.example"}}),
		prof("n3", "ci", map[string][]string{Exec: evil, SensitiveRead: {"install ~/.npmrc"}, Honey: {"npm_token https body base64"}}),
		prof("n4", "ci", map[string][]string{Exec: evil, SensitiveRead: {"install ~/.npmrc"}, Honey: {"npm_token https body base64"}}),
	}
	d, err := DiffVersions(base, nw, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{ // env kind feature stable
		"dev dns random-delay.example false":        true,
		"ci exec install /usr/bin/curl true":        true,
		"ci sensitive_read install ~/.npmrc true":   true,
		"ci honey npm_token https body base64 true": true,
	}
	if len(d.Delta) != len(want) {
		t.Fatalf("delta: %+v", d.Delta)
	}
	for _, c := range d.Delta {
		k := c.Env + " " + c.Kind + " " + c.Feature + " " + map[bool]string{true: "true", false: "false"}[c.Stable]
		if !want[k] {
			t.Errorf("unexpected %q", k)
		}
	}
	if len(d.Absolute) != 1 || d.Absolute[0].Seen != 2 {
		t.Errorf("absolute: %+v", d.Absolute)
	}
	// CI-only payload must not be hidden by a dev baseline: drop the CI baseline run
	d, _ = DiffVersions(base[:2], nw, nil)
	if len(d.Missing) != 1 || d.Missing[0] != "ci" {
		t.Errorf("missing env: %v", d.Missing)
	}
	for _, c := range d.Delta {
		if c.Env == "ci" {
			t.Errorf("ci delta computed against dev baseline: %+v", c)
		}
	}
	// long-range baseline: drift shows what crept in since then
	long := []*Profile{prof("old", "dev", map[string][]string{Exec: common[:1]})}
	d, _ = DiffVersions(base, nw, long)
	if len(d.Drift) != 2 { // sh -c ..., and the dns
		t.Errorf("drift: %+v", d.Drift)
	}
}

// Set N: no baseline runs at all. Every env is Missing, nothing is a delta, absolutes still count.
func TestDiffVersionsNoBaseline(t *testing.T) {
	nw := []*Profile{
		{Run: "n1", Variant: "dev", Features: map[string][]string{Exec: {"install curl"}, Honey: {"npm_token -> http"}}},
		{Run: "n2", Variant: "ci", Features: map[string][]string{Exec: {"install curl"}}},
	}
	d, err := DiffVersions(nil, nw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Delta) != 0 || len(d.Absolute) != 1 || strings.Join(d.Missing, ",") != "ci,dev" {
		t.Fatalf("%+v", d)
	}
	if _, err := DiffVersions(nil, nil, nil); err == nil {
		t.Fatal("no new runs must be an error")
	}
}
