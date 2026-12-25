package fetch

import (
	"slices"
	"testing"
)

func TestPrevious(t *testing.T) {
	npm := []string{"1.0.0", "1.2.4", "2.0.0", "2.1.0-beta.1", "1.2.5", "10.0.0", "2.0.1+build"}
	for _, c := range []struct{ v, want string }{
		{"1.2.5", "1.2.4"},       // a backport diffs against its own line, not 2.0.0
		{"2.1.0", "2.0.1+build"}, // build metadata isn't a pre-release
		{"2.1.0-beta.1", "2.0.1+build"},
		{"10.0.0", "2.0.1+build"}, // numeric, not string, order
		{"1.0.0", ""},
	} {
		if got := Previous("npm", npm, c.v); got != c.want {
			t.Errorf("npm Previous(%s) = %q, want %q", c.v, got, c.want)
		}
	}
	py := []string{"2.31.0", "2.32.0rc1", "2.32.0", "2.32.0.post1", "2.32.1.dev3", "2.9"}
	for _, c := range []struct{ v, want string }{
		{"2.32.1", "2.32.0.post1"},
		{"2.32.0", "2.31.0"},
		{"2.10", "2.9"},
	} {
		if got := Previous("pypi", py, c.v); got != c.want {
			t.Errorf("pypi Previous(%s) = %q, want %q", c.v, got, c.want)
		}
	}
	for _, v := range []string{"1.0a1", "2.0.0rc2", "1.0.dev4", "3.0b1"} {
		if !Prerelease("pypi", v) {
			t.Errorf("%s should be a pre-release", v)
		}
	}
	for _, v := range []string{"1.0", "1.0.post2", "2024.12.14"} {
		if Prerelease("pypi", v) {
			t.Errorf("%s isn't a pre-release", v)
		}
	}
}

func TestPyPIVersions(t *testing.T) {
	page := `<a href="../../f/a.whl#sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa">stillsuit_fixture_pth-1.0.1-py3-none-any.whl</a>
<a href="x#sha256=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb">stillsuit-fixture-pth-1.0.0.tar.gz</a>
<a href="y#sha256=cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc">stillsuit_fixture_pth-1.0.1.tar.gz</a>
<a href="z#sha256=dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd">Stillsuit.Fixture.Pth-0.9.zip</a>
<a href="w#sha256=eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee">stillsuit_fixture_pth_extra-5.0-py3-none-any.whl</a>`
	got := pypiVersions("stillsuit-fixture-pth", page)
	slices.Sort(got)
	if want := []string{"0.9", "1.0.0", "1.0.1"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestParseSpec(t *testing.T) {
	for _, c := range []struct{ in, eco, name, ver string }{
		{"npm:@babel/core@7.26.0", "npm", "@babel/core", "7.26.0"},
		{"npm:chalk@5.4.0", "npm", "chalk", "5.4.0"},
		{"pypi:requests==2.32.3", "pypi", "requests", "2.32.3"},
	} {
		e, n, v, err := ParseSpec(c.in)
		if err != nil || e != c.eco || n != c.name || v != c.ver {
			t.Errorf("%s: %s %s %s %v", c.in, e, n, v, err)
		}
		if s := SpecString(e, n, v); s != c.in {
			t.Errorf("round trip %s -> %s", c.in, s)
		}
	}
	for _, bad := range []string{"chalk@1", "npm:@scope", "pypi:x=1", "go:x@1"} {
		if _, _, _, err := ParseSpec(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
