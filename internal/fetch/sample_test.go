package fetch

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testdata/samples/*.zip were made with Info-ZIP's `zip -P infected` (the dataset convention);
// wrongpw.zip with another password. Contents are harmless toys.
func TestOpenSample(t *testing.T) {
	cases := []struct {
		zip, eco, name, version, kind string
		want                          []string // files expected in the extracted artifact
	}{
		{"npm-tree.zip", "npm", "toy", "1.0.1", "npm-tgz", []string{"package.json", "x.js"}},
		{"npm-inner.zip", "npm", "toy", "1.0.1", "npm-tgz", []string{"package.json", "x.js"}},
		{"pypi-sdist-stream.zip", "pypi", "pytoy", "0.2", "sdist", []string{"pytoy/__init__.py", "setup.py"}},
		{"pypi-wheeltree.zip", "pypi", "pywheel", "0.3", "wheel",
			[]string{"pywheel-0.3.dist-info/METADATA", "pywheel-0.3.dist-info/WHEEL", "pywheel/__init__.py"}},
	}
	for _, c := range cases {
		t.Run(c.zip, func(t *testing.T) {
			dir := t.TempDir()
			a, err := OpenSample(filepath.Join("testdata/samples", c.zip), c.eco, c.name, c.version, dir)
			if err != nil {
				t.Fatal(err)
			}
			if a.Kind != c.kind || a.Name != c.name || a.Version != c.version || a.Size == 0 || len(a.SHA256) != 64 {
				t.Fatalf("%+v", a)
			}
			if c.kind == "wheel" && filepath.Base(a.File) != "pywheel-0.3-py3-none-any.whl" {
				t.Fatalf("wheel name %s", a.File)
			}
			// the artifact must extract like a registry download (static.Diff strips the top dir)
			out := filepath.Join(dir, "check")
			if _, err := Extract(a.File, out, a.Kind != "wheel", DefaultLimits); err != nil {
				t.Fatal(err)
			}
			got, _ := walkFiles(out)
			if strings.Join(got, ",") != strings.Join(c.want, ",") {
				t.Fatalf("files %v, want %v", got, c.want)
			}
			if b, _ := os.ReadFile(filepath.Join(out, c.want[len(c.want)-1])); len(b) == 0 {
				t.Fatal("empty file: not decrypted?")
			}
		})
	}
}

func TestOpenSampleErrors(t *testing.T) {
	_, err := OpenSample("testdata/samples/wrongpw.zip", "npm", "toy", "1.0.1", t.TempDir())
	if !errors.Is(err, ErrPassword) {
		t.Fatalf("wrong password: %v", err)
	}
	// an npm sample opened as PyPI has no Python package inside
	_, err = OpenSample("testdata/samples/npm-tree.zip", "pypi", "toy", "1.0.1", t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "no pypi package") {
		t.Fatalf("wrong ecosystem: %v", err)
	}
	// plain Extract refuses encrypted entries instead of writing ciphertext
	if _, err := Extract("testdata/samples/npm-tree.zip", t.TempDir(), false, DefaultLimits); err == nil ||
		!strings.Contains(err.Error(), "encrypted") {
		t.Fatalf("Extract: %v", err)
	}
}
