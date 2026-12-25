package fetch

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type entry struct {
	name, body, link string
	typ              byte
}

func writeTgz(t *testing.T, entries []entry) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		h := &tar.Header{Name: e.name, Typeflag: typ, Mode: 0o755, Size: int64(len(e.body)), Linkname: e.link}
		if typ != tar.TypeReg {
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			tw.Write([]byte(e.body))
		}
	}
	tw.Close()
	gz.Close()
	f := filepath.Join(t.TempDir(), "x.tgz")
	os.WriteFile(f, buf.Bytes(), 0o644)
	return f
}

func TestExtractTgzHardened(t *testing.T) {
	f := writeTgz(t, []entry{
		{name: "package/package.json", body: `{"name":"x"}`},
		{name: "package/lib/a.js", body: "module.exports=1"},
		{name: "package/../../evil.sh", body: "x"},
		{name: "/etc/cron.d/evil", body: "x"},
		{name: "package/link", link: "/home/dev/.ssh/id_ed25519", typ: tar.TypeSymlink},
		{name: "package/hard", link: "/etc/shadow", typ: tar.TypeLink},
	})
	dest := t.TempDir()
	skipped, err := Extract(f, dest, true, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "lib/a.js")); string(b) != "module.exports=1" {
		t.Fatalf("lib/a.js = %q", b)
	}
	if st, _ := os.Stat(filepath.Join(dest, "lib/a.js")); st.Mode().Perm()&0o111 != 0 {
		t.Fatal("extracted file is executable")
	}
	if len(skipped) != 4 {
		t.Fatalf("want 4 skipped (.., absolute, symlink, hardlink), got %+v", skipped)
	}
	for _, p := range []string{"../evil.sh", "../../evil.sh", "link", "hard"} {
		if _, err := os.Lstat(filepath.Join(dest, p)); err == nil {
			t.Fatalf("%s was written", p)
		}
	}
}

func TestExtractSizeBomb(t *testing.T) {
	big := string(bytes.Repeat([]byte("A"), 2<<20))
	f := writeTgz(t, []entry{{name: "package/a", body: big}, {name: "package/b", body: big}})
	_, err := Extract(f, t.TempDir(), true, Limits{MaxTotal: 3 << 20, MaxFile: 4 << 20, MaxFiles: 10})
	if !errors.Is(err, ErrLimit) {
		t.Fatalf("want ErrLimit, got %v", err)
	}
	f = writeTgz(t, []entry{{name: "package/a", body: "1"}, {name: "package/b", body: "2"}, {name: "package/c", body: "3"}})
	if _, err := Extract(f, t.TempDir(), true, Limits{MaxTotal: 1 << 20, MaxFile: 1 << 20, MaxFiles: 2}); !errors.Is(err, ErrLimit) {
		t.Fatalf("file count: want ErrLimit, got %v", err)
	}
}

func TestExtractZipHardened(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name, body string, mode os.FileMode) {
		h := &zip.FileHeader{Name: name, Method: zip.Deflate}
		h.SetMode(mode)
		w, _ := zw.CreateHeader(h)
		w.Write([]byte(body))
	}
	add("pkg/__init__.py", "print(1)", 0o644)
	add("../escape.py", "x", 0o644)
	add("pkg/link", "/etc/passwd", os.ModeSymlink|0o777)
	zw.Close()
	f := filepath.Join(t.TempDir(), "x.whl")
	os.WriteFile(f, buf.Bytes(), 0o644)
	dest := t.TempDir()
	skipped, err := Extract(f, dest, false, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dest, "pkg/__init__.py")); err != nil {
		t.Fatal(err)
	}
	if len(skipped) != 2 {
		t.Fatalf("want 2 skipped, got %+v", skipped)
	}
}
