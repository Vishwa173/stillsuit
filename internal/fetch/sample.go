package fetch

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// OpenSample turns a malware-dataset zip (encrypted with SamplePassword) into an artifact that the
// static diff and the sandbox can use like a registry download. dir must be private to the job
// (mode 0700) and removed when it ends: it holds the decrypted sample, which never goes into the
// shared cache (guide §12 rule 5: samples stay zipped except while being analysed).
//
// The dataset stores either the original file (.tgz, .tar.gz, .whl) or the unpacked package tree;
// a tree is packed the way the registry would serve it: npm "package/" tarball, an sdist with a
// "name-version/" top directory, or a wheel when the tree is an installed .dist-info layout.
func OpenSample(zipFile, eco, name, version, dir string) (*Artifact, error) {
	raw := filepath.Join(dir, "raw")
	x := &extractor{dest: raw, lim: DefaultLimits, password: SamplePassword}
	if err := os.MkdirAll(raw, 0o700); err != nil {
		return nil, err
	}
	if err := x.zip(zipFile); err != nil {
		return nil, fmt.Errorf("open sample: %w", err)
	}
	file, kind, err := locate(raw, eco)
	if err != nil {
		return nil, err
	}
	if file == "" { // a package tree: pack it
		tree := kind
		switch {
		case eco == "npm":
			file, kind = filepath.Join(dir, "sample.tgz"), "npm-tgz"
			err = packTar(tree, file, "package")
		case isFile(filepath.Join(tree, "setup.py")) || isFile(filepath.Join(tree, "pyproject.toml")):
			top := canonical(name) + "-" + version
			file, kind = filepath.Join(dir, top+".tar.gz"), "sdist"
			err = packTar(tree, file, top)
		default:
			whl := strings.ReplaceAll(canonical(name), "-", "_") + "-" + version + "-py3-none-any.whl"
			file, kind = filepath.Join(dir, whl), "wheel"
			err = packZip(tree, file)
		}
		if err != nil {
			return nil, fmt.Errorf("pack sample: %w", err)
		}
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	// readable by the sandbox user (uid 1000) when bind-mounted; the private dir still guards it
	if err := os.Chmod(file, 0o644); err != nil {
		return nil, err
	}
	h := sha256.Sum256(b)
	return &Artifact{Ecosystem: eco, Name: name, Version: version, File: file, Kind: kind,
		SHA256: hex.EncodeToString(h[:]), Size: int64(len(b))}, nil
}

func isFile(p string) bool { st, err := os.Stat(p); return err == nil && st.Mode().IsRegular() }

// locate finds the artifact inside an unpacked sample: the shallowest archive file of the right
// type (file, kind), else the shallowest package tree ("", tree dir).
func locate(root, eco string) (file, kind string, err error) {
	type hit struct {
		path  string
		depth int
	}
	var archives, trees []hit
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		depth := strings.Count(rel, string(os.PathSeparator))
		n := strings.ToLower(d.Name())
		if d.IsDir() {
			if n == "node_modules" || n == "__pycache__" {
				return filepath.SkipDir
			}
			return nil
		}
		switch {
		case eco == "npm" && (strings.HasSuffix(n, ".tgz") || strings.HasSuffix(n, ".tar.gz")),
			eco == "pypi" && (strings.HasSuffix(n, ".whl") || strings.HasSuffix(n, ".tar.gz") || strings.HasSuffix(n, ".zip")):
			archives = append(archives, hit{p, depth})
		case eco == "npm" && n == "package.json",
			eco == "pypi" && (n == "setup.py" || n == "pyproject.toml" || n == "pkg-info"):
			trees = append(trees, hit{filepath.Dir(p), depth})
		case eco == "pypi" && n == "wheel" && strings.HasSuffix(filepath.Dir(p), ".dist-info"):
			trees = append(trees, hit{filepath.Dir(filepath.Dir(p)), depth - 1})
		}
		return nil
	})
	if err != nil {
		return "", "", err
	}
	best := func(hs []hit) string {
		sort.Slice(hs, func(a, b int) bool {
			if hs[a].depth != hs[b].depth {
				return hs[a].depth < hs[b].depth
			}
			return hs[a].path < hs[b].path
		})
		return hs[0].path
	}
	if len(archives) > 0 {
		f := best(archives)
		switch {
		case eco == "npm":
			return f, "npm-tgz", nil
		case strings.HasSuffix(strings.ToLower(f), ".whl"):
			return f, "wheel", nil
		default:
			return f, "sdist", nil
		}
	}
	if len(trees) > 0 {
		return "", best(trees), nil
	}
	return "", "", fmt.Errorf("open sample: no %s package inside", eco)
}

// walkFiles lists regular files under dir (slash paths, sorted). The extractor wrote nothing else.
func walkFiles(dir string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	sort.Strings(out)
	return out, err
}

func packTar(dir, file, top string) error {
	files, err := walkFiles(dir)
	if err != nil {
		return err
	}
	f, err := os.Create(file)
	if err != nil {
		return err
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, rel := range files {
		if err := addFile(dir, rel, func(size int64) (io.Writer, error) {
			return tw, tw.WriteHeader(&tar.Header{Name: top + "/" + rel, Mode: 0o644, Size: size, Typeflag: tar.TypeReg})
		}); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	return f.Close()
}

func packZip(dir, file string) error {
	files, err := walkFiles(dir)
	if err != nil {
		return err
	}
	f, err := os.Create(file)
	if err != nil {
		return err
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	for _, rel := range files {
		if err := addFile(dir, rel, func(int64) (io.Writer, error) {
			return zw.CreateHeader(&zip.FileHeader{Name: rel, Method: zip.Deflate})
		}); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return f.Close()
}

func addFile(dir, rel string, open func(size int64) (io.Writer, error)) error {
	src, err := os.Open(filepath.Join(dir, filepath.FromSlash(rel)))
	if err != nil {
		return err
	}
	defer src.Close()
	st, err := src.Stat()
	if err != nil {
		return err
	}
	w, err := open(st.Size())
	if err != nil {
		return err
	}
	_, err = io.Copy(w, src)
	return err
}
