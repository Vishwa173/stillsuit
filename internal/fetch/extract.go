package fetch

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Limits caps what an archive may expand to (malicious archives attack analysis tools too).
type Limits struct {
	MaxTotal int64 // bytes, all files
	MaxFile  int64 // bytes, one file
	MaxFiles int
}

var DefaultLimits = Limits{MaxTotal: 200 << 20, MaxFile: 50 << 20, MaxFiles: 20000}

// Skipped records archive entries that were not extracted, and why.
type Skipped struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// ErrLimit means the archive exceeded Limits; extraction stops.
var ErrLimit = errors.New("archive exceeds extraction limits")

// safeName cleans an entry name and rejects absolute paths and any ".." component (zip slip).
func safeName(name string) (string, error) {
	n := strings.ReplaceAll(name, "\\", "/")
	if strings.HasPrefix(n, "/") || filepath.VolumeName(n) != "" {
		return "", fmt.Errorf("absolute path")
	}
	for _, part := range strings.Split(n, "/") {
		if part == ".." {
			return "", fmt.Errorf("parent-directory component")
		}
	}
	c := path.Clean(n)
	if c == "." || c == "" {
		return "", fmt.Errorf("empty name")
	}
	return c, nil
}

// Extract unpacks an .tgz/.tar.gz or .whl/.zip into dest. Only regular files and directories are
// written; symlinks, hardlinks and devices are skipped and reported. stripTop removes the first
// path component (npm's "package/", an sdist's "name-1.0/").
func Extract(file, dest string, stripTop bool, lim Limits) ([]Skipped, error) {
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return nil, err
	}
	x := &extractor{dest: dest, strip: stripTop, lim: lim}
	var err error
	if strings.HasSuffix(file, ".whl") || strings.HasSuffix(file, ".zip") {
		err = x.zip(file)
	} else {
		err = x.tgz(file)
	}
	return x.skipped, err
}

type extractor struct {
	password []byte // for encrypted zip entries (ExtractSample)
	dest     string
	strip    bool
	lim      Limits
	total    int64
	files    int
	skipped  []Skipped
}

func (x *extractor) skip(name, why string) { x.skipped = append(x.skipped, Skipped{name, why}) }

func (x *extractor) target(name string) (string, bool) {
	c, err := safeName(name)
	if err != nil {
		x.skip(name, err.Error())
		return "", false
	}
	if x.strip {
		_, rest, ok := strings.Cut(c, "/")
		if !ok {
			return "", false // the top directory itself
		}
		c = rest
	}
	t := filepath.Join(x.dest, filepath.FromSlash(c))
	if !strings.HasPrefix(t, filepath.Clean(x.dest)+string(os.PathSeparator)) {
		x.skip(name, "outside destination")
		return "", false
	}
	return t, true
}

func (x *extractor) write(t string, r io.Reader, size int64) error {
	x.files++
	if x.files > x.lim.MaxFiles {
		return fmt.Errorf("%w: more than %d files", ErrLimit, x.lim.MaxFiles)
	}
	if size > x.lim.MaxFile {
		return fmt.Errorf("%w: a file of %d bytes", ErrLimit, size)
	}
	if err := os.MkdirAll(filepath.Dir(t), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(t, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644) // never executable
	if err != nil {
		return err
	}
	defer f.Close()
	// count real bytes, not the header's claim
	n, err := io.Copy(f, io.LimitReader(r, x.lim.MaxFile+1))
	x.total += n
	if err != nil {
		return err
	}
	if n > x.lim.MaxFile || x.total > x.lim.MaxTotal {
		return fmt.Errorf("%w: %d bytes total", ErrLimit, x.total)
	}
	return nil
}

func (x *extractor) tgz(file string) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		switch h.Typeflag {
		case tar.TypeReg: // Go maps the old TypeRegA to TypeReg
			if t, ok := x.target(h.Name); ok {
				if err := x.write(t, tr, h.Size); err != nil {
					return err
				}
			}
		case tar.TypeDir:
			if t, ok := x.target(h.Name); ok {
				if err := os.MkdirAll(t, 0o755); err != nil {
					return err
				}
			}
		case tar.TypeXGlobalHeader:
		default:
			x.skip(h.Name, fmt.Sprintf("tar entry type %q (link or device)", h.Typeflag))
		}
	}
}

func (x *extractor) zip(file string) error {
	zr, err := zip.OpenReader(file)
	if err != nil {
		return err
	}
	defer zr.Close()
	for _, zf := range zr.File {
		mode := zf.Mode()
		switch {
		case mode&os.ModeSymlink != 0:
			x.skip(zf.Name, "symlink")
			continue
		case zf.FileInfo().IsDir():
			if t, ok := x.target(zf.Name); ok {
				if err := os.MkdirAll(t, 0o755); err != nil {
					return err
				}
			}
			continue
		case !mode.IsRegular():
			x.skip(zf.Name, "not a regular file")
			continue
		}
		t, ok := x.target(zf.Name)
		if !ok {
			continue
		}
		var rc io.ReadCloser
		if zf.Flags&1 != 0 {
			if x.password == nil {
				return fmt.Errorf("%s: encrypted entry", zf.Name)
			}
			rc, err = openEncrypted(zf, x.password)
		} else {
			rc, err = zf.Open()
		}
		if err != nil {
			return err
		}
		err = x.write(t, rc, int64(zf.UncompressedSize64))
		rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}
