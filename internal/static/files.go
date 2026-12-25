package static

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
)

// FileInfo describes one file of a release.
type FileInfo struct {
	Path     string  `json:"path"`
	Size     int64   `json:"size"`
	SHA256   string  `json:"sha256"`
	Entropy  float64 `json:"entropy"`          // Shannon, bits per byte (0..8)
	MaxLine  int     `json:"max_line"`         // longest line in bytes
	NonPrint float64 `json:"nonprint"`         // share of bytes outside printable ASCII/whitespace
	Binary   string  `json:"binary,omitempty"` // elf | pe | macho | zip | gzip | 7z | wasm
}

var magics = []struct {
	kind  string
	bytes []byte
}{
	{"elf", []byte{0x7f, 'E', 'L', 'F'}},
	{"pe", []byte("MZ")},
	{"macho", []byte{0xfe, 0xed, 0xfa, 0xce}},
	{"macho", []byte{0xfe, 0xed, 0xfa, 0xcf}},
	{"macho", []byte{0xcf, 0xfa, 0xed, 0xfe}},
	{"macho", []byte{0xca, 0xfe, 0xba, 0xbe}},
	{"zip", []byte("PK\x03\x04")},
	{"gzip", []byte{0x1f, 0x8b}},
	{"7z", []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}},
	{"wasm", []byte{0x00, 'a', 's', 'm'}},
}

func describe(rel string, b []byte) FileInfo {
	h := sha256.Sum256(b)
	fi := FileInfo{Path: rel, Size: int64(len(b)), SHA256: hex.EncodeToString(h[:])}
	var counts [256]int
	line, nonprint := 0, 0
	for _, c := range b {
		counts[c]++
		if c == '\n' {
			fi.MaxLine = max(fi.MaxLine, line)
			line = 0
		} else {
			line++
		}
		if (c < 0x20 && c != '\n' && c != '\r' && c != '\t') || c >= 0x7f {
			nonprint++
		}
	}
	fi.MaxLine = max(fi.MaxLine, line)
	if len(b) > 0 {
		n := float64(len(b))
		for _, k := range counts {
			if k > 0 {
				p := float64(k) / n
				fi.Entropy -= p * math.Log2(p)
			}
		}
		fi.Entropy = math.Round(fi.Entropy*100) / 100
		fi.NonPrint = math.Round(float64(nonprint)/n*1000) / 1000
	}
	for _, m := range magics {
		if bytes.HasPrefix(b, m.bytes) {
			fi.Binary = m.kind
			break
		}
	}
	if fi.Binary == "pe" && len(b) < 64 { // "MZ" alone is too weak for tiny files
		fi.Binary = ""
	}
	return fi
}

type walked struct{ rel, sum string }

var reDistInfo = regexp.MustCompile(`^([^/]+)-([^-/]+)\.(dist-info|data)/`)

// walk returns every regular file under root with its content hash, keyed by its path with the
// version taken out of wheel metadata directories (name-1.2.dist-info/ -> name-$VER.dist-info/),
// so a version bump doesn't look like every metadata file was removed and re-added.
func walk(root, version string) (map[string]walked, error) {
	out := map[string]walked{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		key := rel
		if m := reDistInfo.FindStringSubmatch(rel); m != nil && m[2] == version {
			key = m[1] + "-$VER." + m[3] + "/" + rel[len(m[0]):]
		}
		h := sha256.Sum256(b)
		out[key] = walked{rel, hex.EncodeToString(h[:])}
		return nil
	})
	return out, err
}
