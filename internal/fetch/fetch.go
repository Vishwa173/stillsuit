// Package fetch downloads release artifacts through the lab's registry proxy, checks their
// integrity, and extracts them with a hardened extractor (guide §18.1). It never runs anything.
package fetch

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Registries are the lab proxy's URLs (Verdaccio, devpi).
type Registries struct {
	NPM  string // http://registry.lab:4873
	PyPI string // http://registry.lab:3141/lab/fixtures/+simple (inherits root/pypi)
}

// HostFile holds the proxy's address as seen from the VM (written by lab/up.sh).
const HostFile = "/var/lib/stillsuit/registry-host"

// LabRegistries returns the lab proxy's URLs for host (an IP or name).
func LabRegistries(host string) Registries {
	return Registries{NPM: "http://" + host + ":4873", PyPI: "http://" + host + ":3141/lab/fixtures/+simple"}
}

// DefaultRegistries reads HostFile; without it, "registry.lab" (as named inside the sandbox).
func DefaultRegistries() Registries {
	if b, err := os.ReadFile(HostFile); err == nil && strings.TrimSpace(string(b)) != "" {
		return LabRegistries(strings.TrimSpace(string(b)))
	}
	return LabRegistries("registry.lab")
}

// Artifact is one downloaded, verified file.
type Artifact struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	File      string `json:"file"`   // path in the cache
	Kind      string `json:"kind"`   // npm-tgz | sdist | wheel
	SHA256    string `json:"sha256"` // of the file
	Size      int64  `json:"size"`
	// npm per-version metadata from the packument (nil for PyPI)
	NPM *NPMVersion `json:"npm,omitempty"`
}

// NPMVersion is the part of a packument's versions[v] entry the static diff uses.
type NPMVersion struct {
	Version string                  `json:"version"`
	Scripts map[string]string       `json:"scripts"`
	Deps    map[string]string       `json:"dependencies"`
	OptDeps map[string]string       `json:"optionalDependencies"`
	Repo    json.RawMessage         `json:"repository"`
	NPMUser *struct{ Name string }  `json:"_npmUser"`
	Maint   []struct{ Name string } `json:"maintainers"`
	Dist    struct {
		Tarball      string          `json:"tarball"`
		Integrity    string          `json:"integrity"`
		Shasum       string          `json:"shasum"`
		UnpackedSize int64           `json:"unpackedSize"`
		Attestations json.RawMessage `json:"attestations"`
	} `json:"dist"`
	Published time.Time `json:"-"` // from the packument's time map
}

var client = &http.Client{Timeout: 2 * time.Minute}

func get(u string) ([]byte, error) {
	resp, err := client.Get(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GET %s: %s", u, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 512<<20))
}

// Packument fetches npm package metadata; scoped names are escaped (@scope%2fname).
func Packument(reg, name string) (map[string]json.RawMessage, error) {
	b, err := get(reg + "/" + strings.Replace(url.PathEscape(name), "%40", "@", 1))
	if err != nil {
		return nil, err
	}
	var p map[string]json.RawMessage
	return p, json.Unmarshal(b, &p)
}

// NPMMeta returns versions[version] of a packument, with its publish time.
func NPMMeta(reg, name, version string) (*NPMVersion, error) {
	p, err := Packument(reg, name)
	if err != nil {
		return nil, err
	}
	var versions map[string]json.RawMessage
	if err := json.Unmarshal(p["versions"], &versions); err != nil {
		return nil, err
	}
	raw, ok := versions[version]
	if !ok {
		return nil, fmt.Errorf("%s@%s: no such version", name, version)
	}
	var v NPMVersion
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	var times map[string]time.Time
	if json.Unmarshal(p["time"], &times) == nil {
		v.Published = times[version]
	}
	return &v, nil
}

// Fetch downloads name@version into cacheDir (keyed by hash) and verifies it.
func Fetch(regs Registries, eco, name, version, cacheDir string) (*Artifact, error) {
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return nil, err
	}
	switch eco {
	case "npm":
		return fetchNPM(regs.NPM, name, version, cacheDir)
	case "pypi":
		return fetchPyPI(regs.PyPI, name, version, cacheDir)
	}
	return nil, fmt.Errorf("unknown ecosystem %q", eco)
}

func fetchNPM(reg, name, version, cacheDir string) (*Artifact, error) {
	v, err := NPMMeta(reg, name, version)
	if err != nil {
		return nil, err
	}
	b, err := get(v.Dist.Tarball)
	if err != nil {
		return nil, err
	}
	// integrity: "sha512-<base64>" (SRI); older packages only have a sha1 shasum
	if alg, want, ok := strings.Cut(v.Dist.Integrity, "-"); ok && alg == "sha512" {
		h := sha512.Sum512(b)
		if base64.StdEncoding.EncodeToString(h[:]) != want {
			return nil, fmt.Errorf("%s@%s: sha512 integrity mismatch", name, version)
		}
	} else if v.Dist.Integrity != "" || v.Dist.Shasum == "" {
		return nil, fmt.Errorf("%s@%s: no usable integrity (%q)", name, version, v.Dist.Integrity)
	}
	a, err := store(b, cacheDir, ".tgz")
	if err != nil {
		return nil, err
	}
	a.Ecosystem, a.Name, a.Version, a.Kind, a.NPM = "npm", name, version, "npm-tgz", v
	return a, nil
}

var reSimpleLink = regexp.MustCompile(`href="([^"#]+)#sha256=([0-9a-f]{64})"[^>]*>([^<]+)</a>`)

// fetchPyPI picks one artifact for the version from the simple index: a pure-Python wheel,
// else the sdist, else a manylinux x86_64 wheel. Its sha256 comes from the index link.
func fetchPyPI(reg, name, version, cacheDir string) (*Artifact, error) {
	idx := strings.TrimRight(reg, "/") + "/" + canonical(name) + "/"
	b, err := get(idx)
	if err != nil {
		return nil, err
	}
	type link struct{ href, sha, file string }
	var pure, sdist, plat *link
	prefix := strings.ReplaceAll(canonical(name)+"-"+strings.ToLower(version), "-", "_")
	for _, m := range reSimpleLink.FindAllStringSubmatch(string(b), -1) {
		l := &link{m[1], m[2], m[3]}
		f := strings.ToLower(strings.ReplaceAll(l.file, "-", "_"))
		if !strings.HasPrefix(f, prefix) {
			continue
		}
		rest := f[len(prefix):]
		switch {
		case strings.HasSuffix(f, ".tar.gz") && (rest == ".tar.gz"):
			sdist = l
		case strings.HasSuffix(f, "py3_none_any.whl") && strings.HasPrefix(rest, "_"):
			pure = l
		case strings.HasSuffix(f, ".whl") && strings.Contains(f, "manylinux") && strings.Contains(f, "x86_64") && plat == nil:
			plat = l
		}
	}
	pick, kind := pure, "wheel"
	if pick == nil {
		pick, kind = sdist, "sdist"
	}
	if pick == nil {
		pick, kind = plat, "wheel"
	}
	if pick == nil {
		return nil, fmt.Errorf("%s==%s: no sdist or wheel in %s", name, version, idx)
	}
	u, err := url.Parse(idx)
	if err != nil {
		return nil, err
	}
	ref, err := u.Parse(pick.href)
	if err != nil {
		return nil, err
	}
	data, err := get(ref.String())
	if err != nil {
		return nil, err
	}
	if h := sha256.Sum256(data); hex.EncodeToString(h[:]) != pick.sha {
		return nil, fmt.Errorf("%s: sha256 mismatch", pick.file)
	}
	ext := ".tar.gz"
	if kind == "wheel" {
		ext = ".whl"
	}
	a, err := store(data, cacheDir, ext)
	if err != nil {
		return nil, err
	}
	a.Ecosystem, a.Name, a.Version, a.Kind = "pypi", name, version, kind
	return a, nil
}

func store(b []byte, dir, ext string) (*Artifact, error) {
	h := sha256.Sum256(b)
	sum := hex.EncodeToString(h[:])
	f := filepath.Join(dir, sum+ext)
	if _, err := os.Stat(f); errors.Is(err, os.ErrNotExist) {
		if err := os.WriteFile(f, b, 0o644); err != nil {
			return nil, err
		}
	}
	return &Artifact{File: f, SHA256: sum, Size: int64(len(b))}, nil
}

func canonical(s string) string {
	return strings.ToLower(regexp.MustCompile(`[-_.]+`).ReplaceAllString(s, "-"))
}
