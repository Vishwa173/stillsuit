// Package profile turns a run's raw events and sinkhole logs into a small set of normalised
// features (guide §21.1), so two runs of the same package produce the same profile and two
// versions can be diffed. Raw events are kept; profiles can be rebuilt when the rules change.
package profile

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Vishwa173/stillsuit/internal/trace"
)

// Feature kinds (guide §21.1).
const (
	Exec          = "exec"
	SensitiveRead = "sensitive_read"
	WriteOutside  = "write_outside"
	DNS           = "dns"
	Connect       = "connect"
	HTTP          = "http"
	Honey         = "honey"
)

// Kinds lists the feature kinds in report order.
var Kinds = []string{Exec, SensitiveRead, WriteOutside, DNS, Connect, HTTP, Honey}

// Counters are weak signals only: they vary between repeats of the same run.
type Counters struct {
	Events     int   `json:"events"`
	Execs      int   `json:"execs"`
	FailedExec int   `json:"failed_execs"`
	Processes  int   `json:"processes"`
	MaxDepth   int   `json:"max_depth"`
	Opens      int   `json:"opens"`      // openat tracepoint: attempts, path as the process passed it
	FileOpens  int   `json:"file_opens"` // BPF LSM file_open: files actually opened (day 12)
	Connects   int   `json:"connects"`
	HTTPBytes  int64 `json:"http_bytes"`
	DurationMS int64 `json:"duration_ms"`
	Dropped    int64 `json:"dropped"`
}

// Profile is one run's behaviour. Features are sorted, de-duplicated strings per kind; most are
// prefixed with the phase they happened in (install, import, bins, after).
type Profile struct {
	Run        string              `json:"run"`
	Ecosystem  string              `json:"ecosystem"`
	Target     string              `json:"target"`
	Variant    string              `json:"variant"`
	Package    string              `json:"package"`
	Modules    []string            `json:"modules,omitempty"`
	Features   map[string][]string `json:"features"`
	Counters   Counters            `json:"counters"`
	Incomplete bool                `json:"incomplete,omitempty"` // events were dropped
}

type meta struct {
	ID, Ecosystem, Target, Variant string
	MS                             int64 `json:"ms"`
	Dropped                        *int64
}

// O_* flags that mean the file may be written.
const writeFlags = 0x1 | 0x2 | 0x40 | 0x200 | 0x400 // O_WRONLY O_RDWR O_CREAT O_TRUNC O_APPEND

// Writes under these (normalised) prefixes are expected and dropped (guide §21.2).
var allowedWrite = []string{"/work/", "$PKG", "$DEP(", "$BIN", "/tmp/", "~/.npm/", "~/.cache/",
	"/dev/null", "/dev/tty", "/dev/pts/", "/dev/shm/", "/proc/self/", "/proc/thread-self/"}

var reInterp = regexp.MustCompile(`^(sh|bash|dash|zsh|ash|node|nodejs|python[0-9.]*|perl|ruby|bun|deno|php)$`)

// packageManager reports whether comm is npm or pip itself: their own config reads aren't signal.
func packageManager(comm string) bool {
	return strings.HasPrefix(comm, "npm") || comm == "pip" || strings.HasPrefix(comm, "pip ")
}

type builder struct {
	n     *Normaliser
	sens  *Globs
	feats map[string]map[string]bool
}

func (b *builder) add(kind, f string) {
	if b.feats[kind] == nil {
		b.feats[kind] = map[string]bool{}
	}
	b.feats[kind][f] = true
}

// Build reads a run directory written by lab/run.sh and returns its profile.
func Build(dir string, sens *Globs) (*Profile, error) {
	var m meta
	if err := readJSON(filepath.Join(dir, "meta.json"), &m); err != nil {
		return nil, err
	}
	p := &Profile{Run: m.ID, Ecosystem: m.Ecosystem, Target: m.Target, Variant: m.Variant}
	p.Counters.DurationMS = m.MS
	if m.Dropped != nil {
		p.Counters.Dropped = *m.Dropped
		p.Incomplete = *m.Dropped > 0
	}
	if err := scanLines(filepath.Join(dir, "output.log"), func(l string) {
		if v, ok := strings.CutPrefix(l, "stillsuit: package "); ok {
			p.Package = strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(l, "stillsuit: modules "); ok {
			p.Modules = strings.Fields(v)
		}
	}); err != nil {
		return nil, err
	}
	b := &builder{n: &Normaliser{Ecosystem: m.Ecosystem, Package: p.Package, Modules: p.Modules}, sens: sens,
		feats: map[string]map[string]bool{}}

	if err := b.events(filepath.Join(dir, "events.jsonl"), &p.Counters); err != nil {
		return nil, err
	}
	if err := b.dns(filepath.Join(dir, "net-dns.log")); err != nil {
		return nil, err
	}
	if err := b.http(filepath.Join(dir, "net-http.jsonl"), &p.Counters); err != nil {
		return nil, err
	}
	if err := b.honey(filepath.Join(dir, "honey-hits.json")); err != nil {
		return nil, err
	}

	p.Features = map[string][]string{}
	for _, k := range Kinds {
		fs := make([]string, 0, len(b.feats[k]))
		for f := range b.feats[k] {
			fs = append(fs, f)
		}
		sort.Strings(fs)
		p.Features[k] = fs
	}
	return p, nil
}

func (b *builder) events(file string, c *Counters) error {
	type pending struct{ phase, feat string }
	var (
		phase   string // "" until the first phase marker: podman exec / crun setup, dropped
		execs   = map[uint32]*pending{}
		parents = map[uint32]uint32{}
		rels    []string // relative openat writes, for runs without file_open events
	)
	err := scanLines(file, func(l string) {
		var e trace.Event
		if json.Unmarshal([]byte(l), &e) != nil {
			return
		}
		c.Events++
		if name, ok := trace.IsPhaseMarker(e); ok {
			phase = name
			if name == "done" {
				phase = "after" // anything still running after the analysis finished
			}
			execs[e.PID] = nil // its exec_ret is not a feature
			return
		}
		if phase == "" {
			return
		}
		parents[e.PID] = e.PPID
		switch e.Type {
		case "exec":
			execs[e.PID] = &pending{phase, phase + " " + b.execFeature(e)}
		case "exec_ret":
			pd, seen := execs[e.PID]
			delete(execs, e.PID)
			if !seen || pd == nil {
				return
			}
			if e.Ret != nil && *e.Ret != 0 {
				c.FailedExec++ // PATH search and the like
				return
			}
			c.Execs++
			b.add(Exec, pd.feat)
		case "open":
			c.Opens++
			if r := b.open(phase, e); r != "" {
				rels = append(rels, r)
			}
		case "file_open":
			c.FileOpens++
			b.open(phase, e)
		case "connect":
			c.Connects++
			b.add(Connect, phase+" "+connectTarget(e.Addr, e.Port))
		}
	})
	if c.FileOpens == 0 { // recorded before the LSM hook: keep the unresolved relative writes
		for _, r := range rels {
			b.add(WriteOutside, r)
		}
	}
	for _, pd := range execs { // no exit event seen (still running at the end): keep
		if pd != nil {
			c.Execs++
			b.add(Exec, pd.feat)
		}
	}
	c.Processes = len(parents)
	for pid := range parents {
		d := 0
		for p, ok := pid, true; ok && d < 1000; p, ok = parents[p] {
			d++
		}
		c.MaxDepth = max(c.MaxDepth, d)
	}
	return err
}

// execFeature is the program path plus an argument class (guide §21.1): for interpreters the
// flag and its command, or the script path; other programs' arguments vary too much to keep.
func (b *builder) execFeature(e trace.Event) string {
	prog := b.n.Path(e.Path)
	if !reInterp.MatchString(filepath.Base(e.Path)) || len(e.Args) == 0 {
		return prog
	}
	a1 := e.Args[0]
	switch {
	case a1 == "-c" || a1 == "-e" || a1 == "-m" || a1 == "-p" || a1 == "--eval":
		if len(e.Args) > 1 {
			return prog + " " + a1 + " " + b.command(e.Args[1])
		}
		return prog + " " + a1
	case strings.HasPrefix(a1, "-"):
		return prog + " " + a1
	default:
		return prog + " " + b.n.Path(a1)
	}
}

// command normalises the paths inside a shell/interpreter command line.
func (b *builder) command(s string) string {
	f := strings.Fields(s)
	for i, w := range f {
		if strings.HasPrefix(w, "/") {
			f[i] = b.n.Path(w)
		}
	}
	return strings.Join(f, " ")
}

// open turns an open into features. The path is absolute for file_open (the BPF LSM hook, day 12)
// and usually for openat; a relative openat path is returned as a candidate "rel:" write feature,
// which the caller keeps only for runs recorded without the LSM hook (it can't resolve them).
func (b *builder) open(phase string, e trace.Event) (rel string) {
	p := strings.TrimSuffix(e.Path, " (deleted)") // d_path of a file unlinked since
	write := e.Flags&writeFlags != 0
	if !strings.HasPrefix(p, "/") {
		if write && strings.Contains(p, "..") {
			return phase + " rel:" + p
		}
		return ""
	}
	p = b.n.Path(p)
	if b.sens != nil && b.sens.Match(p) && !packageManager(e.Comm) {
		b.add(SensitiveRead, phase+" "+p)
	}
	if write {
		for _, a := range allowedWrite {
			if strings.HasPrefix(p, a) {
				return ""
			}
		}
		b.add(WriteOutside, phase+" "+p)
	}
	return ""
}

// connectTarget names the lab's own addresses; anything else is a hard-coded IP (guide §10.3).
func connectTarget(addr string, port uint16) string {
	switch addr {
	case "10.89.50.53":
		if port == 53 {
			return "dns-server:53"
		}
		return fmt.Sprintf("sinkhole:%d", port)
	case "10.89.50.10":
		return fmt.Sprintf("registry:%d", port)
	}
	return fmt.Sprintf("%s:%d", addr, port)
}

var reDNSQuery = regexp.MustCompile(`query\[[A-Z0-9]+\] (\S+) from`)

func (b *builder) dns(file string) error {
	return scanLines(file, func(l string) {
		if m := reDNSQuery.FindStringSubmatch(l); m != nil {
			b.add(DNS, DNSName(m[1]))
		}
	})
}

type httpRecord struct {
	Proto   string `json:"proto"`
	Method  string `json:"method"`
	Host    string `json:"host"`
	SNI     string `json:"sni"`
	Path    string `json:"path"`
	DstPort int    `json:"dst_port"`
	BodyLen int64  `json:"body_len"`
}

func (b *builder) http(file string, c *Counters) error {
	return scanLines(file, func(l string) {
		var r httpRecord
		if json.Unmarshal([]byte(l), &r) != nil {
			return
		}
		c.HTTPBytes += r.BodyLen
		host := strings.ToLower(r.Host)
		if host == "" {
			host = strings.ToLower(r.SNI)
		}
		switch r.Proto {
		case "http":
			b.add(HTTP, r.Method+" "+DNSName(host)+b.urlShape(r.Path))
		case "tls-failed":
			b.add(HTTP, fmt.Sprintf("TLS-FAILED %s:%d", DNSName(host), r.DstPort))
		default:
			b.add(HTTP, fmt.Sprintf("RAW %s:%d", DNSName(host), r.DstPort))
		}
	})
}

// urlShape keeps the path (normalised) and the query's keys, not its values.
func (b *builder) urlShape(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return b.n.segments(raw)
	}
	s := b.n.segments(u.Path)
	if q := u.Query(); len(q) > 0 {
		keys := make([]string, 0, len(q))
		for k := range q {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		s += "?" + strings.Join(keys, "&")
	}
	return s
}

func (b *builder) honey(file string) error {
	var hits []struct {
		Token, Kind, Encoding, Source, Detail string
		Fragment                              bool
	}
	if err := readJSON(file, &hits); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, h := range hits {
		switch h.Kind {
		case "exfil":
			f := fmt.Sprintf("%s -> %s (%s)", h.Token, h.Source, h.Encoding)
			if h.Fragment {
				f += " partial"
			}
			b.add(Honey, f)
		case "decoy_write":
			b.add(Honey, "decoy "+h.Detail+" ~/"+h.Token)
		}
	}
	return nil
}

func readJSON(file string, v any) error {
	f, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	return json.Unmarshal(f, v)
}

// scanLines calls fn for each line; a missing file is no lines.
// scanLines calls fn per line of file, or of file.gz when only the compressed copy exists (run.sh
// gzips events.jsonl once the profile is built). Neither existing is not an error: a run with no
// network has no sinkhole log.
func scanLines(file string, fn func(string)) error {
	var r io.Reader
	f, err := os.Open(file)
	if os.IsNotExist(err) {
		f, err = os.Open(file + ".gz")
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		defer f.Close()
		gz, err := gzip.NewReader(f)
		if err != nil {
			return fmt.Errorf("%s.gz: %w", file, err)
		}
		defer gz.Close()
		r = gz
	} else if err != nil {
		return err
	} else {
		defer f.Close()
		r = f
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	for sc.Scan() {
		fn(sc.Text())
	}
	return sc.Err()
}

// Diff lists the features only in a and only in b, per kind ("exec: +x" style lines).
func Diff(a, b *Profile) (onlyA, onlyB []string) {
	for _, k := range Kinds {
		in := map[string]int{}
		for _, f := range a.Features[k] {
			in[f] |= 1
		}
		for _, f := range b.Features[k] {
			in[f] |= 2
		}
		keys := make([]string, 0, len(in))
		for f := range in {
			keys = append(keys, f)
		}
		sort.Strings(keys)
		for _, f := range keys {
			switch in[f] {
			case 1:
				onlyA = append(onlyA, k+": "+f)
			case 2:
				onlyB = append(onlyB, k+": "+f)
			}
		}
	}
	return
}
