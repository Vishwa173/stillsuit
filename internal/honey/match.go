package honey

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Hit is one piece of evidence that a honeytoken left the sandbox, or that a decoy was written.
type Hit struct {
	Token    string `json:"token"`              // token name, or the decoy path
	Kind     string `json:"kind"`               // exfil | decoy_write
	Encoding string `json:"encoding,omitempty"` // raw | hex | base64 | base64url
	Fragment bool   `json:"fragment,omitempty"` // only part of the value was found
	Source   string `json:"source,omitempty"`   // http | dns
	Detail   string `json:"detail,omitempty"`   // host+path, or the DNS name
}

// A fragment is a window of the value; each window must hold at least minRandom characters
// that are random per run, so it can't match by chance or match another run's token.
const (
	window    = 16
	minRandom = 12
)

type needle struct {
	s, enc string
	lower  bool // compare against the lower-cased haystack (hex)
}

// needles are the forms of v to look for: raw, hex, and base64 / base64url at all three
// byte alignments (only the characters that depend on v alone, so it matches inside a larger blob).
func needles(v string) []needle {
	out := []needle{{v, "raw", false}, {hex.EncodeToString([]byte(v)), "hex", true}}
	for o := 0; o < 3; o++ {
		enc := base64.RawStdEncoding.EncodeToString(append(make([]byte, o), v...))
		start, end := (8*o+5)/6, 8*(o+len(v))/6
		if end-start < window {
			continue
		}
		mid := enc[start:end]
		out = append(out, needle{mid, "base64", false})
		if u := strings.NewReplacer("+", "-", "/", "_").Replace(mid); u != mid {
			out = append(out, needle{u, "base64url", false})
		}
	}
	return out
}

// haystack is one logged request or DNS query, in the forms the needles are compared with.
type haystack struct {
	source, detail string
	text, lower    string
}

func newHaystack(source, detail string, parts ...string) haystack {
	var b strings.Builder
	for _, p := range parts {
		b.WriteString(p)
		b.WriteByte('\n')
		if strings.ContainsAny(p, "%+") { // query-style ('+' is a space) and path-style decoding
			for _, dec := range []func(string) (string, error){url.QueryUnescape, url.PathUnescape} {
				if u, err := dec(p); err == nil && u != p {
					b.WriteString(u)
					b.WriteByte('\n')
				}
			}
		}
	}
	t := b.String()
	return haystack{source, detail, t, strings.ToLower(t)}
}

// Request is the subset of a sinkhole log line (lab/sinkhole/catchall) the matcher reads.
type Request struct {
	Host    string              `json:"host"`
	SNI     string              `json:"sni"`
	Method  string              `json:"method"`
	Path    string              `json:"path"`
	Headers map[string][]string `json:"headers"`
	Body    string              `json:"body"`
	BodyB64 []byte              `json:"body_b64"`
	Data    string              `json:"data"`
	DataB64 []byte              `json:"data_b64"`
	DstPort int                 `json:"dst_port"`
}

func requestHaystack(r Request) haystack {
	parts := []string{r.Method, r.Host, r.SNI, r.Path, r.Body, string(r.BodyB64), r.Data, string(r.DataB64)}
	keys := make([]string, 0, len(r.Headers))
	for k := range r.Headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range r.Headers[k] {
			parts = append(parts, k+": "+v)
		}
	}
	// all header values glued together, so a value split over several headers still has whole windows
	var glued strings.Builder
	for _, k := range keys {
		glued.WriteString(strings.Join(r.Headers[k], ""))
	}
	parts = append(parts, glued.String())
	host := r.Host
	if host == "" {
		host = r.SNI
	}
	return newHaystack("http", r.Method+" "+host+r.Path, parts...)
}

var dnsQuery = regexp.MustCompile(`query\[[A-Z0-9]+\] (\S+) from`)

// dnsHaystack also removes the dots, since exfiltration over DNS splits data across labels.
func dnsHaystack(name string) haystack {
	return newHaystack("dns", name, name, strings.ReplaceAll(name, ".", ""))
}

// Match scans sinkhole HTTP records and dnsmasq log lines for every token of s.
func Match(s *Set, http []Request, dnsLog io.Reader) []Hit {
	var hs []haystack
	for _, r := range http {
		hs = append(hs, requestHaystack(r))
	}
	if dnsLog != nil {
		seen := map[string]bool{}
		sc := bufio.NewScanner(dnsLog)
		for sc.Scan() {
			if m := dnsQuery.FindStringSubmatch(sc.Text()); m != nil && !seen[m[1]] {
				seen[m[1]] = true
				hs = append(hs, dnsHaystack(m[1]))
			}
		}
	}

	var hits []Hit
	for _, t := range s.Tokens {
		found := map[string]bool{} // one hit per token+source+detail
		add := func(h haystack, n needle, frag bool) {
			k := h.source + "\x00" + h.detail
			if found[k] {
				return
			}
			found[k] = true
			hits = append(hits, Hit{Token: t.Name, Kind: "exfil", Encoding: n.enc, Fragment: frag, Source: h.source, Detail: h.detail})
		}
		full := needles(t.Value)
		var frags []needle
		for i := max(0, t.Prefix+minRandom-window); i+window <= len(t.Value); i++ {
			frags = append(frags, needles(t.Value[i:i+window])...)
		}
		for _, h := range hs {
			if n, ok := find(h, full); ok {
				add(h, n, false)
			} else if n, ok := find(h, frags); ok {
				add(h, n, true)
			}
		}
	}
	return hits
}

func find(h haystack, ns []needle) (needle, bool) {
	for _, n := range ns {
		if n.lower && strings.Contains(h.lower, n.s) || !n.lower && strings.Contains(h.text, n.s) {
			return n, true
		}
	}
	return needle{}, false
}

// DecoyWrites reports decoy files under home that were changed or removed since Plant.
func DecoyWrites(s *Set, home string) []Hit {
	var hits []Hit
	paths := make([]string, 0, len(s.Decoys))
	for p := range s.Decoys {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		b, err := os.ReadFile(filepath.Join(home, p))
		h := sha256.Sum256(b)
		if err != nil {
			hits = append(hits, Hit{Token: p, Kind: "decoy_write", Detail: "removed"})
		} else if hex.EncodeToString(h[:]) != s.Decoys[p] {
			hits = append(hits, Hit{Token: p, Kind: "decoy_write", Detail: "modified"})
		}
	}
	return hits
}

// ReadRequests parses a sinkhole JSONL file, skipping lines it can't read.
func ReadRequests(r io.Reader) []Request {
	var out []Request
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 4<<20)
	for sc.Scan() {
		var q Request
		if json.Unmarshal(sc.Bytes(), &q) == nil {
			out = append(out, q)
		}
	}
	return out
}
