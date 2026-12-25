// Command catchall is the sinkhole's TCP side (guide §10.2, §19.5). nftables in the sinkhole
// container redirects every TCP port to it, so whatever the sandbox connects to by name lands here.
//
// For each connection it looks at the first byte: a TLS ClientHello is terminated with a
// certificate minted on the fly from the lab CA for the requested SNI name; HTTP requests are
// answered 200 OK with a small plausible body, so malware carries on and shows more behaviour;
// anything else is logged as raw bytes. Every request is one JSON line in the log.
//
// Standard library only: this process talks to malware, so it stays small.
package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

const maxBody = 64 << 10 // first 64 KB of each body is logged (§19.5)

// Record is one log line. The honeytoken matcher (internal/honey) reads the same fields.
type Record struct {
	Time      time.Time           `json:"time"`
	Src       string              `json:"src"`
	DstIP     string              `json:"dst_ip"`
	DstPort   int                 `json:"dst_port"`
	TLS       bool                `json:"tls"`
	SNI       string              `json:"sni,omitempty"`
	TLSError  string              `json:"tls_error,omitempty"`
	Proto     string              `json:"proto"` // http | raw | tls-failed
	Method    string              `json:"method,omitempty"`
	Host      string              `json:"host,omitempty"`
	Path      string              `json:"path,omitempty"`
	Headers   map[string][]string `json:"headers,omitempty"`
	Body      string              `json:"body,omitempty"`
	BodyB64   []byte              `json:"body_b64,omitempty"` // when the body isn't UTF-8
	BodyLen   int64               `json:"body_len,omitempty"`
	Truncated bool                `json:"truncated,omitempty"`
	Data      string              `json:"data,omitempty"` // raw (non-HTTP) bytes
	DataB64   []byte              `json:"data_b64,omitempty"`
}

type logger struct {
	mu  sync.Mutex
	enc *json.Encoder
}

func (l *logger) write(r *Record) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.enc.Encode(r); err != nil {
		log.Printf("log: %v", err)
	}
}

func setBytes(b []byte, s *string, raw *[]byte) {
	if utf8.Valid(b) {
		*s = string(b)
	} else {
		*raw = b
	}
}

func main() {
	listen := flag.String("listen", ":8000", "address nftables redirects to")
	logPath := flag.String("log", "/logs/http.jsonl", "JSONL request log")
	caDir := flag.String("ca", "/ca", "directory holding ca.pem and ca.key")
	initCA := flag.Bool("init-ca", false, "create the lab CA in -ca if it doesn't exist, then exit")
	flag.Parse()

	if *initCA {
		if err := createCA(*caDir); err != nil {
			log.Fatal(err)
		}
		return
	}
	m, err := newMinter(*caDir)
	if err != nil {
		log.Fatal(err)
	}
	f, err := os.OpenFile(*logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		log.Fatal(err)
	}
	lg := &logger{enc: json.NewEncoder(f)}
	tlsConf := &tls.Config{
		GetCertificate: m.get,
		MinVersion:     tls.VersionTLS10, // old malware too
		NextProtos:     []string{"http/1.1"},
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("catchall listening on %s, logging to %s", *listen, *logPath)
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Printf("accept: %v", err)
			continue
		}
		go handle(c, tlsConf, lg)
	}
}

// bufConn is a net.Conn whose reads go through a bufio.Reader that has peeked at the start.
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func handle(c net.Conn, tlsConf *tls.Config, lg *logger) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Minute))
	dstIP, dstPort := originalDst(c)
	base := Record{Src: c.RemoteAddr().String(), DstIP: dstIP, DstPort: dstPort}

	var conn net.Conn = c
	br := bufio.NewReader(c)
	first, err := peek(c, br, 1)
	if err != nil { // client is waiting for a banner (SSH, SMTP...) or went away: log the attempt
		r := base
		r.Time, r.Proto = time.Now().UTC(), "raw"
		lg.write(&r)
		return
	}
	if first[0] == 0x16 { // TLS handshake record
		tc := tls.Server(&bufConn{c, br}, tlsConf)
		base.TLS = true
		err := tc.Handshake()
		base.SNI = tc.ConnectionState().ServerName
		if err != nil { // pinned certs, custom CA bundles: we still know the SNI and port
			r := base
			r.Time, r.Proto, r.TLSError = time.Now().UTC(), "tls-failed", err.Error()
			lg.write(&r)
			return
		}
		conn = tc
		br = bufio.NewReader(tc)
		if _, err := peek(c, br, 1); err != nil {
			return
		}
	}
	if start, _ := br.Peek(8); looksHTTP(start) {
		serveHTTP(conn, br, base, lg)
		return
	}
	data, _ := io.ReadAll(io.LimitReader(br, maxBody))
	r := base
	r.Time, r.Proto = time.Now().UTC(), "raw"
	setBytes(data, &r.Data, &r.DataB64)
	lg.write(&r)
}

// peek waits up to 5 s for the client to send n bytes.
func peek(c net.Conn, br *bufio.Reader, n int) ([]byte, error) {
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer c.SetReadDeadline(time.Now().Add(2 * time.Minute))
	return br.Peek(n)
}

func looksHTTP(b []byte) bool {
	for _, m := range []string{"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "PATCH ", "OPTIONS ", "CONNECT ", "TRACE "} {
		if bytes.HasPrefix(b, []byte(m)) {
			return true
		}
	}
	return false
}

func serveHTTP(conn net.Conn, br *bufio.Reader, base Record, lg *logger) {
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		body, _ := io.ReadAll(io.LimitReader(req.Body, maxBody))
		rest, _ := io.Copy(io.Discard, io.LimitReader(req.Body, 64<<20))
		r := base
		r.Time, r.Proto = time.Now().UTC(), "http"
		r.Method, r.Host, r.Path, r.Headers = req.Method, req.Host, req.RequestURI, req.Header
		r.BodyLen, r.Truncated = int64(len(body))+rest, rest > 0
		setBytes(body, &r.Body, &r.BodyB64)
		lg.write(&r)

		resp := `{"ok":true}`
		if req.Method == "HEAD" {
			resp = ""
		}
		fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nServer: nginx\r\nDate: %s\r\n\r\n%s",
			len(`{"ok":true}`), time.Now().UTC().Format(http.TimeFormat), resp)
		if req.Close {
			return
		}
	}
}

// originalDst reads the address the client dialled before nftables' redirect (SO_ORIGINAL_DST).
func originalDst(c net.Conn) (string, int) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return "", 0
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return "", 0
	}
	var ip string
	var port int
	raw.Control(func(fd uintptr) {
		const soOriginalDst = 80
		mreq, err := syscall.GetsockoptIPv6Mreq(int(fd), syscall.IPPROTO_IP, soOriginalDst)
		if err != nil {
			return
		}
		a := mreq.Multiaddr // struct sockaddr_in: family(2) port(2, big-endian) addr(4)
		port = int(binary.BigEndian.Uint16(a[2:4]))
		ip = net.IP(a[4:8]).String()
	})
	if port == 0 { // not redirected: we were dialled directly
		host, p, _ := net.SplitHostPort(c.LocalAddr().String())
		port, _ = strconv.Atoi(p)
		ip = host
	}
	return ip, port
}

// ---- lab CA and on-the-fly certificates

type minter struct {
	ca    *x509.Certificate
	caKey *ecdsa.PrivateKey
	leaf  *ecdsa.PrivateKey // one key for all leaf certs; only the CA signature matters
	mu    sync.Mutex
	cache map[string]*tls.Certificate
}

func createCA(dir string) error {
	if _, err := os.Stat(filepath.Join(dir, "ca.pem")); err == nil {
		return nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "Stillsuit Lab CA", Organization: []string{"Stillsuit lab (sandbox only)"}},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

func newMinter(dir string) (*minter, error) {
	cb, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		return nil, err
	}
	kb, err := os.ReadFile(filepath.Join(dir, "ca.key"))
	if err != nil {
		return nil, err
	}
	cp, _ := pem.Decode(cb)
	kp, _ := pem.Decode(kb)
	if cp == nil || kp == nil {
		return nil, errors.New("bad CA PEM")
	}
	ca, err := x509.ParseCertificate(cp.Bytes)
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(kp.Bytes)
	if err != nil {
		return nil, err
	}
	caKey, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("CA key is not ECDSA")
	}
	leaf, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &minter{ca: ca, caKey: caKey, leaf: leaf, cache: map[string]*tls.Certificate{}}, nil
}

// get returns a certificate for the SNI name (or, with no SNI, for the IP that was dialled).
func (m *minter) get(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	name := hello.ServerName
	if name == "" {
		name, _ = originalDst(hello.Conn.(*bufConn).Conn)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if c, ok := m.cache[name]; ok {
		return c, nil
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().AddDate(0, 6, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(name); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, m.ca, &m.leaf.PublicKey, m.caKey)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der, m.ca.Raw}, PrivateKey: m.leaf}
	m.cache[name] = c
	return c, nil
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	return n
}
