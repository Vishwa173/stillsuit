package web

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Vishwa173/stillsuit/internal/trace"
)

// Proc is one program image in a run's process tree.
type Proc struct {
	PID      uint32
	Phase    string // install | import | bins | after
	Cmd      string // program and its first arguments
	Opens    int    // files opened while this image ran
	Connects []string
	Children []*Proc
}

// maxProcs caps the tree so a fork bomb can't make the page unusable.
const maxProcs = 400

// ProcessTree builds the tree of successful execs from a run's events (events.jsonl or .gz).
// Phase markers are left out but label what follows them; failed execs (a PATH search trying
// /usr/local/sbin/sh first) are dropped, like the profile builder does.
func ProcessTree(runDir string) (roots []*Proc, truncated bool, err error) {
	r, closeFn, err := openEvents(runDir)
	if err != nil || r == nil {
		return nil, false, err
	}
	defer closeFn()
	type pend struct {
		proc  *Proc
		under *Proc // the pid's previous image (a re-exec) or its parent's current image
	}
	var (
		phase   string
		pending = map[uint32]pend{}  // exec seen, exec_ret not yet
		cur     = map[uint32]*Proc{} // the image each pid runs now
		n       int
	)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	for sc.Scan() {
		var e trace.Event
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			continue
		}
		if name, ok := trace.IsPhaseMarker(e); ok {
			phase = name
			continue
		}
		if phase == "" || phase == "done" {
			continue // container setup before the first marker, teardown after the last
		}
		switch e.Type {
		case "exec":
			under := cur[e.PID]
			if under == nil {
				under = cur[e.PPID]
			}
			pending[e.PID] = pend{&Proc{PID: e.PID, Phase: phase,
				Cmd: strings.TrimSpace(e.Path + " " + strings.Join(e.Args, " "))}, under}
		case "exec_ret":
			p, ok := pending[e.PID]
			delete(pending, e.PID)
			if !ok || e.Ret == nil || *e.Ret != 0 {
				continue
			}
			if n >= maxProcs {
				truncated = true
				continue
			}
			n++
			if p.under != nil {
				p.under.Children = append(p.under.Children, p.proc)
			} else {
				roots = append(roots, p.proc)
			}
			cur[e.PID] = p.proc
		case "open":
			if p := cur[e.PID]; p != nil {
				p.Opens++
			}
		case "connect":
			if p := cur[e.PID]; p != nil && len(p.Connects) < 8 {
				p.Connects = append(p.Connects, e.Addr+":"+strconv.Itoa(int(e.Port)))
			}
		}
	}
	return roots, truncated, sc.Err()
}

// openEvents opens a run's events, gzipped or not; (nil, nil) if there are none.
func openEvents(dir string) (io.Reader, func(), error) {
	f, err := os.Open(filepath.Join(dir, "events.jsonl"))
	if err == nil {
		return f, func() { f.Close() }, nil
	}
	f, err = os.Open(filepath.Join(dir, "events.jsonl.gz"))
	if os.IsNotExist(err) {
		return nil, func() {}, nil
	}
	if err != nil {
		return nil, nil, err
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return gz, func() { gz.Close(); f.Close() }, nil
}
