package trace

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/cilium/ebpf/ringbuf"
)

// RunStats is what a run gets back when it stops being traced.
type RunStats struct {
	Events  uint64 `json:"events"`
	Dropped uint64 `json:"dropped"` // ring-buffer drops anywhere while this run was watched (conservative)
}

type sink struct {
	f        io.WriteCloser
	w        *bufio.Writer
	enc      *json.Encoder
	events   uint64
	dropped0 uint64
}

// Router runs one tracer for many sandbox runs at once (guide §20.2): each run registers its
// cgroup ID and a file, and every event goes to the file of the cgroup it came from.
type Router struct {
	t *Tracer

	mu    sync.Mutex
	sinks map[uint64]*sink

	unwatchMu sync.Mutex    // one Unwatch at a time, so each Flush pairs with one ErrFlushed
	flushed   chan struct{} // the reader got ErrFlushed
}

func NewRouter(t *Tracer) *Router {
	return &Router{t: t, sinks: map[uint64]*sink{}, flushed: make(chan struct{}, 1)}
}

// Watch starts sending the cgroup's events to f (JSON lines). The kernel filter is enabled last,
// so no event can arrive before its file exists.
func (r *Router) Watch(cgroup uint64, f io.WriteCloser) error {
	d0, err := r.t.Dropped()
	if err != nil {
		return err
	}
	r.mu.Lock()
	if _, ok := r.sinks[cgroup]; ok {
		r.mu.Unlock()
		return fmt.Errorf("cgroup %d is already watched", cgroup)
	}
	w := bufio.NewWriterSize(f, 256<<10)
	r.sinks[cgroup] = &sink{f: f, w: w, enc: json.NewEncoder(w), dropped0: d0}
	r.mu.Unlock()
	return r.t.Watch(cgroup)
}

// Unwatch stops the cgroup, waits until every event it produced has been read from the ring
// buffer and written, then closes its file.
func (r *Router) Unwatch(cgroup uint64) (RunStats, error) {
	r.unwatchMu.Lock()
	defer r.unwatchMu.Unlock()
	if err := r.t.Unwatch(cgroup); err != nil && !errors.Is(err, os.ErrNotExist) {
		return RunStats{}, err
	}
	// a program that passed the filter just before the delete may still be filling its slot
	time.Sleep(10 * time.Millisecond)
	select { // clear a stale signal
	case <-r.flushed:
	default:
	}
	if err := r.t.rd.Flush(); err != nil {
		return RunStats{}, err
	}
	select {
	case <-r.flushed: // everything submitted before Flush has now been routed
	case <-time.After(10 * time.Second):
		return RunStats{}, errors.New("timed out draining the ring buffer")
	}

	r.mu.Lock()
	s := r.sinks[cgroup]
	delete(r.sinks, cgroup)
	r.mu.Unlock()
	if s == nil {
		return RunStats{}, fmt.Errorf("cgroup %d is not watched", cgroup)
	}
	d1, err := r.t.Dropped()
	if err != nil {
		return RunStats{}, err
	}
	st := RunStats{Events: s.events, Dropped: d1 - s.dropped0}
	if err := s.w.Flush(); err != nil {
		s.f.Close()
		return st, err
	}
	return st, s.f.Close()
}

// Watched is the number of runs being traced.
func (r *Router) Watched() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.sinks)
}

// Run reads the ring buffer until ctx is done. Only this goroutine reads it.
func (r *Router) Run(ctx context.Context) error {
	go func() { <-ctx.Done(); r.t.rd.Close() }()
	var rec ringbuf.Record
	var raw tracerEvent
	for {
		err := r.t.rd.ReadInto(&rec)
		switch {
		case errors.Is(err, ringbuf.ErrFlushed):
			select {
			case r.flushed <- struct{}{}:
			default:
			}
			continue
		case errors.Is(err, os.ErrClosed):
			r.closeAll()
			return nil
		case err != nil:
			return err
		}
		if binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &raw) != nil {
			continue
		}
		e := decode(&raw)
		r.mu.Lock()
		if s := r.sinks[e.Cgroup]; s != nil {
			s.enc.Encode(e)
			s.events++
		}
		r.mu.Unlock()
	}
}

func (r *Router) closeAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for cg, s := range r.sinks {
		s.w.Flush()
		s.f.Close()
		delete(r.sinks, cg)
	}
}
