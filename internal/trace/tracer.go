package trace

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// Tracer is the loaded eBPF program. One runs for the whole lab VM; sandbox runs share it,
// each identified by its cgroup ID (guide §20.2).
type Tracer struct {
	objs  tracerObjects
	links []link.Link
	rd    *ringbuf.Reader
}

// New loads the programs into the kernel and attaches them. Needs root (CAP_BPF + CAP_PERFMON).
func New() (*Tracer, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, err
	}
	t := &Tracer{}
	if err := loadTracerObjects(&t.objs, nil); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("verifier rejected the program:\n%+v", ve)
		}
		return nil, fmt.Errorf("load: %w", err)
	}
	for _, p := range []struct {
		name string
		prog *ebpf.Program
	}{
		{"sys_enter_execve", t.objs.OnExecve},
		{"sys_enter_execveat", t.objs.OnExecveat},
		{"sys_exit_execve", t.objs.OnExecveExit},
		{"sys_exit_execveat", t.objs.OnExecveatExit},
		{"sys_enter_openat", t.objs.OnOpenat},
		{"sys_enter_connect", t.objs.OnConnect},
	} {
		l, err := link.Tracepoint("syscalls", p.name, p.prog, nil)
		if err != nil {
			t.Close()
			return nil, fmt.Errorf("attach %s: %w", p.name, err)
		}
		t.links = append(t.links, l)
	}
	// needs "bpf" in the kernel's LSM list (/sys/kernel/security/lsm; boot with lsm=...,bpf)
	l, err := link.AttachLSM(link.LSMOptions{Program: t.objs.OnFileOpen})
	if err != nil {
		t.Close()
		return nil, fmt.Errorf("attach lsm/file_open (is bpf in /sys/kernel/security/lsm?): %w", err)
	}
	t.links = append(t.links, l)
	rd, err := ringbuf.NewReader(t.objs.Events)
	if err != nil {
		t.Close()
		return nil, err
	}
	t.rd = rd
	return t, nil
}

// Watch starts recording events from a cgroup. Call it before the sandbox runs anything.
func (t *Tracer) Watch(cgroupID uint64) error { return t.objs.Watched.Put(cgroupID, uint8(1)) }

// Unwatch stops recording a cgroup.
func (t *Tracer) Unwatch(cgroupID uint64) error { return t.objs.Watched.Delete(cgroupID) }

// Dropped is the number of events lost so far because the ring buffer was full.
func (t *Tracer) Dropped() (uint64, error) {
	var n uint64
	err := t.objs.Dropped.Lookup(uint32(0), &n)
	return n, err
}

// Run decodes events until ctx is done, calling route for each one.
func (t *Tracer) Run(ctx context.Context, route func(Event)) error {
	go func() { <-ctx.Done(); t.rd.Close() }()
	var raw tracerEvent
	for {
		rec, err := t.rd.Read()
		if errors.Is(err, ringbuf.ErrClosed) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &raw); err != nil {
			continue
		}
		route(decode(&raw))
	}
}

// Close detaches the programs and frees the maps.
func (t *Tracer) Close() error {
	if t.rd != nil {
		t.rd.Close()
	}
	for _, l := range t.links {
		l.Close()
	}
	return t.objs.Close()
}
