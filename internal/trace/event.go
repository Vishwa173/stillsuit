package trace

import (
	"net/netip"
	"strings"
)

// Event types, matching enum in bpf/tracer.bpf.c.
const (
	EvExec     = 1
	EvOpen     = 2
	EvConnect  = 3
	EvExecRet  = 4 // exit of execve/execveat; Ret is its return value
	EvFileOpen = 5 // BPF LSM file_open: the file the kernel opened (absolute path, no TOCTOU)
)

// AtFDCWD is the dirfd value meaning "relative to the current directory".
const AtFDCWD = -100

// Event is one decoded tracer event. It is what gets written to a run's events.jsonl.
type Event struct {
	TS     uint64 `json:"ts"` // ns since boot (bpf_ktime_get_ns)
	Cgroup uint64 `json:"cgroup"`
	Type   string `json:"type"` // exec | exec_ret | open | file_open | connect
	PID    uint32 `json:"pid"`
	PPID   uint32 `json:"ppid"`
	UID    uint32 `json:"uid"`
	Comm   string `json:"comm"`

	Path  string   `json:"path,omitempty"`  // exec: program; open: file as asked; file_open: as opened
	Args  []string `json:"args,omitempty"`  // exec: argv[1], argv[2]
	Flags int32    `json:"flags,omitempty"` // open: O_* flags
	DFD   int32    `json:"dfd,omitempty"`   // open/execveat: dirfd (AtFDCWD for the cwd)

	Addr string `json:"addr,omitempty"` // connect
	Port uint16 `json:"port,omitempty"`

	Ret *int32 `json:"ret,omitempty"` // exec_ret: 0 = success, else -errno
}

// cstr turns a NUL-terminated C char array (bpf2go makes these [N]int8) into a string.
func cstr(b []int8) string {
	var s strings.Builder
	for _, c := range b {
		if c == 0 {
			break
		}
		s.WriteByte(byte(c))
	}
	return s.String()
}

func decode(r *tracerEvent) Event {
	e := Event{TS: r.TsNs, Cgroup: r.Cgroup, PID: r.Pid, PPID: r.Ppid, UID: r.Uid, Comm: cstr(r.Comm[:])}
	switch r.Type {
	case EvExec:
		e.Type, e.Path = "exec", cstr(r.Path[:])
		for _, a := range []string{cstr(r.Arg1[:]), cstr(r.Arg2[:])} {
			if a == "" {
				break
			}
			e.Args = append(e.Args, a)
		}
		if r.Dfd != AtFDCWD {
			e.DFD, e.Flags = r.Dfd, r.Flags
		}
	case EvExecRet:
		ret := r.Flags
		e.Type, e.Ret = "exec_ret", &ret
	case EvOpen:
		e.Type, e.Path, e.Flags, e.DFD = "open", cstr(r.Path[:]), r.Flags, r.Dfd
	case EvFileOpen:
		e.Type, e.Path, e.Flags = "file_open", cstr(r.Path[:]), r.Flags
	case EvConnect:
		e.Type, e.Port = "connect", r.Port
		if r.Family == 2 {
			e.Addr = netip.AddrFrom4([4]byte(r.Addr[:4])).String()
		} else {
			e.Addr = netip.AddrFrom16(r.Addr).Unmap().String()
		}
	default:
		e.Type = "unknown"
	}
	return e
}

// IsPhaseMarker reports whether e is the analysis script's `/bin/true stillsuit-phase <name>`
// exec (guide §19.3), and returns the phase name.
func IsPhaseMarker(e Event) (string, bool) {
	if e.Type == "exec" && len(e.Args) == 2 && e.Args[0] == "stillsuit-phase" && strings.HasSuffix(e.Path, "/true") {
		return e.Args[1], true
	}
	return "", false
}
