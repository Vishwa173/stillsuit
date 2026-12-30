package trace

import "testing"

// put copies s into a C char array (as bpf2go generates them).
func put(dst []int8, s string) {
	for i := range len(s) {
		dst[i] = int8(s[i])
	}
}

func TestDecodeExecAndPhaseMarker(t *testing.T) {
	r := &tracerEvent{Type: EvExec, Pid: 7, Ppid: 1, Dfd: AtFDCWD}
	put(r.Comm[:], "sh")
	put(r.Path[:], "/bin/true")
	put(r.Arg1[:], "stillsuit-phase")
	put(r.Arg2[:], "install")
	e := decode(r)
	if e.Type != "exec" || e.Path != "/bin/true" || len(e.Args) != 2 || e.DFD != 0 {
		t.Fatalf("got %+v", e)
	}
	if p, ok := IsPhaseMarker(e); !ok || p != "install" {
		t.Fatalf("phase marker: %q %v", p, ok)
	}
}

func TestDecodeConnect(t *testing.T) {
	r := &tracerEvent{Type: EvConnect, Family: 2, Port: 443}
	copy(r.Addr[:], []byte{203, 0, 113, 7})
	if e := decode(r); e.Addr != "203.0.113.7" || e.Port != 443 {
		t.Fatalf("got %+v", e)
	}
	r6 := &tracerEvent{Type: EvConnect, Family: 10, Port: 53}
	r6.Addr[15] = 1
	if e := decode(r6); e.Addr != "::1" {
		t.Fatalf("got %+v", e)
	}
}

func TestDecodeOpenRelative(t *testing.T) {
	r := &tracerEvent{Type: EvOpen, Dfd: AtFDCWD, Flags: 0x241}
	put(r.Path[:], "package.json")
	if e := decode(r); e.Path != "package.json" || e.DFD != AtFDCWD || e.Flags != 0x241 {
		t.Fatalf("got %+v", e)
	}
}

func TestDecodeFileOpen(t *testing.T) {
	r := &tracerEvent{Type: EvFileOpen, Dfd: AtFDCWD, Flags: 0x8002}
	put(r.Path[:], "/home/dev/.bashrc")
	if e := decode(r); e.Type != "file_open" || e.Path != "/home/dev/.bashrc" || e.Flags != 0x8002 || e.DFD != 0 {
		t.Fatalf("got %+v", e)
	}
}
