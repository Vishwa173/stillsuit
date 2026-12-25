package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Vishwa173/stillsuit/internal/trace"
)

const defaultSock = "/run/stillsuit/tracer.sock"

// tracerdCmd runs the one tracer for the whole lab VM (guide §20.2). Runs register their cgroup
// over a root-only unix socket:
//
//	watch <cgroup-id> <events-file>   -> ok
//	unwatch <cgroup-id>               -> ok events=N dropped=N   (after draining the ring buffer)
//	status                            -> ok watched=N dropped=N
func tracerdCmd(args []string) error {
	fs := flag.NewFlagSet("tracerd", flag.ContinueOnError)
	sock := fs.String("sock", defaultSock, "control socket")
	if err := fs.Parse(args); err != nil {
		return err
	}
	t, err := trace.New()
	if err != nil {
		return err
	}
	defer t.Close()
	r := trace.NewRouter(t)

	if err := os.MkdirAll(filepath.Dir(*sock), 0o700); err != nil {
		return err
	}
	os.Remove(*sock)
	ln, err := net.Listen("unix", *sock)
	if err != nil {
		return err
	}
	defer ln.Close()
	if err := os.Chmod(*sock, 0o600); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() { <-ctx.Done(); ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveCtl(c, r, t)
		}
	}()
	log.Printf("tracerd: attached, listening on %s", *sock)
	return r.Run(ctx)
}

func serveCtl(c net.Conn, r *trace.Router, t *trace.Tracer) {
	defer c.Close()
	sc := bufio.NewScanner(c)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		reply, err := handleCtl(f, r, t)
		if err != nil {
			reply = "err " + err.Error()
		}
		fmt.Fprintln(c, reply)
	}
}

func handleCtl(f []string, r *trace.Router, t *trace.Tracer) (string, error) {
	if len(f) == 0 {
		return "", errors.New("empty command")
	}
	cg := func() (uint64, error) {
		if len(f) < 2 {
			return 0, errors.New("missing cgroup id")
		}
		return strconv.ParseUint(f[1], 10, 64)
	}
	switch f[0] {
	case "watch":
		id, err := cg()
		if err != nil || len(f) != 3 {
			return "", fmt.Errorf("usage: watch <cgroup-id> <file>")
		}
		file, err := os.OpenFile(f[2], os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640)
		if err != nil {
			return "", err
		}
		if err := r.Watch(id, file); err != nil {
			file.Close()
			return "", err
		}
		log.Printf("watch %d -> %s", id, f[2])
		return "ok", nil
	case "unwatch":
		id, err := cg()
		if err != nil {
			return "", err
		}
		start := time.Now()
		st, err := r.Unwatch(id)
		if err != nil {
			return "", err
		}
		log.Printf("unwatch %d: %d events, %d dropped, drained in %v", id, st.Events, st.Dropped, time.Since(start).Round(time.Millisecond))
		return fmt.Sprintf("ok events=%d dropped=%d", st.Events, st.Dropped), nil
	case "status":
		d, err := t.Dropped()
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("ok watched=%d dropped=%d", r.Watched(), d), nil
	}
	return "", fmt.Errorf("unknown command %q", f[0])
}

// tracectlCmd sends one command to tracerd and prints the reply: stillsuit tracectl watch 123 /path
func tracectlCmd(args []string) error {
	sock := defaultSock
	if len(args) >= 2 && args[0] == "-sock" {
		sock, args = args[1], args[2:]
	}
	if len(args) == 0 {
		return errors.New("usage: stillsuit tracectl [-sock PATH] watch ID FILE | unwatch ID | status")
	}
	c, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		return fmt.Errorf("tracerd not reachable (systemctl status stillsuit-tracerd): %w", err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := fmt.Fprintln(c, strings.Join(args, " ")); err != nil {
		return err
	}
	reply, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return err
	}
	reply = strings.TrimSpace(reply)
	fmt.Println(reply)
	if !strings.HasPrefix(reply, "ok") {
		return errors.New(reply)
	}
	return nil
}
