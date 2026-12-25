package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Vishwa173/stillsuit/internal/trace"
)

// traceCmd is a debugging aid: load the tracer, watch the given cgroup IDs, print events as JSONL.
// The run orchestrator uses the trace package directly (day 4).
func traceCmd(args []string) error {
	fs := flag.NewFlagSet("trace", flag.ContinueOnError)
	cgroups := fs.String("cgroup", "", "comma-separated cgroup IDs to watch (stat -c %i /sys/fs/cgroup/<path>)")
	ready := fs.String("ready", "", "create this file once the tracer is attached and watching")
	dur := fs.Duration("for", 0, "stop after this long (0: until SIGINT/SIGTERM)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cgroups == "" {
		return fmt.Errorf("usage: stillsuit trace -cgroup ID[,ID...] [-for 30s] [-ready FILE]")
	}
	t, err := trace.New()
	if err != nil {
		return err
	}
	defer t.Close()
	for _, s := range strings.Split(*cgroups, ",") {
		id, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64)
		if err != nil {
			return fmt.Errorf("bad cgroup id %q", s)
		}
		if err := t.Watch(id); err != nil {
			return err
		}
	}
	if *ready != "" {
		if err := os.WriteFile(*ready, nil, 0o644); err != nil {
			return err
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *dur > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *dur)
		defer cancel()
	}
	var mu sync.Mutex
	counts := map[string]int{}
	enc := json.NewEncoder(os.Stdout)
	start := time.Now()
	err = t.Run(ctx, func(e trace.Event) {
		mu.Lock()
		defer mu.Unlock()
		counts[e.Type]++
		enc.Encode(e)
	})
	dropped, derr := t.Dropped()
	if derr != nil {
		return derr
	}
	fmt.Fprintf(os.Stderr, "stillsuit trace: %v, events %v, dropped %d\n", time.Since(start).Round(time.Millisecond), counts, dropped)
	return err
}
