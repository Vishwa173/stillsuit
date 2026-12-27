package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Vishwa173/stillsuit/internal/store"
	"github.com/Vishwa173/stillsuit/internal/web"
)

// serveCmd starts the dashboard (guide §23.3). It listens on loopback only: from the laptop, use
// `make lab-serve` (an SSH tunnel), never a public address.
func serveCmd(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	dbFile := fs.String("db", stateDir+"/stillsuit.db", "state database (or "+stateDir+"/eval.db)")
	addr := fs.String("addr", "127.0.0.1:8080", "listen address (loopback only)")
	final := fs.Bool("final", false, "show test-split verdicts of an evaluation database (Day 11, rules frozen)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(*addr)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return errors.New("-addr must be a loopback address: the dashboard shows live malware evidence and has no login")
	}
	db, err := store.Open(*dbFile)
	if err != nil {
		return err
	}
	defer db.Close()
	lg := log.New(os.Stderr, "", log.Ltime)
	h, err := (&web.Server{DB: db, ShowTest: *final, Log: lg}).Handler()
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: *addr, Handler: h, ReadHeaderTimeout: 10 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(shut)
	}()
	lg.Printf("dashboard on http://%s (%s)", *addr, *dbFile)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
