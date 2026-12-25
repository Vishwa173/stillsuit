package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Vishwa173/stillsuit/internal/honey"
)

const honeyUsage = `usage:
  stillsuit honey plant -home DIR -run ID [-variant dev|ci] -out honey.json -env honey.env
  stillsuit honey match -set honey.json [-home DIR] [-http http.jsonl] [-dns dns.log]`

// honeyCmd plants honeytokens before a run and matches them against the sinkhole logs after it.
func honeyCmd(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("%s", honeyUsage)
	}
	fs := flag.NewFlagSet("honey "+args[0], flag.ContinueOnError)
	home := fs.String("home", "", "sandbox home directory")
	switch args[0] {
	case "plant":
		run := fs.String("run", "", "run id")
		variant := fs.String("variant", "dev", "dev or ci")
		out := fs.String("out", "", "write the planted set (JSON) here")
		env := fs.String("env", "", "write env vars for podman --env-file here")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *home == "" || *run == "" || *out == "" || *env == "" {
			return fmt.Errorf("%s", honeyUsage)
		}
		s, err := honey.Plant(*home, *run, *variant)
		if err != nil {
			return err
		}
		b, _ := json.MarshalIndent(s, "", "  ")
		if err := os.WriteFile(*out, append(b, '\n'), 0o600); err != nil {
			return err
		}
		return os.WriteFile(*env, []byte(s.EnvFile()), 0o600)

	case "match":
		set := fs.String("set", "", "honey.json from plant")
		httpLog := fs.String("http", "", "sinkhole HTTP log (JSONL) for this run")
		dnsLog := fs.String("dns", "", "dnsmasq log lines for this run")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		b, err := os.ReadFile(*set)
		if err != nil {
			return err
		}
		var s honey.Set
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		var reqs []honey.Request
		if *httpLog != "" {
			f, err := os.Open(*httpLog)
			if err != nil {
				return err
			}
			reqs = honey.ReadRequests(f)
			f.Close()
		}
		var dns io.Reader
		if *dnsLog != "" {
			f, err := os.Open(*dnsLog)
			if err != nil {
				return err
			}
			defer f.Close()
			dns = f
		}
		hits := honey.Match(&s, reqs, dns)
		if *home != "" {
			hits = append(hits, honey.DecoyWrites(&s, *home)...)
		}
		if hits == nil {
			hits = []honey.Hit{}
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(hits)
	}
	return fmt.Errorf("%s", honeyUsage)
}
