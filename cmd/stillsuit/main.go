// Command stillsuit detects hijacked npm and PyPI releases by diffing
// their sandboxed behaviour against previous versions.
package main

import (
	"fmt"
	"os"
)

const usage = `usage: stillsuit <command> [args]

commands:
  scan     run one release (and its baseline) through the pipeline
  watch    follow registry feeds and queue new releases
  rescore  re-run scoring over stored profiles
  eval     run the evaluation datasets
  serve    start the dashboard
  honey    plant honeytokens / match them in sinkhole logs (used by lab/run.sh)
  trace    print tracer events for given cgroup IDs (debugging; needs root)
  tracerd  the VM-wide tracer daemon (systemd: stillsuit-tracerd)
  tracectl talk to tracerd: watch ID FILE | unwatch ID | status
  profile  build a run's behaviour profile; -compare two runs
  static   static diff of two versions: npm|pypi NAME OLD NEW
  diff     behaviour diff: -base RUNS -new RUNS [-long RUNS]
  score    verdict + report from a behaviour diff and/or static diff`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "tracerd", "tracectl", "profile", "static", "diff", "score":
		cmd := map[string]func([]string) error{"tracerd": tracerdCmd, "tracectl": tracectlCmd, "profile": profileCmd,
			"static": staticCmd, "diff": diffCmd, "score": scoreCmd}[os.Args[1]]
		if err := cmd(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "stillsuit %s: %v\n", os.Args[1], err)
			os.Exit(1)
		}
	case "trace":
		if err := traceCmd(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "stillsuit trace:", err)
			os.Exit(1)
		}
	case "honey":
		if err := honeyCmd(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "stillsuit honey:", err)
			os.Exit(1)
		}
	case "scan", "watch", "rescore", "eval", "serve":
		fmt.Fprintf(os.Stderr, "stillsuit %s: not implemented yet\n", os.Args[1])
		os.Exit(1)
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
}
