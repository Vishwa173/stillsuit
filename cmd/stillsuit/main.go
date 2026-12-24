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
  diff     compare two stored runs
  watch    follow registry feeds and queue new releases
  rescore  re-run scoring over stored profiles
  eval     run the evaluation datasets
  serve    start the dashboard`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "scan", "diff", "watch", "rescore", "eval", "serve":
		fmt.Fprintf(os.Stderr, "stillsuit %s: not implemented yet\n", os.Args[1])
		os.Exit(1)
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
}
