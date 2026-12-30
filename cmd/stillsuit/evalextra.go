package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Vishwa173/stillsuit/internal/fetch"
	"github.com/Vishwa173/stillsuit/internal/pipeline"
	"github.com/Vishwa173/stillsuit/internal/static"
)

// Extras computed while an eval job still has the artifacts on disk. Decrypted samples only exist
// for the length of one job, so anything the harness needs later from the files themselves has to
// be saved now, next to the report.
const (
	// StaticAbsFile is static.Diff(nil, new): the release judged on its own, for the "no history"
	// ablation (guide §25.3). Only written when the item has a baseline; for N it equals static.json.
	StaticAbsFile = "static-abs.json"
	// GuardDogFile is GuardDog's JSON on exactly the tarball Stillsuit scanned (guide §25.3).
	GuardDogFile = "guarddog.json"
)

// GuardDog 3.2.0, pinned. On the VM's Python 3.15 two of its dependencies (pygit2, yara-python)
// have no wheels and fail to build, so it runs from Datadog's image instead: no network, read-only
// root, the one tarball mounted read-only. It never needs the network for a local file (it only
// fails to refresh its typosquatting top-package lists, which local scans don't use).
var guarddogImage = "ghcr.io/datadog/guarddog@sha256:3dbc783f65f508b95222101cb2cd84d1d5f3e3675e42d6f1329bb9b8a99c8998"

type evalExtras struct {
	staticAbs *static.Delta
	guarddog  json.RawMessage
}

func computeExtras(p *pipeline.Pipeline, oldA, newA *fetch.Artifact) (evalExtras, []error) {
	var x evalExtras
	var errs []error
	if oldA != nil {
		work, err := os.MkdirTemp("", "stillsuit-static-abs-")
		if err == nil {
			x.staticAbs, err = static.Diff(nil, newA, work, static.Options{Rules: p.StaticRules, Regs: p.Regs,
				DepAges: true, Scanners: p.Scanners})
			os.RemoveAll(work)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("static-abs: %w", err))
		}
	}
	gd, err := runGuardDog(newA)
	if err != nil {
		errs = append(errs, fmt.Errorf("guarddog: %w", err))
		gd, _ = json.Marshal(map[string]string{"error": err.Error()})
	}
	x.guarddog = gd
	return x, errs
}

func (x evalExtras) write(dir string) error {
	if x.staticAbs != nil {
		b, _ := json.MarshalIndent(x.staticAbs, "", "  ")
		if err := os.WriteFile(filepath.Join(dir, StaticAbsFile), append(b, '\n'), 0o644); err != nil {
			return err
		}
	}
	if x.guarddog != nil {
		return os.WriteFile(filepath.Join(dir, GuardDogFile), append(x.guarddog, '\n'), 0o644)
	}
	return nil
}

// runGuardDog scans one local artifact. GuardDog reads the archive itself (static only, no
// install), with its default rule set; its own risk label is its verdict. A bad exit with JSON on stdout still counts as a result.
func runGuardDog(a *fetch.Artifact) (json.RawMessage, error) {
	eco := a.Ecosystem
	if eco != "npm" && eco != "pypi" {
		return nil, fmt.Errorf("ecosystem %q", eco)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	in := "/pkg/" + filepath.Base(a.File)
	cmd := exec.CommandContext(ctx, "podman", "run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp",
		"--cap-drop", "all", "--security-opt", "no-new-privileges", "--memory", "2g", "--pids-limit", "256",
		"-v", a.File+":"+in+":ro,z", guarddogImage, eco, "scan", in, "--output-format", "json")
	out, err := cmd.Output()
	if json.Valid(out) && len(out) > 0 {
		return out, nil
	}
	if err == nil {
		err = fmt.Errorf("no JSON output")
	}
	if ee, ok := errors.AsType[*exec.ExitError](err); ok {
		msg := strings.TrimSpace(string(ee.Stderr))
		if i := strings.LastIndexByte(msg, '\n'); i >= 0 {
			msg = msg[i+1:]
		}
		err = fmt.Errorf("%w: %s", err, msg)
	}
	return nil, err
}
