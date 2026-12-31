# Stillsuit — Threat model

A threat model of **Stillsuit itself**: a system whose whole job is to run malware on purpose.
It follows Adam Shostack's four questions, with STRIDE as the checklist for the second.
How the system works is in [ARCHITECTURE.md](ARCHITECTURE.md).

## 1. What are we building?

A pipeline that downloads new releases of popular npm and PyPI packages, including known malware
for the evaluation, installs them in containers inside a lab VM, records what they do, and
publishes a verdict.

**Assets**, most valuable first:

| Asset | Why it matters |
|---|---|
| The operator's laptop and accounts (SSH keys, GitHub, npm, cloud, browser sessions) | The target of every credential stealer Stillsuit runs. Losing them is the worst outcome |
| The home network | Malware that reaches the LAN can attack other devices |
| Integrity of verdicts | A wrong "clean" lets a hijacked release through; a forced "malicious" smears a real maintainer |
| Integrity of baselines | Stillsuit judges each version against earlier ones; a poisoned baseline hides the next payload |
| The evaluation's honesty | Splits frozen before tuning; test results hidden until the rules are frozen |
| Availability of the watcher | A scanner that can be stalled misses the release that matters |
| Third parties | People who could be hurt if a sample or a fixture escaped onto a public registry |

**Trust boundaries:**

```
laptop  ──rsync, one way──▶  lab VM  ──podman──▶  sandbox container  ◀── untrusted package code
                               │                        │
                       uplink (registry pod only)    sandnet: sinkhole + registry, no route out
```

1. **Package code ↔ container.** Everything inside a sandbox is hostile.
2. **Container ↔ VM.** The container shares the VM's kernel; a kernel exploit crosses it.
3. **VM ↔ laptop and LAN.** The real security boundary: KVM plus a firewall inside the VM.
4. **Package files ↔ analysis tools on the VM.** The static stage (Semgrep, YARA, the extractor,
   GuardDog's container) *parses* hostile files without running them.
5. **Internet ↔ registry proxy.** The only component that fetches from outside.

**Attackers:**

- **A1, the package author** (the main one): controls the code under test and knows Stillsuit
  exists. Wants to be scored clean, or wants out of the sandbox.
- **A2, a worm already loose** (Shai-Hulud style): wants credentials and publish rights from
  whatever machine runs it.
- **A3, someone gaming the verdicts:** publishes harmless-looking test packages to learn the rules,
  or tries to get a rival's package flagged.
- **A4, an AI-targeting payload:** text inside a package aimed at an AI assistant reading it.

## 2. What can go wrong? (STRIDE)

| | Threat to Stillsuit | Example |
|---|---|---|
| **S**poofing | A package pretends to be benign by detecting the sandbox | Checks `STILLSUIT_LAB`, `/opt/lab`, the hostname, uptime or missing user files, and stays quiet |
| | A request pretends to come from another process | Telemetry and exfiltration from the same run are indistinguishable at the sinkhole (it sees the container's IP, not the PID) |
| **T**ampering | Poison the baseline | A slow attacker adds a little behaviour per release, so no single diff looks big |
| | Poison shared infrastructure | Publish into the lab's devpi or Verdaccio from inside a sandbox, so later runs install the attacker's version |
| | Lie to the tracer | Swap the path between the tracepoint's read and the kernel's (TOCTOU); put it in an untouched page; use syscalls that aren't hooked |
| **R**epudiation | A verdict nobody can reproduce | Rules edited after the fact; no record of which rules produced a verdict |
| **I**nformation disclosure | Steal real credentials | A stealer finds a real SSH key, token or cloud credential on the machine that runs it |
| | Reach out | Exfiltrate over DNS, an odd port, raw IP, or TLS the sinkhole can't read |
| **D**enial of service | Blind the tracer | Flood the ring buffer with opens so the real events are dropped |
| | Stall the pipeline | Fork bombs, memory bombs, huge archives, zip bombs, never-ending installs |
| **E**levation of privilege | Escape the container | Kernel or runtime exploit from the sandbox into the VM |
| | Exploit the analysis tools | A crafted file that exploits a parser in Semgrep, YARA or the extractor, which run on the VM, not in the container |
| | Command the AI | Prompt injection in package files aimed at an AI coding agent (s1ngularity did this) |

## 3. What are we going to do about it?

| Threat | Defence | Where |
|---|---|---|
| Real credentials stolen | The laptop never handles samples. The VM holds no credential that works anywhere: code goes in by rsync, never by `git` with a token. Honeytokens make theft *visible* instead of costly | Safety rules 1–2, `lab/vm/` |
| Escape to laptop or LAN | KVM VM; inside it the `labguard` nftables guard drops every private range except DNS/DHCP to the libvirt gateway. Revert to the `clean-base` snapshot after real samples | `lab/vm/labguard.nft` |
| Container escape | Non-root (uid 1000), `--cap-drop=ALL`, `no-new-privileges`, read-only root, pids 256, 1 GB, 2 CPUs. An escape lands in a VM that has nothing worth stealing | `lab/run.sh`, checked by `lab/check.sh` |
| Reaching out | `sandnet` is internal; the only resolver is the sinkhole and every name resolves to it; every TCP port is redirected to the catch-all; TLS is intercepted with the lab CA. Pinned TLS still leaves the DNS lookup, the connect and the SNI | `lab/sinkhole/` |
| Poisoning lab registries | devpi's root account has a random password (it was empty: found and fixed on day 1); publishing happens only from throwaway containers by the operator | `lab/publish-fixtures.sh` |
| Sandbox detection | Realistic home with clutter, CI variant with real-looking CI variables. **Residual:** `STILLSUIT_LAB` and `/opt/lab` are still visible, a documented limitation | `internal/honey` |
| Baseline poisoning | **Absolute rules** (honeytoken exfiltration, persistence writes) apply even if the baseline did the same; static rules see the code whatever the baseline did. **Residual:** the diff engine can compare against a release from months ago (`Drift`, `stillsuit diff -long`), but the pipeline doesn't use it yet, so slow creep across many releases is not scored | `internal/profile`, `rules/rules.yaml` |
| Lying to the tracer | BPF LSM `file_open` records the file the kernel opened, immune to path swapping and untouched pages (`lab/toctou.sh` proves both); exec outcomes come from exit tracepoints. **Residual:** exec arguments and connect addresses are still read at syscall entry | `internal/trace` |
| Blinding the tracer | Filtering happens in the kernel, so only sandbox events use the ring buffer; drops are counted, and **any dropped event makes the verdict at least "review"**: flooding can't buy a "clean" (fail closed) | `internal/score` |
| Stalling the pipeline | pids/memory/CPU limits per container; timeouts (install 180 s, import 60 s, a whole run 600 s); extraction capped at 200 MB, 50 MB per file and 20,000 files, with zip-slip and symlink checks. A release over those limits is **"review" (`UNSCANNABLE`), not a failed job**, so padding a release can't skip the scan (fail closed; found in the evaluation, where 5 hijacked versions were too big to unpack); retries with backoff; crash-safe queue states | `internal/fetch`, `internal/store` |
| Hostile files in parsers | Static tools only parse, never run; GuardDog runs in its own container (no network, read-only, no capabilities); the VM is the boundary if a parser is exploited | `internal/static`, `cmd/stillsuit/evalextra.go` |
| Unreproducible verdicts | Every verdict stores the SHA of the rules file; diffs are stored, so `eval score` and `stillsuit score` re-derive any verdict | `internal/score` |
| Gaming the rules (A3) | Rules weigh *changes* against a package's own history, so a test package teaches little about another package's baseline. **Residual:** the rules are public; an attacker can read them | — |
| Prompt injection (A4) | No AI agent ever runs inside the lab VM or reads sample files (safety rule 4). Verdicts come from rules, not a model. The dashboard renders package-controlled text escaped, with no JavaScript and a strict CSP | Safety rule 4, `internal/web` |
| Evaluation honesty | Splits built from metadata with a fixed seed and committed before tuning; test verdicts hidden by every command and the dashboard until `-final`; items that couldn't be scanned stay in every denominator; H recall also gets a campaign bootstrap interval | `internal/dataset`, `eval/splits/` |
| Harm to third parties | Fixtures are published only to the lab's own registries; samples stay in their encrypted zips until a job opens one into a private directory deleted afterwards; samples are never redistributed | Safety rules 3, 5 |

**Safety rules** (from the project guide, §12), followed throughout:

1. Real samples are only ever downloaded, unzipped, read or run inside the lab VM.
2. The lab VM holds no real credentials.
3. Sandboxes run on an internal network with no route out, tested before the first sample.
4. No AI coding agent runs inside the lab VM against sample files.
5. Samples stay in their password-protected zips until the sandbox opens them.
6. Revert the VM to its clean snapshot on a schedule, and at once if anything looks off.

## 4. Did we do a good job?

Checked, not assumed. `make lab-check` runs the following inside the VM and must print
`ALL CHECKS PASSED`:

- the laptop and LAN are unreachable from the VM; a direct connection out of a sandbox fails;
- every name resolves to the sinkhole; HTTP, HTTPS and odd-port requests are captured;
- the container runs as uid 1000 with all capabilities dropped and a read-only root;
- honeytokens are planted, and matched when exfiltrated in each encoding;
- tracer events come only from sandbox cgroups, with zero drops in normal runs;
- the TOCTOU race and the untouched-page trick are seen by `file_open`;
- the evaluation's test split stays hidden; decrypted samples are removed after each job.

The fixture suite (`make lab-fixtures`: 18 harmless packages that imitate real malware tricks,
including CI-only payloads, import-time payloads, `.pth` files, sleepers, droppers and
persistence) must get its expected tiers.

**Known residual risks**, also listed in the README's limitations:

- a payload that detects the sandbox, waits for a date or targets one victim stays quiet;
- a postinstall that forks a detached child and exits ends the run before the child acts;
- exec arguments and connect addresses can still be raced at syscall entry;
- the sinkhole can't attribute a request to a process, so read-then-send is run-level;
- `STILLSUIT_LAB` and `/opt/lab` are visible to packages;
- behaviour added a little per release is diffed only against the previous release;
- a kernel exploit escapes the container: the VM is the last line, so it must stay clean.
