# Stillsuit — Architecture

Stillsuit asks one question about every new release of a popular npm or PyPI package: **does this
version do anything its previous versions never did?** It answers it by installing both versions in
the same disposable sandbox, tracing them at the kernel level with eBPF, and diffing the behaviour.
A static diff of the two archives runs alongside. Rules turn the two diffs into a verdict and a
report.

This document is the tour. The threat model is in [THREAT_MODEL.md](THREAT_MODEL.md).

## The big picture

```mermaid
flowchart LR
  subgraph laptop[Laptop]
    src[repo] -- rsync, one way --> vmrepo
  end
  subgraph vm[Lab VM: KVM, Fedora, no real credentials, clean snapshot]
    vmrepo[stillsuit binary]
    feeds[feeds<br/>npm changes, PyPI RSS] --> triage --> queue[(SQLite queue)]
    queue --> worker
    worker --> fetch[fetch + verify<br/>new and baseline] --> static[static diff<br/>regex, Semgrep, YARA]
    fetch --> sandbox
    subgraph sandnet[sandnet: internal network, no route out]
      sandbox[hardened containers<br/>2 x dev + 2 x CI per version]
      registry[Verdaccio + devpi<br/>proxy]
      sink[DNS + HTTP/TLS sinkhole]
    end
    sandbox -- syscalls --> ebpf[eBPF tracer<br/>cgroup-filtered] --> tracerd[tracer daemon] --> profile[profiles] --> diff[behaviour diff]
    sink -- requests, lookups --> profile
    static --> score[rules + verdict]
    diff --> score --> report[report + dashboard]
  end
```

Everything that touches a package runs inside the lab VM. The laptop only builds code and pushes
it in; reports are the only thing that come out.

## Pipeline, stage by stage

Each stage is one Go package under `internal/`; `cmd/stillsuit` wires them into commands.

| Stage | Package | What it does |
|---|---|---|
| Watch | `feed` | npm's `_changes` feed (polled every 30 s, packuments fetched only for watch-listed names) and PyPI's RSS + JSON API (every 60 s, plus a 6 h sweep), behind one `Feed` interface with checkpoints in SQLite. Watch-lists: top 3,000 npm and top 1,000 PyPI packages (`stillsuit watchlist`). |
| Triage | `triage` | Priority = log10(weekly downloads) plus risk signals seen before running anything: publisher changed, provenance lost, install script added, a big jump in size. Five or more releases from one publisher within 10 minutes (worm behaviour) jumps the queue. |
| Queue | `store` | SQLite (WAL, one connection). Jobs move `queued → fetching → static → sandbox → scoring → done / failed / skipped`; each stage is recorded, so a crash resumes. Failed jobs retry with backoff (2, then 4 minutes; 3 attempts). |
| Fetch | `fetch` | Downloads the new version and its baseline (the previous non-pre-release by version order) through the lab registries, checks integrity, and extracts with zip-slip, symlink and size limits. Evaluation samples arrive as encrypted zips (own ZipCrypto reader, decrypted only into a per-job mode-700 directory). |
| Static diff | `static` | Compares the two archives: install scripts added or changed, build backend, dependencies added (and how young they are), files added/changed/removed, `.pth` files, binaries, obfuscation (entropy, very long lines), and rule hits from regex, Semgrep and YARA on added or changed files only. Registry metadata: publisher, maintainers, provenance, repository URL. |
| Sandbox | `sandbox`, `lab/run.sh` | Each version is installed **four times**: twice as a developer machine and twice as a CI runner (CI env vars, a runner-like hostname, CI tokens). Each run: install, then import (`require`/`import`), then the package's binaries, separated by phase markers. A fresh honeytoken home is planted per run. Baseline runs are stored and reused. |
| Trace | `trace` | One eBPF program for the whole VM (`stillsuit tracerd`). Tracepoints on `execve`/`execveat` (and their exits, so failed PATH lookups are dropped), `openat` and `connect`, plus a BPF LSM `file_open` hook that records the file the kernel actually opened. Events are filtered **in the kernel** by cgroup ID, so only sandbox processes cost anything; one 16 MiB ring buffer; a drop counter. |
| Profile | `profile` | Turns a run's events, DNS log, HTTP log and honeytoken hits into a set of normalised features per kind: `exec`, `sensitive_read`, `write_outside`, `dns`, `connect`, `http`, `honey`. Normalisation (`$PKG`, `$DEP(x)`, `$RAND`, `$VER`, `$PID`, `~`) makes two runs of the same version give the same set. |
| Behaviour diff | `profile` | Per environment: features the new version showed that no baseline run did (the **delta**), whether each was seen in every run (**stable**) or only some, and **absolute** features that count with or without a baseline (honeytoken exfiltration, writes to persistence locations). A long-range comparison against an old release (`Drift`) exists in `stillsuit diff -long` but isn't used by the pipeline yet. |
| Score | `score`, `rules/` | `rules/rules.yaml` (24 rules, re-scored without recompiling): each rule matches the delta, the absolute features or a static field; combination rules need others in the same environment (`CRED_READ_THEN_NET`). Any critical hit → **malicious**; otherwise weights add up (half for unstable evidence): ≥ 7 **suspicious** (tuned on the dev split), ≥ 3 **review**, else **clean**. A run that dropped events is at least **review**, and so is a release too big to unpack (`UNSCANNABLE`), so padding can't skip the scan. The rules file's hash is stored with every verdict. |
| Report | `score`, `web` | Markdown + JSON per release (severity sections, evidence with network indicators defanged, ATT&CK IDs). `stillsuit serve`: a dashboard of verdicts, the live queue, a side-by-side behaviour view and the process tree. Go templates, no JavaScript, strict CSP, loopback only. |

## The sandbox and the network

```mermaid
flowchart LR
  subgraph vm[Lab VM]
    subgraph sandnet[sandnet 10.89.50.0/24, podman --internal, podman DNS off]
      c1[sandbox container<br/>uid 1000, no capabilities,<br/>read-only root, no-new-privileges,<br/>pids 256, 1 GB, 2 CPUs]
      reg[registry pod 10.89.50.10<br/>Verdaccio :4873, devpi :3141]
      sk[sinkhole 10.89.50.53<br/>dnsmasq + catch-all]
    end
    up[uplink network]
    reg --- up
  end
  up -- egress guard: no private ranges --> internet((internet))
  c1 -- npm / pip --> reg
  c1 -- every name resolves to --> sk
```

- **No route out.** `sandnet` is an internal network; the only resolver is the sinkhole, which
  answers every name with its own address. Only the registry pod sits on both networks: it
  downloads tarballs but never runs them.
- **The sinkhole talks back.** nftables sends every TCP port to a Go catch-all. TLS connections get
  a certificate minted on the fly from the lab CA (installed in the sandbox images), so HTTPS
  requests are readable; plain HTTP is logged and answered `200`; anything else is logged raw.
  Method, host, path, headers and the first 64 KB of each body go to a JSONL log.
- **Honeytokens.** Each run gets a fresh home directory with fake but realistic secrets: an
  `.npmrc` token, AWS keys, a real ed25519 SSH key, GitHub/Kubernetes/Docker credentials, CI
  tokens in the environment, and decoy files (`.bashrc`, editor and AI-agent settings) hashed to
  detect writes. The matcher finds a token in the sinkhole logs raw, hex, base64 at every
  alignment, URL-encoded, split across headers, or as dot-stripped DNS labels. A token from a
  *different* run never matches, so hits can't be accidental.
- **The VM is the boundary.** The VM's nftables guard drops traffic to the laptop and the home LAN.
  It holds no real credentials and is reverted to a clean snapshot after real samples.

## How the tracer knows which run an event belongs to

cgroup v2 gives every container its own cgroup, and a cgroup's ID is its directory's inode
number. `run.sh` starts the container with `sleep infinity`, reads its cgroup ID from the host,
registers it with the tracer daemon (a BPF hash map of watched IDs), and only then `podman exec`s
the install, so nothing is missed. The BPF programs call `bpf_get_current_cgroup_id()` and drop
everything not in the map before reserving ring-buffer space. The daemon routes each event to its
run's `events.jsonl` by cgroup ID.

**Why two hooks for opens.** The `openat` tracepoint fires on syscall entry and reads the path from
the process's memory; the kernel reads it again a moment later. A second thread can change it in
between (TOCTOU), and a path in a memory page that hasn't been touched yet can't be read by the
tracepoint at all. The BPF LSM `file_open` hook fires after the kernel has opened the file and
reads its path from the kernel's own `struct file` (`bpf_d_path`), so neither trick works.
The tracepoint stays because it also records opens that *fail*, such as a stealer probing for
wallet files that don't exist. `lab/toctou.sh` demonstrates both tricks against the tracer.

## Determinism

The diff only works if the same version gives the same profile every time. What makes it hold:

- features are **sets**, not counts;
- normalisation of temporary names, PIDs, versions and paths inside the package and its
  dependencies;
- events before the first phase marker (container setup) are dropped;
- failed `exec`s (PATH search) are dropped using the exit tracepoints;
- the images precompile Python's standard library, so `__pycache__` write attempts don't appear;
- npm and pip read their config from `/opt/lab`, never from the honeytoken home.

Gate: 20 popular packages scanned twice give identical profiles with zero dropped events
(`make lab-determinism`).

## Evaluation subsystem

`stillsuit dataset build` makes three frozen sets from metadata only (the Datadog
malicious-packages dataset's file list, deps.dev release dates, OSV advisories):

- **H:** hijacked updates of real packages, with their benign predecessor as the baseline. 276
  versions in 35 campaigns, at most 20 per campaign.
- **N:** 200 new malicious packages with no baseline.
- **B:** 1,169 benign updates from the watch-lists.

Splits are by campaign for H (so siblings of one payload are never in both dev and test), random
for N and B, written with their seed and dataset commit, and committed before any tuning.

`stillsuit eval run` scans every item from local files inside the VM. Each job also stores a
static diff against nothing (for the "no history" ablation) and GuardDog's result on the exact
same tarball. `stillsuit eval score` re-scores the stored diffs under every configuration of the
results table (full, static-only, dynamic-only, no-history, no-honeytokens, no-CI, GuardDog) with
Wilson 95 % intervals, without new sandbox runs. Test-split verdicts are hidden by every command
until `-final`.

## Storage layout (inside the VM)

```
/var/lib/stillsuit/
  stillsuit.db                 watcher state: releases, jobs, runs, verdicts, feed checkpoints
  eval.db                      the evaluation's own state
  runs/<run-id>/               meta.json, events.jsonl.gz, net-dns.log, net-http.jsonl,
                               honey-hits.json, profile.json, home/ (planted, compacted)
  reports/<eco>/<name>/<old>-<new>/   behaviour.json, static.json, verdict.json, report.md
  cache/                       fetched tarballs by SHA-256
  ca/                          the lab CA (never leaves the VM)
  samples/                     evaluation samples, still encrypted
```

## Repository map

| Path | Contents |
|---|---|
| `cmd/stillsuit` | the CLI: `scan`, `watch`, `status`, `serve`, `tracerd`, `profile`, `diff`, `static`, `score`, `dataset`, `eval`, `honey`, `trace` |
| `internal/` | one package per stage (above), plus `honey` (planting and matching) and `eval` (Wilson intervals, ablations, the results table) |
| `internal/trace/bpf/tracer.bpf.c` | the eBPF programs |
| `rules/` | scoring rules, sensitive paths, static rules, Semgrep and YARA rules |
| `fixtures/` | harmless npm and PyPI packages that imitate malicious behaviour, published only to the lab registries, with the tier each must get |
| `lab/` | VM creation, images, sinkhole, run script, lab checks, services |
| `eval/splits/` | the frozen evaluation sets |
