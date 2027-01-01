# Stillsuit

**Stillsuit catches hijacked npm and PyPI releases by running each new version in a sandbox next to
its previous versions, tracing both at the kernel level with eBPF, and flagging behaviour the
package never showed before.**

<!-- Day 14: behaviour-diff screenshot from the dashboard goes here. -->

## Why

The supply-chain attacks of 2025–26 mostly didn't publish fake packages. They published poisoned
updates of trusted ones. The [Shai-Hulud worm](https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem)
stole npm tokens from developers' machines and used them to republish infected versions of
hundreds of real packages. In the [TanStack compromise (CVE-2026-45321)](https://nvd.nist.gov/vuln/detail/CVE-2026-45321),
a poisoned GitHub Actions cache let the project's *own* release workflow publish 84 malicious
versions with **valid SLSA provenance** ([write-up](https://snyk.io/blog/tanstack-npm-packages-compromised)).
Signatures and provenance show where a release came from, not what it does. Stillsuit looks at
what it does.

The key idea: installs are noisy (compilers, downloads, telemetry), but the noise is the same from
one version to the next. Compare a release with **its own previous versions** and the noise cancels
out, leaving changes like "the postinstall script now reads `~/.npmrc` and talks to a new host".

## Results

Scored **once**, on the held-out test split, with rules frozen after tuning on the dev split
(rules sha `942c300bb1a6`). Evaluation sets (frozen before tuning, see [eval/splits](eval/splits)):
**H** = real hijacked versions, each with its benign predecessor as the baseline (test: 193
versions in 21 campaigns); **N** = new malicious packages with no history (test: 140); **B** =
benign updates of popular packages (test: 818). Flagged means *suspicious* or worse. Brackets are
Wilson 95 % intervals; for H versions the second bracket resamples whole campaigns (versions of one
campaign share a payload, so they aren't independent). The 30 test items that couldn't be scanned
stay in every row, as the pipeline would report them (*review*).

| Configuration | Recall H (versions) | H campaigns caught | Recall N | FPR B (≥ suspicious) | FPR B (malicious) |
|---|---|---|---|---|---|
| **Stillsuit (full)** | **59.1 %** [52.0–65.8], campaigns [33.2–82.4] | 13/21 | 35.7 % [28.3–43.9] | **0.2 %** [0.1–0.9] (2/818) | 0.0 % [0.0–0.5] |
| Static only | 49.7 % [42.8–56.7] | 10/21 | 33.6 % [26.3–41.7] | 0.2 % [0.1–0.9] | 0.0 % |
| Dynamic only | 10.9 % [7.2–16.1] | 2/21 | 5.0 % [2.4–10.0] | 0.0 % [0.0–0.5] | 0.0 % |
| No history diff | 46.1 % [39.2–53.2] | 12/21 | 35.7 % [28.3–43.9] | **4.0 %** [2.9–5.6] | 0.0 % |
| No honeytokens | 59.1 % [52.0–65.8] | 13/21 | 34.3 % [26.9–42.5] | 0.2 % [0.1–0.9] | 0.0 % |
| No CI-environment runs | 56.0 % [48.9–62.8] | 12/21 | 35.7 % [28.3–43.9] | 0.2 % [0.1–0.9] | 0.0 % |
| [GuardDog](https://github.com/DataDog/guarddog) 3.2.0, same tarballs | **79.3 %** [73.0–84.4], campaigns [57.9–93.0] | 15/21 | 61.4 % [53.2–69.1] | **7.3 %** [5.7–9.3] (60/817) | 5.1 % [3.8–6.9] |

**Inert samples** (the guide's term: samples that can't act any more) are defined without looking
at verdicts: the new version failed to install in every sandbox run, almost always because a
dependency has been removed from the registry. 52 of 193 H and 40 of 140 N test items are inert.
Excluding them: Stillsuit H 51.8 % [43.6–59.9], N 39.0 %; static only H 46.1 %; GuardDog H 73.0 %,
N 72.0 %. Stillsuit catches inert samples at a *higher* rate than live ones, because static
analysis carries them.

What the table says:

- **Against GuardDog:** GuardDog catches more (79 % vs 59 % of hijacked versions, 61 % vs 36 % of
  new packages) but flags **7.3 %** of benign updates as suspicious or worse, against Stillsuit's
  **0.2 %**. At a few thousand updates a day that is hundreds of alerts against a handful. Caveat:
  most of the Datadog dataset was *found* by GuardDog, so the comparison favours it. The two
  disagree on 153 test items; they are complementary.
- **History is mostly a precision mechanism:** without the baseline diff, recall drops 13 points
  but false positives rise from 2 to 33 of 818 benign updates (0.2 % → 4.0 %).
- **Static diffing carries most of the recall;** the sandbox alone catches little (10.9 %), but adds
  18 hijacked versions static analysis misses. CI-mode runs add 6. Honeytokens changed no H
  verdict (on the dev split, no hijacked sample touched a planted secret at all).
- **Three campaigns cause most misses** (55 of the 79 missed versions), each for a different
  reason: the chalk/debug compromise (Sept 2025) is a browser-only crypto-stealer, so nothing runs
  under Node and its obfuscated code alone scores *review*; the gluestack / react-native-aria RAT
  (June 2025) never ran: installing or importing the package failed (checked on one version); the @mastra compromise (June 2026)
  hid its payload in a newly added look-alike dependency (`easy-day-js`) that did nothing visible
  in the sandbox (it failed to install in half the runs), and no rule checks a new dependency's name against popular packages.
- **Dev vs test:** dev recall was 78.3 %, test 59.1 %: the campaign-resampled interval on dev
  ([46.6–92.8] with 14 campaigns) already said the dev number was that uncertain. The one tuned
  parameter (suspicious threshold 8 → 7) held up: on test it adds 19 hijacked versions and 35 new
  packages (at 8: 49.2 % and 10.7 %) for the 2 false positives above, both minified JavaScript
  bundles in new releases (`@anthropic-ai/claude-agent-sdk`, `mlflow`).
- **Live:** 24 hours unattended on the real npm and PyPI feeds (3,000 + 1,000 most-downloaded
  packages): 302 new releases scanned, 0 suspicious, 0 dropped events, no restarts. Of the 6
  *review* verdicts, 5 were benign noise and 1 was a Stillsuit bug (baselines reused across tracer
  versions), since fixed.

The evaluation ran with the tracepoint-only tracer (before the BPF LSM hook), and ignores registry
metadata (publisher, provenance), because removed malicious versions have none. Full numbers, dev
split and ablations: `stillsuit eval score -split test -final`.

## How it works

```mermaid
flowchart LR
  feeds[npm + PyPI feeds] --> triage --> queue[(queue)] --> fetch[fetch new + previous]
  fetch --> static[static diff<br/>regex, Semgrep, YARA]
  fetch --> sandbox[sandbox runs<br/>2 x dev + 2 x CI per version]
  sandbox --> ebpf[eBPF tracer] --> diff[behaviour diff]
  sandbox --> sink[sinkhole + honeytokens] --> diff
  static --> score[rules] --> verdict[verdict + report]
  diff --> score
```

1. **Watch** the npm changes feed and PyPI's RSS for new releases of the top ~3,000 npm and ~1,000
   PyPI packages; triage by downloads and risk signals (publisher changed, provenance lost,
   install script added, worm-like bursts).
2. **Fetch** the new version and the previous one, and **diff them statically**: install scripts,
   dependencies, added or changed files, obfuscation, and Semgrep/YARA rules.
3. **Run both versions** in a hardened container on a network with no way out, twice as a developer
   machine and twice as a CI runner: install, import, run the binaries. Every DNS lookup and every
   HTTP and HTTPS request goes to a sinkhole that answers and logs it. Each run's home directory is
   planted with fake credentials (**honeytokens**); seeing one leave is proof of theft.
4. **Trace** every `exec`, file open and `connect` with eBPF, filtered in the kernel to the
   sandbox's cgroup. A BPF LSM `file_open` hook records the file the kernel really opened, so a
   package can't hide a read by swapping the path mid-syscall.
5. **Diff** the new version's behaviour against the old one's, per environment, and score the
   result with [rules](rules/rules.yaml) into **clean / review / suspicious / malicious**, with a
   report that explains every point.

More in [ARCHITECTURE.md](ARCHITECTURE.md).

## Safety design

Stillsuit runs real malware, so it is built to assume every package is hostile:

- **Everything happens in a KVM lab VM** that holds no real credentials, can't reach the laptop or
  the home network, and is reverted to a clean snapshot after real samples.
- **Each run is a hardened container:** non-root, all capabilities dropped, read-only root,
  `no-new-privileges`, pid/memory/CPU limits, timeouts.
- **The sandbox network has no route out.** The only reachable hosts are the package registry
  proxy and a sinkhole that resolves every name to itself and accepts every port (TLS intercepted
  with a lab CA).
- **Evaluation samples stay encrypted** until the job that scans them, and the decrypted copy is
  deleted afterwards. No AI agent ever reads sample files.
- `make lab-check` proves these properties instead of assuming them.

The full threat model of Stillsuit itself is in [THREAT_MODEL.md](THREAT_MODEL.md).

## Limitations

Stated plainly, because a detector is only trustworthy if you know what it misses:

- **Targeted and conditional payloads.** Code that waits for a date, checks for a specific victim,
  or detects the sandbox stays quiet. The sandbox has tells (`STILLSUIT_LAB`, `/opt/lab`).
- **Inert samples.** Many real samples call infrastructure that no longer exists, or need
  conditions the sandbox doesn't have; results are reported with and without them.
- **Runtime-only behaviour.** Stillsuit installs, imports and runs the binaries; a payload deep in a
  function that only real application code calls is not exercised (xrpl's key stealer ran only when
  a wallet was created). Browser-only payloads (the chalk/debug stealer) never run under Node.
- **Payloads in new dependencies.** A release that only adds a malicious dependency is judged on the
  dependency's behaviour at install; if that dependency is gone or fails to install, only "a
  dependency was added" remains, and there is no look-alike-name check yet.
- **Detached payloads.** A postinstall that forks a background child and exits ends the run before
  the child acts.
- **Evasion of the tracer.** File opens are TOCTOU-safe (BPF LSM); exec arguments and connect
  addresses are still read at syscall entry. A flood of events that overflows the ring buffer
  can't produce "clean": dropped events force at least "review".
- **Attribution.** The sinkhole sees the container, not the process, so "read a secret, then send"
  is judged per run.
- **Slow creep.** Each release is compared with the previous one; behaviour added a little per
  release over many releases isn't caught by the diff alone.
- **Coverage.** npm and PyPI only; only watch-listed packages are scanned live; PyPI doesn't expose
  who uploaded a release, so publisher-change signals are npm-only. The evaluation ignores
  registry metadata, because removed malicious versions have none.

## Running it

Requirements on the host: Linux with KVM and libvirt, Go 1.27+, clang, bpftool. The lab VM's
kernel needs BTF and `bpf` in `/sys/kernel/security/lsm` (Fedora's default).

```sh
make vmlinux && make && make test lint   # build and test on the host

make lab-vm       # create the lab VM (Fedora Cloud, cloud-init), once
make lab-up       # sync the code in; start the registries, sinkhole and tracer
make lab-check    # prove isolation and the whole pipeline: must print ALL CHECKS PASSED
make lab-fixtures # every harmless fixture gets its expected tier

make lab-watch    # watch live feeds (systemd service in the VM); make lab-status to follow
make lab-serve    # dashboard through an SSH tunnel at http://localhost:8080
```

One release by hand, inside the VM: `stillsuit scan npm:<name>@<version>` (or `pypi:<name>==<version>`).
After running real samples, revert the VM:
`virsh -c qemu:///system snapshot-revert stillsuit-lab clean-base`.

Evaluation: `stillsuit dataset build` (metadata only), `make lab-eval` (scans every item in the VM,
overnight), `stillsuit eval status` / `stillsuit eval score`.

## Responsible use

Stillsuit is a research tool for finding malicious packages and reporting them.

- Run real samples only inside an isolated lab VM like the one above, never on a machine with real
  credentials.
- The test fixtures imitate malware harmlessly and are published **only** to the lab's own
  registries. Never publish them, or anything like them, to a public registry.
- Don't redistribute samples; link to the [Datadog malicious-packages dataset](https://github.com/DataDog/malicious-software-packages-dataset)
  instead. Never use a credential found in a sample, and never interact with attacker
  infrastructure.
- Report live finds privately through the registries (npm's "Report malware", PyPI's "Report
  project as malware") and to the maintainer if their account looks hijacked, before talking
  about them publicly.
