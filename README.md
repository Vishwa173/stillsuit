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

> **Not filled in yet.** The evaluation is running. This table is filled in once, from the test
> split, after the rules are frozen (`stillsuit eval score -split test -final`).

Evaluation sets (frozen before tuning, see [eval/splits](eval/splits)): **H** = 276 real hijacked
versions in 35 campaigns, each with its benign predecessor as the baseline; **N** = 200 new
malicious packages with no history; **B** = 1,169 benign updates of popular packages. Flagged
means *suspicious* or worse. Brackets are Wilson 95 % intervals.

| Configuration | Recall H (versions) | Recall H (campaigns) | Recall N | FPR B (≥ suspicious) | FPR B (malicious) |
|---|---|---|---|---|---|
| Stillsuit (full) | | | | | |
| Static only | | | | | |
| Dynamic only | | | | | |
| No history diff | | | | | |
| No honeytokens | | | | | |
| No CI-environment runs | | | | | |
| [GuardDog](https://github.com/DataDog/guarddog) 3.2.0, same tarballs | | | | | |

The ablations each remove one idea and re-score the stored runs, so the table shows what each idea
is worth. GuardDog is scored by its own risk label at the same threshold. Caveat: most of the
Datadog dataset was *found* by GuardDog, so the comparison favours it.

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
  function that only real application code calls is not exercised.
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
