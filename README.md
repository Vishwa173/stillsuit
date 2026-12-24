# Stillsuit

Catches hijacked npm and PyPI releases by running each new version in a sandbox next to its previous versions, tracing it with eBPF, and diffing the behaviour.

Work in progress. Real malware samples are only ever handled inside the lab VM.

## Dev setup (laptop)

    make vmlinux   # once per kernel
    make           # bpf2go generate + build
    make test lint

## Lab VM (guide §16)

Real samples and live scans run only inside the KVM lab VM (`stillsuit-lab`, Fedora 45 Cloud, user `lab`, key `~/.ssh/stillsuit_lab`).

    make lab-vm      # create it (once)
    make lab-up      # sync repo into the VM, start networks, Verdaccio + devpi pod, DNS sinkhole
    make lab-check   # escape tests + npm/pip gate; must print ALL CHECKS PASSED
    make lab-ssh

Reset to the clean state (always after running a real sample):

    virsh -c qemu:///system snapshot-revert stillsuit-lab clean-base && virsh -c qemu:///system start stillsuit-lab

Files only go laptop -> VM (`make lab-sync`). Never copy samples or tarballs back out; reports only.
