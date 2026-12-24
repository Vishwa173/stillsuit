#!/usr/bin/env bash
# Print the lab VM's IPv4 address.
virsh -c qemu:///system domifaddr stillsuit-lab --source lease | awk '/ipv4/{sub(/\/.*/,"",$4); print $4; exit}'
