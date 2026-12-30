#!/usr/bin/env bash
# Inside the lab VM: build lab images, create networks, start registry proxy + sinkhole (guide §16 step 4).
# Idempotent. Run from the repo root: sudo lab/up.sh
set -euo pipefail
cd "$(dirname "$0")"
P="podman"
S=/var/lib/stillsuit

$P build -q -t stillsuit/sinkhole -f images/sinkhole.Containerfile sinkhole
$P build -q -t stillsuit/devpi    -f images/devpi.Containerfile images

# lab CA: made once, kept in the VM (never in the repo). The sandbox images trust it.
mkdir -p $S/ca
$P run --rm --entrypoint catchall -v $S/ca:/ca:Z stillsuit/sinkhole -init-ca -ca /ca
$P build -q --build-context labca=$S/ca -t stillsuit/sandbox-node:22     -f images/sandbox-node.Containerfile images
$P build -q --build-context labca=$S/ca -t stillsuit/sandbox-python:3.12 -f images/sandbox-python.Containerfile images

# recreate a container when its image was rebuilt
fresh() { $P container exists "$1" && [ "$($P inspect -f '{{.Image}}' "$1")" != "$($P image inspect -f '{{.Id}}' "$2")" ] && $P rm -f "$1" >/dev/null || true; }
fresh devpi stillsuit/devpi
fresh sinkhole stillsuit/sinkhole

$P network exists sandnet || $P network create --internal --disable-dns --subnet 10.89.50.0/24 sandnet   # no route out, no podman DNS
$P network exists uplink  || $P network create --subnet 10.89.60.0/24 uplink               # normal NAT

mkdir -p $S/sinkhole $S/verdaccio $S/devpi $S/runs
chown 10001:65533 $S/verdaccio            # verdaccio's uid in its image

# registry proxy pod: on BOTH networks, verdaccio :4873 + devpi :3141 share 10.89.50.10
if ! $P pod exists registry; then
  $P pod create --name registry --network sandnet:ip=10.89.50.10 --network uplink
fi
$P container exists verdaccio || $P run -d --restart=always --pod registry --name verdaccio \
  -v "$PWD/verdaccio:/verdaccio/conf:ro,Z" -v $S/verdaccio:/verdaccio/storage:Z \
  docker.io/verdaccio/verdaccio:6
$P container exists devpi || $P run -d --restart=always --pod registry --name devpi \
  -v $S/devpi:/data:Z stillsuit/devpi

# the VM host reaches the proxy on uplink. NOT via /etc/hosts: podman copies that file into every
# container, sandboxes included. stillsuit static/fetch read this file instead.
sed -i '/ registry\.lab$/d' /etc/hosts
$P inspect -f '{{(index .NetworkSettings.Networks "uplink").IPAddress}}' verdaccio > /var/lib/stillsuit/registry-host

# sinkhole: sandnet only. NET_ADMIN is for the nftables redirect in its own network namespace.
$P container exists sinkhole || $P run -d --restart=always --name sinkhole \
  --network sandnet:ip=10.89.50.53 --cap-add NET_ADMIN \
  -v "$PWD/sinkhole:/conf:ro,Z" -v $S/sinkhole:/logs:Z -v $S/ca:/ca:ro,Z stillsuit/sinkhole

# static-diff scanners (guide §22). They parse package files on the VM host but never run them; the VM
# is the boundary if a parser bug is ever exploited.
command -v yara >/dev/null || dnf install -y -q yara
command -v zip >/dev/null || dnf install -y -q zip   # lab/check.sh builds dataset-style encrypted zips
[ -x /opt/semgrep/bin/semgrep ] || { python3 -m venv /opt/semgrep && /opt/semgrep/bin/pip install -q semgrep; }
ln -sf /opt/semgrep/bin/semgrep /usr/local/bin/semgrep
# the comparison tool (guide §25.3): `stillsuit eval run` runs it on every item's tarball, offline,
# from Datadog's image (pinned in cmd/stillsuit/evalextra.go; pip can't build it on Python 3.15)
gd=$(sed -n 's/^var guarddogImage = "\(.*\)"$/\1/p' ../cmd/stillsuit/evalextra.go)
$P image exists "$gd" || $P pull -q "$gd" >/dev/null

$P ps --format '{{.Names}}\t{{.Status}}\t{{.Networks}}'
