#!/usr/bin/env bash
# Inside the lab VM: build lab images, create networks, start registry proxy + sinkhole (guide §16 step 4).
# Idempotent. Run from the repo root: sudo lab/up.sh
set -euo pipefail
cd "$(dirname "$0")"
P="podman"
S=/var/lib/stillsuit

$P build -q -t stillsuit/sinkhole -f images/sinkhole.Containerfile images
$P build -q -t stillsuit/devpi    -f images/devpi.Containerfile images
$P build -q -t stillsuit/sandbox-node:22     -f images/sandbox-node.Containerfile images
$P build -q -t stillsuit/sandbox-python:3.12 -f images/sandbox-python.Containerfile images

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

# sinkhole: sandnet only
$P container exists sinkhole || $P run -d --restart=always --name sinkhole \
  --network sandnet:ip=10.89.50.53 \
  -v "$PWD/sinkhole:/conf:ro,Z" -v $S/sinkhole:/logs:Z stillsuit/sinkhole

$P ps --format '{{.Names}}\t{{.Status}}\t{{.Networks}}'
