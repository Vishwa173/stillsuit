#!/bin/sh
# Runs inside the sinkhole container (needs NET_ADMIN for its own network namespace only).
set -e
nft -f /etc/sinkhole/sinkhole.nft
dnsmasq -C /conf/dnsmasq.conf          # daemonises
exec catchall -listen :8000 -log /logs/http.jsonl -ca /ca
