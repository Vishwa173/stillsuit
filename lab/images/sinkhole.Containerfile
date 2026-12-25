# Sinkhole (guide §10.1-10.2, §19.5): dnsmasq answers every name with this container's IP,
# nftables redirects every TCP port to the Go catch-all, which terminates TLS with the lab CA.
# Build context: lab/sinkhole
FROM docker.io/library/golang:1-alpine AS build
WORKDIR /src
COPY catchall/ .
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /catchall .

FROM docker.io/library/alpine:3
RUN apk add --no-cache dnsmasq nftables
COPY --from=build /catchall /usr/local/bin/catchall
COPY sinkhole.nft entrypoint.sh /etc/sinkhole/
ENTRYPOINT ["/bin/sh", "/etc/sinkhole/entrypoint.sh"]
