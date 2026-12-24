# Sinkhole container. DNS only for now (dnsmasq). The Go HTTP/TLS catch-all
# (guide §19.5) gets added to this image in build week 1/3.
FROM docker.io/library/alpine:3
RUN apk add --no-cache dnsmasq
ENTRYPOINT ["dnsmasq", "-k", "-C", "/conf/dnsmasq.conf"]
