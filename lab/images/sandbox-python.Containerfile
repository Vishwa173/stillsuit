# Sandbox for PyPI packages (guide §19.2). Runs as dev (uid 1000), read-only rootfs at run time.
# gcc + headers so sdists with C extensions can build, like on a real dev machine.
FROM docker.io/library/python:3.12-slim-bookworm
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git gcc libc6-dev \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -u 1000 -m -s /bin/bash dev \
 && python -m compileall -q -j 0 /usr/local/lib/python3.12 || true
# ^ the slim image ships without stdlib .pyc files; a real install has them. Without them every
#   import tries (and, on the read-only rootfs, fails) to write __pycache__, which is noise.
COPY sandbox/pip.conf sandbox/analyze-pypi sandbox/pymods.py /opt/lab/
# lab CA (TLS interception, §10.2). Build with: --build-context labca=/var/lib/stillsuit/ca (ca.pem only is copied)
COPY --from=labca ca.pem /usr/local/share/ca-certificates/stillsuit-lab.crt
RUN update-ca-certificates >/dev/null
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
WORKDIR /work
USER 1000:1000
CMD ["sleep", "infinity"]
