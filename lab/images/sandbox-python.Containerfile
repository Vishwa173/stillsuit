# Sandbox for PyPI packages (guide §19.2). Runs as dev (uid 1000), read-only rootfs at run time.
# gcc + headers so sdists with C extensions can build, like on a real dev machine.
FROM docker.io/library/python:3.12-slim-bookworm
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git gcc libc6-dev \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -u 1000 -m -s /bin/bash dev
COPY sandbox/pip.conf sandbox/analyze-pypi sandbox/pymods.py /opt/lab/
WORKDIR /work
USER 1000:1000
CMD ["sleep", "infinity"]
