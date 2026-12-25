# Sandbox for npm packages (guide §19.2). Runs as dev (uid 1000), read-only rootfs at run time.
# Looks like an ordinary dev machine: git, curl, python3 and a C++ toolchain for node-gyp.
FROM docker.io/library/node:22-bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git python3 make g++ \
 && rm -rf /var/lib/apt/lists/* \
 && groupmod -n dev node && usermod -l dev -d /home/dev -m node
COPY sandbox/npmrc sandbox/analyze-npm /opt/lab/
# lab CA (TLS interception, §10.2). Build with: --build-context labca=/var/lib/stillsuit/ca (ca.pem only is copied)
COPY --from=labca ca.pem /usr/local/share/ca-certificates/stillsuit-lab.crt
RUN update-ca-certificates >/dev/null
ENV NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/stillsuit-lab.crt
WORKDIR /work
USER 1000:1000
CMD ["sleep", "infinity"]
