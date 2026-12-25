#!/usr/bin/env bash
# Inside the lab VM: publish fixtures/ to the LOCAL registries only (guide §24.1).
# npm -> Verdaccio (@stillsuit-fixtures scope is never proxied); PyPI -> devpi index lab/fixtures.
# Publishing runs in throwaway containers on sandnet, so it can only ever reach the lab registries.
# Fixtures live in fixtures/<eco>/<name>/ or fixtures/<eco>/<name>/<version>/. Re-running replaces
# the same versions. Usage: sudo lab/publish-fixtures.sh
#   FIXTURES=DIR publishes DIR/npm and DIR/pypi instead; NPM_ONLY=1 skips PyPI (used by lab/check.sh).
set -euo pipefail
cd "$(dirname "$0")/.."
S=/var/lib/stillsuit
newpw() { [ -s "$1" ] || { head -c 24 /dev/urandom | base64 | tr -d '/+=' > "$1"; chmod 600 "$1"; }; }
newpw $S/publish.pw       # the 'lab' account on Verdaccio and devpi
newpw $S/devpi-root.pw    # devpi root: starts with an empty password, which the sandbox could use
RUN=(podman run --rm --network sandnet --dns 10.89.50.53 -e PW="$(cat $S/publish.pw)" -v "${FIXTURES:-$PWD/fixtures}:/fixtures:ro,Z")

echo "--- npm fixtures -> Verdaccio"
"${RUN[@]}" docker.io/library/node:22-alpine sh -euc '
R=http://registry.lab:4873
TOKEN=$(node -e "
  fetch(\"$R/-/user/org.couchdb.user:lab\", {method: \"PUT\", headers: {\"content-type\": \"application/json\",
    authorization: \"Basic \" + Buffer.from(\"lab:\" + process.env.PW).toString(\"base64\")},
        body: JSON.stringify({name: \"lab\", password: process.env.PW})})
    .then(r => r.json()).then(j => { if (!j.token) throw new Error(JSON.stringify(j)); console.log(j.token) })")
printf "registry=$R/\n//registry.lab:4873/:_authToken=%s\n" "$TOKEN" > /tmp/npmrc
for d in $(find /fixtures/npm -name package.json ! -path "*/node_modules/*" -exec dirname {} \; | sort); do
  cp -r "$d" /tmp/pkg && cd /tmp/pkg
  spec=$(node -p "const p=require(\"./package.json\"); p.name+\"@\"+p.version")
  npm unpublish --userconfig /tmp/npmrc --force "$spec" >/dev/null 2>&1 || true
  npm publish --userconfig /tmp/npmrc --ignore-scripts >/dev/null 2>&1 && echo "published $spec"
  cd / && rm -rf /tmp/pkg
done'

[ -n "${NPM_ONLY:-}" ] && exit 0
echo "--- PyPI fixtures -> devpi lab/fixtures"
"${RUN[@]}" -e ROOTPW="$(cat $S/devpi-root.pw)" -e PIP_INDEX_URL=http://registry.lab:3141/root/pypi/+simple/ -e PIP_TRUSTED_HOST=registry.lab \
  -e PIP_ROOT_USER_ACTION=ignore -e PIP_DISABLE_PIP_VERSION_CHECK=1 \
  docker.io/library/python:3.12-slim sh -euc '
pip install -q devpi-client build
devpi use http://registry.lab:3141 >/dev/null
if devpi login root --password "" >/dev/null 2>&1; then   # first run: lock root, create lab
  devpi user -m root password="$ROOTPW" >/dev/null
fi
devpi login root --password "$ROOTPW" >/dev/null
devpi user -c lab password="$PW" >/dev/null 2>&1 || true
devpi login lab --password "$PW" >/dev/null
devpi index -c fixtures bases=root/pypi volatile=True >/dev/null 2>&1 || true
devpi use lab/fixtures >/dev/null
for d in $(find /fixtures/pypi \( -name setup.py -o -name pyproject.toml \) -exec dirname {} \; | sort -u); do
  cp -r "$d" /tmp/pkg
  python -m build -q --sdist --outdir /tmp/dist /tmp/pkg >/dev/null 2>&1
  rm -rf /tmp/pkg
done
devpi upload /tmp/dist/* 2>&1 | grep -v "^ *$"'
