#!/usr/bin/env bash
# Starts the VinylDNS quickstart (API + integration image: MariaDB, BIND, SQS)
# for the live smoke tests, and waits until the API answers.
#
# Used by the "Live smoke tests" CI job and usable locally. Needs Docker with
# the compose plugin, and a checkout of github.com/vinyldns/vinyldns.
#
# Usage: scripts/quickstart_up.sh <path to vinyldns checkout>
#
# The images are pinned by digest, so a moved upstream tag cannot change what
# CI tests against. Update both digests together when moving to a new
# VinylDNS release (and the vinyldns checkout in .github/workflows/smoke.yml).
set -euo pipefail

VINYLDNS_DIR=${1:?usage: scripts/quickstart_up.sh <path to vinyldns checkout>}
VERSION=0.20.2
# vinyldns/build:base-test-integration-latest as of 2026-12 (there is no 0.20.2 tag).
INTEGRATION_IMAGE=vinyldns/build@sha256:bf6d781d1c21f598adf636e7e972b6ae6aa25adb798e24971c6b794680093c65
# vinyldns/api:0.20.2. Newer API images fail against this integration image
# ("Unsupported Database: MariaDB 10.3").
API_IMAGE=vinyldns/api@sha256:37b8a930048ac44813282a770245f8d31138c65a11b20d6830a364d92f35ee9d
API_URL=${VINYLDNS_API_URL:-http://localhost:9000}

echo "::group::Prepare images"
# Without IPv6 in Docker (the default on CI runners), the integration image's
# nginx fails on `listen [::]:80`, so those lines are removed.
docker build --quiet -t "vinyldns/build:base-test-integration-${VERSION}" - <<EOF
FROM ${INTEGRATION_IMAGE}
RUN sed -i '/\[::\]/d' /etc/nginx/sites-available/default /etc/nginx/sites-enabled/nginx_proxy.conf
EOF
docker pull --quiet "${API_IMAGE}"
docker tag "${API_IMAGE}" "vinyldns/api:${VERSION}"
echo "::endgroup::"

echo "::group::Start containers"
cd "${VINYLDNS_DIR}/quickstart"
export VINYLDNS_IMAGE_VERSION=${VERSION} VINYLDNS_BASE_VERSION=latest
# The API image's JDK crashes reading cgroup v2 metrics on hosts such as GitHub's
# Ubuntu runners (NullPointerException in CgroupV2Subsystem, then every request
# fails with NoClassDefFoundError: VinylDNSMetrics). Turning off the JVM's
# container support avoids that code; the quickstart sets no memory limits.
OVERRIDE=$(mktemp --suffix=.yml)
trap 'rm -f "${OVERRIDE}"' EXIT
cat > "${OVERRIDE}" <<'YAML'
services:
  api:
    environment:
      JAVA_TOOL_OPTIONS: "-XX:-UseContainerSupport"
YAML
docker compose -f docker-compose.yml -f "${OVERRIDE}" --env-file .env up -d --no-build --pull never integration api
echo "::endgroup::"

# The API exits if it starts before MariaDB is ready, so restart it until it answers.
echo "Waiting for the VinylDNS API at ${API_URL} ..."
for _ in $(seq 1 60); do
    if [ "$(curl -s -o /dev/null -w '%{http_code}' -m 3 "${API_URL}/ping" || true)" = 200 ]; then
        echo "VinylDNS API is up."
        exit 0
    fi
    if [ "$(docker inspect -f '{{.State.Running}}' vinyldns-api 2>/dev/null)" != "true" ]; then
        docker start vinyldns-api >/dev/null
    fi
    sleep 5
done
echo "VinylDNS API did not start in time" >&2
docker logs --tail 50 vinyldns-api >&2 || true
exit 1
