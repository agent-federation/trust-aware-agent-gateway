#!/usr/bin/env bash
# Runs the hosted-demo image locally the way it is deployed: unprivileged, with
# a read-only root filesystem whose only writable surfaces are the audit
# ledger directory and a tmp dir.
#
# Usage: docker/run.sh [tag] [port]   (defaults: trust-aware-agent-gateway:demo, 8080)

set -euo pipefail

tag="${1:-trust-aware-agent-gateway:demo}"
port="${2:-8080}"

exec docker run --rm \
  --name trust-aware-agent-gateway-demo \
  --read-only \
  --tmpfs /tmp \
  --mount "type=volume,source=tagw-demo-data,target=/app/data" \
  -e PORT=8080 \
  -p "${port}:8080" \
  "$tag"