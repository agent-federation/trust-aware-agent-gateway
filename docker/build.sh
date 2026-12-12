#!/usr/bin/env bash
# Builds the hosted-demo image with the CB/UIA revisions from docs/pins.json.
#
# The pins live in one file and nowhere else: passing them by hand to
# `docker build` is how an image ends up demonstrating a different revision
# pair than the suite was tested against.
#
# Usage: docker/build.sh [tag]   (default tag: trust-aware-agent-gateway:demo)

set -euo pipefail

cd "$(dirname "$0")/.."

tag="${1:-trust-aware-agent-gateway:demo}"
pins="docs/pins.json"

bun_bin="$(bun -e "console.log((await Bun.file('${pins}').json()).bun)")"
cb_sha="$(bun -e "console.log((await Bun.file('${pins}').json())['contract-builder'].sha)")"
uia_sha="$(bun -e "console.log((await Bun.file('${pins}').json()).uia.sha)")"

for sha in "$cb_sha" "$uia_sha"; do
  if ! [[ "$sha" =~ ^[0-9a-f]{40}$ ]]; then
    echo "docs/pins.json must pin a full 40-hex commit SHA, got '$sha'" >&2
    exit 1
  fi
done

echo "Building $tag"
echo "  bun              $bun_bin"
echo "  contract-builder $cb_sha"
echo "  uia              $uia_sha"

exec docker build \
  --build-arg "BUN_VERSION=$bun_bin" \
  --build-arg "CB_SHA=$cb_sha" \
  --build-arg "UIA_SHA=$uia_sha" \
  --tag "$tag" \
  .