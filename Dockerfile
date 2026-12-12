# Hosted demo image (Issue #20).
#
# Three stages, each with one job:
#   deps  — the gateway's own locked dependencies, installed reproducibly.
#   pins  — the canonical Contract Builder and UIA checkouts at the exact SHAs
#           in docs/pins.json, plus the Contract Builder's own dependencies.
#           Their SHAs are baked in as labels so a running container can be
#           asked which revision pair it is actually demonstrating.
#   demo  — the gateway's source and the page; runs src/demoServer.ts.
#
# Serverful on purpose: one evaluation spawns a real `bun spec/build.ts`
# process and writes a ledger file, which a serverless runtime cannot offer.
#
# The pinned SHAs come from docs/pins.json; CI (.github/workflows/ci.yml,
# image job) proves they are the same pair the test suite runs against, and
# docker/build.sh in this repo forwards them from that file.

ARG BUN_VERSION=1.4.2
ARG CB_SHA
ARG UIA_SHA

# --------------------------------------------------------------------------
FROM oven/bun:${BUN_VERSION} AS deps
WORKDIR /app
COPY package.json bun.lock ./
# --frozen-lockfile: the image installs exactly what bun.lock names. A stale
# lockfile fails the build here rather than drifting at run time.
RUN bun install --frozen-lockfile

# --------------------------------------------------------------------------
FROM oven/bun:${BUN_VERSION} AS pins

# Every ARG is redeclared in the stage that uses it; a Dockerfile ARG is not
# inherited implicitly and an empty one would silently clone a default branch.
ARG CB_SHA
ARG UIA_SHA

# oven/bun is a slim Debian image without git; the pinned checkouts are fetched
# here and their install trees are carried into the runtime stage, so the
# deployment image itself needs neither git nor a package manager.
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends git ca-certificates; \
    rm -rf /var/lib/apt/lists/*

RUN set -eux; \
    for sha in "$CB_SHA" "$UIA_SHA"; do \
      case "$sha" in \
        ""|*[!0-9a-f]*) echo "CB_SHA/UIA_SHA must be 40-hex commit SHAs from docs/pins.json (got '$sha')" >&2; exit 1 ;; \
      esac; \
      [ "${#sha}" -eq 40 ] || { echo "pin '$sha' is not a full 40-character SHA" >&2; exit 1; }; \
    done

# Depth-1 fetch by SHA, then assert HEAD: a moved branch or a typo cannot
# produce an image that quietly demonstrates a different revision than the one
# the pins name.
WORKDIR /pins
RUN set -eux; \
    git init -q contract-builder; \
    cd contract-builder; \
    git remote add origin https://github.com/agent-federation/contract-builder.git; \
    git fetch -q --depth 1 origin "$CB_SHA"; \
    git checkout -q FETCH_HEAD; \
    test "$(git rev-parse HEAD)" = "$CB_SHA"; \
    test -f spec/build.ts
RUN set -eux; \
    git init -q uia; \
    cd uia; \
    git remote add origin https://github.com/agent-federation/uia.git; \
    git fetch -q --depth 1 origin "$UIA_SHA"; \
    git checkout -q FETCH_HEAD; \
    test "$(git rev-parse HEAD)" = "$UIA_SHA"; \
    test -f src/index.ts

# The engine is spawned as `bun spec/build.ts` with the pinned checkout as its
# cwd, so its own runtime dependencies must be installed there — it resolves
# them from its own node_modules, never from the gateway's.
WORKDIR /pins/contract-builder
RUN bun install --frozen-lockfile

# Build-time proof that the engine actually runs in this image: a real CLI
# invocation on the demo task-contract fixture must return a JSON build
# document. This is the failure the hosted demo would otherwise expose only at
# the first click of a scenario button.
#
# The flags are the ones src/adapters/cbAdapter.ts passes: --no-write (no
# artifacts), --allow-executable-profile (consent to run the pinned, reviewed
# profile modules — consent, not sandboxing) and the renderer module. The build
# document's exitCode is the fixture's own verdict, so the probe asserts the
# document shape rather than exit code 0 of the CLI.
COPY docker/probe-cb-output.ts /probe/probe-cb-output.ts
COPY fixtures/contracts/demo-analysis /probe/workspace
COPY fixtures/contracts/demo-analysis/invocation.yml /probe/workspace/invocation.yml
RUN set -eux; \
    bun spec/build.ts --spec /probe/workspace --json --no-write \
      --allow-executable-profile --renderer-module /probe/workspace/profile/renderer.ts \
      | bun /probe/probe-cb-output.ts; \
    rm -rf /probe; \
    echo "contract-builder engine runs at $CB_SHA"

# --------------------------------------------------------------------------
FROM oven/bun:${BUN_VERSION} AS demo

ARG CB_SHA
ARG UIA_SHA

LABEL org.opencontainers.image.title="trust-aware-agent-gateway hosted demo" \
      org.opencontainers.image.description="Web demo over evaluateDelegation: accepted / rejected / needs_review with source-labelled evidence and a hash-chained audit trail." \
      org.opencontainers.image.source="https://github.com/agent-federation/trust-aware-agent-gateway" \
      org.opencontainers.image.licenses="Apache-2.0" \
      io.agent-federation.pin.contract-builder="$CB_SHA" \
      io.agent-federation.pin.uia="$UIA_SHA" \
      io.agent-federation.demo.network-free="core demo: Wellknown fixture only, no live access"

ENV NODE_ENV=production \
    PORT=8080 \
    HOST=0.0.0.0 \
    GATEWAY_CB_ROOT=/pins/contract-builder \
    GATEWAY_UIA_ROOT=/pins/uia \
    GATEWAY_WELLKNOWN_LIVE=0 \
    # Issue #23: the demo image is the demo environment. An operator deploying
    # this image in production MUST override it (e.g. -e GATEWAY_ENVIRONMENT=production),
    # otherwise demo trust roots are accepted there.
    GATEWAY_ENVIRONMENT=demo \
    HOME=/home/bun \
    BUN_INSTALL_CACHE_DIR=/tmp/bun-cache

WORKDIR /app
COPY --from=deps --chown=bun:bun /app/node_modules ./node_modules
COPY --chown=bun:bun package.json bun.lock tsconfig.json biome.json ./
COPY --chown=bun:bun src ./src
COPY --chown=bun:bun scripts ./scripts
COPY --chown=bun:bun fixtures ./fixtures
COPY --chown=bun:bun docs ./docs
COPY --chown=bun:bun public ./public
COPY --chown=bun:bun .well-known ./.well-known

# Read-only canonical checkouts, owned by root: the demo may execute the
# engine but must never be able to modify the pinned dependencies.
COPY --from=pins /pins/contract-builder /pins/contract-builder
COPY --from=pins /pins/uia /pins/uia
RUN set -eux; \
    test -f "$GATEWAY_CB_ROOT/spec/build.ts"; \
    test -f "$GATEWAY_UIA_ROOT/src/index.ts"; \
    mkdir -p /app/data; \
    chown bun:bun /app/data

USER bun
EXPOSE 8080

# The demo writes one ledger file under /app/data; everything else it needs is
# read-only, so the container runs with a read-only root filesystem as long as
# /app/data and a tmp dir are mounted writable (see docker/run.sh).
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD bun -e 'const r = await fetch("http://127.0.0.1:" + (process.env.PORT || "8080") + "/healthz"); process.exit(r.ok ? 0 : 1)'

CMD ["bun", "src/demoServer.ts"]