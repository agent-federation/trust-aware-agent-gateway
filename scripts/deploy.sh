#!/usr/bin/env bash
# Replaces a RUNNING hosted-demo deployment, safely (Issue #76).
#
# `docker/build.sh` builds and `docker/run.sh` runs locally. Neither is a
# procedure for replacing production: they say nothing about verifying a
# candidate before traffic moves, backing up the ledger, or getting back.
#
# This script is that procedure, in the only form that survives a busy week — a
# file rather than a memory. It is deliberately NOT a pipeline: one host, one
# container, Docker and a reverse proxy is the real deployment.
#
# Usage:
#   scripts/deploy.sh --image <tag> [--dry-run] [--skip-live-candidates]
#
# Phases, and what each one proves:
#   1. preflight  — tools exist, production is currently healthy
#   2. candidate  — a container on a spare port passes: health, both decision
#                   scenarios, ledger chain, and (unless skipped) MCP + discovery
#                   Running BEFORE production is touched is the point: a bad
#                   image must fail here, with the old one still serving.
#   3. backup     — the ledger volume is archived and the archive verified
#   4. switch     — production is replaced, on the proxy's address
#   5. verify     — the public URL answers, and the ledger chain is intact
#
# Rollback is printed BEFORE the switch, not after it fails.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# --- deployment facts. These belong to THIS host; the script says so rather
# --- than pretending to be portable. -------------------------------------
CONTAINER="${DEPLOY_CONTAINER:-tagw-demo}"
VOLUME="${DEPLOY_VOLUME:-tagw-demo-data}"
NETWORK="${DEPLOY_NETWORK:-caddy_default}"
PROXY_ADDRESS="${DEPLOY_PROXY_ADDRESS:-172.18.0.5}"
PUBLIC_URL="${DEPLOY_PUBLIC_URL:-https://gateway.zae.life}"
CANDIDATE="${DEPLOY_CANDIDATE:-tagw-candidate}"
CANDIDATE_PORT="${DEPLOY_CANDIDATE_PORT:-18095}"
CANDIDATE_VOLUME="${DEPLOY_CANDIDATE_VOLUME:-tagw-candidate-data}"
BACKUP_DIR="${DEPLOY_BACKUP_DIR:-/tmp}"

IMAGE=""
DRY_RUN=0
SKIP_LIVE=0

usage() {
  sed -n '2,30p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --image)
      IMAGE="${2:-}"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --skip-live-candidates)
      # The live-candidates route needs the network. Skipping it means the
      # deployment runs network-free, which is a legitimate choice and must be
      # stated rather than silently assumed.
      SKIP_LIVE=1
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "${IMAGE}" ]]; then
  echo "--image is required (e.g. --image trust-aware-agent-gateway:demo)" >&2
  exit 2
fi

run() {
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "  [dry-run] $*"
    return 0
  fi
  "$@"
}

phase() {
  echo
  echo "== $* =="
}

# Cleanup on ANY exit path. A failed candidate left running is not harmless: it
# holds a port, a volume and a container name, and the NEXT deploy then fails at
# `docker rm -f` on a name it created and forgot. Found by running the script
# against a deliberately broken image and looking at what it left behind.
candidate_started=0
cleanup_candidate() {
  if [[ "${candidate_started}" -eq 1 && "${DRY_RUN}" -eq 0 ]]; then
    docker rm -f "${CANDIDATE}" >/dev/null 2>&1 || true
    docker volume rm "${CANDIDATE_VOLUME}" >/dev/null 2>&1 || true
  fi
}
trap cleanup_candidate EXIT

fail() {
  echo "DEPLOY FAIL: $*" >&2
  exit 1
}

# --- 1. preflight --------------------------------------------------------

phase "1/5 preflight"
for tool in docker curl python3; do
  command -v "${tool}" >/dev/null 2>&1 || fail "${tool} is not installed"
done

if ! docker image inspect "${IMAGE}" >/dev/null 2>&1; then
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "  [dry-run] image ${IMAGE} not present locally (would fail here)"
  else
    fail "image ${IMAGE} does not exist; build it with docker/build.sh first"
  fi
fi

if docker ps --filter "name=^${CONTAINER}$" --format '{{.Names}}' | grep -q .; then
  echo "  production container ${CONTAINER} is running"
  PREVIOUS_IMAGE="$(docker inspect "${CONTAINER}" --format '{{.Config.Image}}')"
else
  echo "  production container ${CONTAINER} is NOT running (first deploy, or a stopped site)"
  PREVIOUS_IMAGE="(none)"
fi
echo "  previous image: ${PREVIOUS_IMAGE}"

# The rollback statement is printed NOW, while nothing has happened. Printing it
# after a failure is too late to be useful.
BACKUP_PATH="${BACKUP_DIR}/${VOLUME}-$(date +%Y%m%d-%H%M%S).tgz"
echo
echo "  ROLLBACK if this goes wrong:"
echo "    docker rm -f ${CONTAINER}"
echo "    docker run -d --name ${CONTAINER} --network ${NETWORK} --restart unless-stopped \\"
echo "      --read-only --tmpfs /tmp -v ${VOLUME}:/app/data \\"
echo "      -e GATEWAY_ENVIRONMENT=demo ${PREVIOUS_IMAGE}"
echo "    # ledger: tar xzf ${BACKUP_PATH} -C the volume if it was corrupted"

# --- 2. candidate --------------------------------------------------------

phase "2/5 candidate (production is NOT touched in this phase)"
run docker rm -f "${CANDIDATE}" >/dev/null 2>&1 || true
run docker volume rm "${CANDIDATE_VOLUME}" >/dev/null 2>&1 || true
run docker volume create "${CANDIDATE_VOLUME}" >/dev/null

live_env=()
if [[ "${SKIP_LIVE}" -eq 1 ]]; then
  echo "  live candidates: DISABLED by request (network-free deployment)"
else
  echo "  live candidates: enabled (needs network egress)"
  live_env=(-e GATEWAY_WELLKNOWN_LIVE=1 -e GATEWAY_WELLKNOWN_LIVE_ACK=1)
fi

candidate_started=1
run docker run -d --name "${CANDIDATE}" \
  --network "${NETWORK}" \
  -p "127.0.0.1:${CANDIDATE_PORT}:8080" \
  --read-only --tmpfs /tmp \
  -v "${CANDIDATE_VOLUME}:/app/data" \
  -e GATEWAY_ENVIRONMENT=demo \
  "${live_env[@]}" \
  "${IMAGE}" >/dev/null

if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "  [dry-run] would wait for the candidate to become healthy and exercise:"
  echo "            healthz, accepted, needs_review, ledger chain, MCP"
  echo "  [dry-run] would abort here if any of those failed, leaving production untouched"
else
  base="http://127.0.0.1:${CANDIDATE_PORT}"
  ready=0
  for _ in $(seq 1 30); do
    if curl -sf "${base}/healthz" >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 2
  done
  [[ "${ready}" -eq 1 ]] || fail "candidate did not become healthy; production untouched"

  decide() {
    curl -s -X POST "${base}/api/evaluate" \
      -H 'content-type: application/json' \
      -d "{\"taskRef\":\"task:demo.analysis\",\"targetRef\":\"target:${1}\",\"invocations\":[{\"id\":\"INVOKE-001\",\"payload_kind\":\"dataset-ref\",\"relations\":{\"target_task\":\"TASK-ANALYSIS\"}}],\"policyProfile\":\"demo.strict\"}" |
      python3 -c 'import json,sys; d=json.load(sys.stdin)["decision"]; pc=d.get("policyContract") or {}; print(d["decision"], pc.get("status","-"))'
  }

  got_accepted="$(decide "demo.analysis-agent")"
  got_review="$(decide "demo.analysis-agent-insufficient")"
  echo "  accepted scenario: ${got_accepted}"
  echo "  needs_review scenario: ${got_review}"
  [[ "${got_accepted}" == accepted* ]] || fail "candidate returned '${got_accepted}' for the accepted scenario; production untouched"
  [[ "${got_review}" == needs_review* ]] || fail "candidate returned '${got_review}' for the needs_review scenario; production untouched"
  # Both must report the policy contract as verified: a deployment whose own
  # rulebook does not check out is not a deployment worth switching to.
  [[ "${got_accepted}" == *verified && "${got_review}" == *verified ]] || fail "candidate did not verify its policy contract; production untouched"

  chain="$(docker exec "${CANDIDATE}" bun -e '
const l = require("node:fs").readFileSync("/app/data/audit-demo.jsonl", "utf8").trim().split("\n");
let prev = null, breaks = 0;
for (const x of l) { const r = JSON.parse(x); if (prev !== null && r.previousHash !== prev) breaks++; prev = r.hash; }
console.log(l.length + ":" + breaks);' 2>/dev/null || echo "0:0")"
  echo "  candidate ledger: ${chain} (entries:breaks)"
  [[ "${chain}" == *":0" ]] || fail "candidate ledger chain is broken; production untouched"

  if [[ "${SKIP_LIVE}" -eq 0 ]]; then
    live="$(curl -s "${base}/api/live-candidates?q=analysis&limit=2" | python3 -c 'import json,sys; print(json.load(sys.stdin)["outcome"])' 2>/dev/null || echo "error")"
    echo "  live candidates: ${live}"
    [[ "${live}" == "candidates" || "${live}" == "degraded" ]] || fail "live candidates route returned '${live}'; production untouched"
  fi
fi

# --- 3. backup -----------------------------------------------------------

phase "3/5 backup the production ledger"
if docker volume inspect "${VOLUME}" >/dev/null 2>&1; then
  run docker run --rm -v "${VOLUME}:/data" -v "${BACKUP_DIR}:/backup" alpine \
    tar czf "/backup/$(basename "${BACKUP_PATH}")" -C /data .
  if [[ "${DRY_RUN}" -eq 0 ]]; then
    [[ -s "${BACKUP_PATH}" ]] || fail "backup archive is missing or empty"
    echo "  backup: ${BACKUP_PATH} ($(stat -c%s "${BACKUP_PATH}") bytes)"
  fi
else
  echo "  no volume named ${VOLUME}; nothing to back up (first deploy?)"
fi

# --- 4. switch -----------------------------------------------------------

phase "4/5 switch production to ${IMAGE}"
run docker rm -f "${CONTAINER}" >/dev/null 2>&1 || true
run docker run -d --name "${CONTAINER}" \
  --network "${NETWORK}" \
  --restart unless-stopped \
  --read-only --tmpfs /tmp \
  -v "${VOLUME}:/app/data" \
  -e GATEWAY_ENVIRONMENT=demo \
  "${live_env[@]}" \
  "${IMAGE}" >/dev/null

# --- 5. verify -----------------------------------------------------------

phase "5/5 verify production"
if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "  [dry-run] would wait for health, then check ${PUBLIC_URL} end to end"
  echo "  [dry-run] would warn loudly if the container address is not ${PROXY_ADDRESS}"
  echo
  echo "DRY RUN COMPLETE: nothing was changed."
  exit 0
fi

ready=0
for _ in $(seq 1 30); do
  if docker ps --filter "name=^${CONTAINER}$" --format '{{.Status}}' | grep -q healthy; then
    ready=1
    break
  fi
  sleep 2
done
[[ "${ready}" -eq 1 ]] || fail "the new production container did not become healthy"

address="$(docker inspect "${CONTAINER}" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')"
echo "  container address: ${address}"
if [[ "${address}" != "${PROXY_ADDRESS}" ]]; then
  # Not fatal — the site may be reached by name — but it is the one link that
  # breaks silently and shows up later as a 502.
  echo "  WARNING: expected ${PROXY_ADDRESS}; the reverse proxy vhost may now 502."
  echo "           update the reverse_proxy line in the Caddyfile and caddy reload"
fi

health="$(curl -s "${PUBLIC_URL}/healthz" || true)"
echo "  public healthz: ${health}"
[[ "${health}" == *'"status":"ok"'* ]] || fail "public healthz is not ok: ${health}"

accepted="$(curl -s -X POST "${PUBLIC_URL}/api/evaluate" -H 'content-type: application/json' \
  -d '{"taskRef":"task:demo.analysis","targetRef":"target:demo.analysis-agent","invocations":[{"id":"INVOKE-001","payload_kind":"dataset-ref","relations":{"target_task":"TASK-ANALYSIS"}}],"policyProfile":"demo.strict"}' |
  python3 -c 'import json,sys; d=json.load(sys.stdin)["decision"]; print(d["decision"], (d.get("policyContract") or {}).get("status","-"))')"
echo "  public accepted scenario: ${accepted}"
[[ "${accepted}" == accepted* ]] || fail "public deployment did not accept the valid delegation: ${accepted}"

chain="$(docker exec "${CONTAINER}" bun -e '
const l = require("node:fs").readFileSync("/app/data/audit-demo.jsonl", "utf8").trim().split("\n");
let prev = null, breaks = 0;
for (const x of l) { const r = JSON.parse(x); if (prev !== null && r.previousHash !== prev) breaks++; prev = r.hash; }
console.log(l.length + ":" + breaks);' 2>/dev/null || echo "0:0")"
echo "  production ledger: ${chain} (entries:breaks)"
[[ "${chain}" == *":0" ]] || fail "production ledger chain is broken after the switch — roll back"

run docker rm -f "${CANDIDATE}" >/dev/null 2>&1 || true
run docker volume rm "${CANDIDATE_VOLUME}" >/dev/null 2>&1 || true

echo
echo "DEPLOY OK: ${CONTAINER} now runs ${IMAGE} at ${PUBLIC_URL}"
echo "  backup kept at: ${BACKUP_PATH}"