# Hosted demo: deployment notes (Issue #20)

How `https://gateway.zae.life` is deployed, so the next person can rebuild,
move or debug it without reverse-engineering a running container.

## Why serverful, not serverless

One evaluation is not a request/response function call:

- **a child process** — `src/adapters/cbAdapter.ts` spawns `bun spec/build.ts`
  in the pinned Contract Builder checkout for every evaluation;
- **a filesystem** — each run materialises a temp workspace (the task-contract
  fixture plus the proposed invocation), and the UIA library is loaded
  in-process from its pinned checkout;
- **an append-only ledger file** — `data/audit-demo.jsonl`, the hash chain the
  page verifies.

A serverless platform offers none of these. The demo also must not depend on
the network: the Wellknown observation is a fixture, and the server refuses to
start with `GATEWAY_WELLKNOWN_LIVE=1`.

## What runs where

```
browser ──HTTPS──▶ Caddy (TLS, HSTS) ──HTTP──▶ tagw-demo container :8080
                   gateway.zae.life            bun src/demoServer.ts
                                                ├─ /pins/contract-builder  (read-only, pinned)
                                                ├─ /pins/uia               (read-only, pinned)
                                                └─ /app/data (volume)      audit-demo.jsonl
```

- Image: built by `docker/build.sh`, which reads the CB/UIA SHAs from
  `docs/pins.json` and forwards them as build args. The image records both as
  labels (`io.agent-federation.pin.*`), so `docker inspect` answers which
  revisions it demonstrates.
- The build **proves the engine runs**: the pins stage invokes
  `bun spec/build.ts --json` on the demo fixture with the same flags the adapter
  uses, and fails the build if the output is not a build document.
- Container: unprivileged (`bun`, uid 1000), read-only root filesystem, `tmpfs`
  on `/tmp`, a named volume on `/app/data` (the only writable path), published
  **only** on the Docker network the proxy is on.

## Rebuild and redeploy

```bash
docker/build.sh trust-aware-agent-gateway:demo
docker rm -f tagw-demo
docker run -d --name tagw-demo \
  --restart unless-stopped \
  --read-only --tmpfs /tmp \
  --mount type=volume,source=tagw-demo-data,target=/app/data \
  --network caddy_default \
  -e PORT=8080 -e HOST=0.0.0.0 \
  -e GATEWAY_ENVIRONMENT=demo \
  -e GATEWAY_CB_ROOT=/pins/contract-builder \
  -e GATEWAY_UIA_ROOT=/pins/uia \
  -e GATEWAY_WELLKNOWN_LIVE=1 \
  -e GATEWAY_WELLKNOWN_LIVE_ACK=1 \
  trust-aware-agent-gateway:demo
```

`GATEWAY_WELLKNOWN_LIVE=1` (+ `_ACK=1`) opts the hosted demo into the live
Wellknown index panel. Omit both to keep the deployment fully network-free;
the three delegation scenarios never touch the network either way.
```

`docker/run.sh` does the same with a host port, for local inspection.

### The one fragile link

The container is **not** supervised by anything beyond Docker's
`--restart unless-stopped`, and the vhost names its address on `caddy_default`
(`172.18.0.5:8080`). Docker hands the same address back when a container with
`--restart` policy is restarted, so `docker restart tagw-demo`, a host reboot
and a Docker daemon restart all keep working. What breaks the pair is
**re-creating** the container (`docker rm` + `docker run`, a redeploy): it may
come back on a different address and the proxy then answers 502. After any
re-create, check `docker inspect tagw-demo -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}'`
and update the `reverse_proxy` line if it changed (rewrite the file through the
same inode, then `caddy reload`).

A compose file with a service name as the upstream would remove that step;
until one exists, this note is the procedure.

## Reverse proxy

Caddy (the `caddy-caddy-1` container on `caddy_default`) serves the vhost:

```
gateway.zae.life {
    encode zstd gzip
    reverse_proxy <demo container ip on caddy_default>:8080
    header { Strict-Transport-Security "max-age=31536000; includeSubDomains" }
    log { output file /var/log/caddy/gateway_access.log { ... } format json }
}
```

Two things that cost an hour the first time and are worth knowing:

1. **`host.docker.internal` did not reach the host's loopback-published ports
   from this Caddy container** (dial timeout, while a direct container-to-
   container request worked). Joining `caddy_default` fixes it properly.
2. **Caddy mounts its Caddyfile as a single file.** `sed -i` / `mv` replace the
   inode, and the container keeps reading the *old* inode: the file on the host
   changes, `caddy validate` on the host path passes, and Caddy still serves the
   previous config. Rewrite the file through the same inode
   (`cat new > /opt/caddy/Caddyfile`) and then `caddy reload`.

## Resource limits and the ledger contract

- **Concurrency:** at most `MAX_CONCURRENT_EVALUATIONS` (4) evaluations run at
  once. The slot covers the whole evaluation including cleanup, so the limit
  caps real child processes and temp workspaces, not a counter. Over the limit
  the server answers `429` with `Retry-After` and starts nothing.
- **Timeouts do not free slots.** The evaluation budget only stops the HTTP
  response from waiting. A timed-out evaluation keeps running and keeps its
  slot until it settles; only then is the slot released. Repeated timeouts
  therefore cannot exceed the limit — the `503` response reports `in_flight` so
  an operator can see the occupancy. This is deliberate: Bun/Node cannot
  preemptively cancel a running evaluation, and the honest bound is on
  evaluations that are actually alive, not on requests that are.
- **No internals in responses.** Clients get fixed error categories; exception
  messages (which can carry absolute paths) go to the container log. The audit
  view names the ledger logically.
- **Persistence:** the server appends a decision to the ledger itself, after
  the evaluation succeeded and the response was proven returnable, immediately
  before sending it. The evaluator never receives a ledger path. A timed-out
  or failed request writes nothing, and a late completion cannot write
  anything; a refused `429` never evaluates. A ledger write failure answers
  `503 persistence_failed` instead of returning a decision that is not in the
  ledger.
- This applies to every completed decision, including a `needs_review` caused
  by an unknown registry reference (`resolutionErrors` are recorded on the
  record).

## Health and checks

```bash
curl -fsS https://gateway.zae.life/healthz
curl -fsS https://gateway.zae.life/api/audit | head -c 200     # "chain":"VERIFIED"
docker logs --tail 50 tagw-demo
```

The CI job `image` (`.github/workflows/ci.yml`) builds this Dockerfile, asserts
the pin labels, runs the container read-only and drives all three scenarios
through HTTP — the deployment path is tested on every pull request, not only
when someone deploys.

## Ledger lifecycle

The volume `tagw-demo-data` holds every decision ever made by the deployed
demo, and the chain covers all of them. It is **not** rotated automatically: a
deliberate property, since the page's point is that history is append-only.
To start a fresh chain, stop the container and remove the volume
(`docker volume rm tagw-demo-data`) — the page then reads an empty ledger and
reports `chain VERIFIED` over zero records.