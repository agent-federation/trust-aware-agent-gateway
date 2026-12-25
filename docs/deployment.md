# Hosted demo: production deployment notes (Issue #20)

How the production `https://gateway.zae.life` deployment is built, promoted
and rolled back, so the next person can rebuild, move or debug it without
reverse-engineering a running container.

## Environment and promotion

`gateway.zae.life` is the **production** environment for the hosted demo. It is
not a staging deployment: the public join, admission, discovery and MCP
surfaces all point here.

There is no separate staging hostname. The candidate container in
`scripts/deploy.sh` is the pre-production step: it runs on its own port and
volume, answers the same checks, and the running production is not touched
until the candidate passes. A future `stage.gateway.zae.life` would need its own
volume and ledger; that is deferred until there is a concrete need.

Promotion is:

1. build the image from a reviewed `main` commit and record its immutable
   digest;
2. require human approval in the CI `production` environment;
3. on the gateway host, pull that digest and run `scripts/deploy.sh --image
   <digest>`;
4. verify the public URL and the ledger chain; on failure, use the rollback
   command and backup path printed before the switch.

The trust environment passed to the process is still `GATEWAY_ENVIRONMENT=demo`
(the CORE-000 demo roots); "production" here names the deployment environment,
not a different trust policy.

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

## Analytics

Issue #105 adds the operator's Umami analytics snippet to `public/index.html`:
`https://analytics.zae.life/script.js` with website id
`9ce01583-a802-4264-9704-b40b1112623e`. The page's CSP in
`src/demoServer.ts` allows that origin for `script-src` and `connect-src` (the
tracker POSTs to `https://analytics.zae.life/api/send`); it is the only
third-party origin permitted, and inline scripts/styles stay forbidden. This
tracks page visits only — the three delegation scenarios remain network-free.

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

### Replacing a running deployment

The commands above build and run. Replacing a deployment that is **already
serving** is a different procedure, and `scripts/deploy.sh` is it:

```bash
scripts/deploy.sh --image <tag> --dry-run   # print the whole plan, change nothing
scripts/deploy.sh --image <tag>             # run it
```

Five phases, and what each one is for:

| Phase | Proves |
|---|---|
| 1. preflight | the image exists, tools are present, and the CURRENT production is running — the previous image is recorded for rollback |
| 2. candidate | a container on a spare port (own volume, spare port) becomes healthy, returns `accepted` and `needs_review`, verifies **its own policy contract**, keeps its ledger chain intact, and (unless `--skip-live-candidates`) answers the live-candidates route. **Production is not touched in this phase**, so a bad image fails with the old one still serving |
| 3. backup | the production ledger volume is archived to a timestamped file and the archive is checked non-empty |
| 4. switch | production is re-created on the new image |
| 5. verify | the PUBLIC URL answers, the accepted scenario still accepts, the ledger chain is intact, and the container address matches what the reverse proxy expects |

**Rollback is printed before the switch**, not after a failure — the exact
`docker run` line for the previous image and the backup path appear at the end
of phase 1, while nothing has happened yet.

**A failed candidate cleans up after itself**: the script removes the candidate
container and volume on any exit path, so a failed deploy does not leave a stale
container that the next deploy then trips over.

The script is deliberately per-host: container, volume, network and proxy names
are deployment facts of this machine, overridable through `DEPLOY_*` variables.
It is not a pipeline and not an orchestrator.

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

## Releases and deployment are separate (Issue #116)

`.github/workflows/release-please.yml` adds release notes on top of the
repository history. On every push to `main` it opens or updates a **release
PR**; a human reviews and merges that PR, and merging it creates the `vX.Y.Z`
tag, the GitHub Release, `CHANGELOG.md` and the `version` in `package.json`.
`package.json` stays `"private": true`: no npm package is published and the
workflow contains no publish step. Release PRs are never merged automatically.
For the built-in `GITHUB_TOKEN` to open the release PR, the repository must
allow GitHub Actions to create pull requests (Settings → Actions → General →
Workflow permissions); that is repository configuration, not YAML. Because the
workflow deliberately uses no PAT, GitHub suppresses other workflow runs for
the release PR and tag it creates, so CI does not run automatically on the
release PR — review its diff manually before merging.

**A release does not deploy.** Neither the release PR, its merge, the tag nor
the GitHub Release triggers a deployment, an image build, image signing or a
registry push. Release notes are for readers; they are not an operational
trigger.

**Production deployment remains manual approval + image digest (Issue #112).**
Promotion stays the separate path described under
[Environment and promotion](#environment-and-promotion): a human approves in
the protected `production` GitHub Environment and the host pulls and runs the
immutable image by digest (`...@sha256:<digest>`) through `scripts/deploy.sh`.
Deployment identity is the image digest plus its source commit, not a release
version.

**Release tag vs image tag.** No workflow ties the two together today: no image
is built or tagged on release, and no release tag is created on deploy. An
operator may label an image with a release tag for orientation, but that label
is not what production runs — promote the image digest. Any future release-based
labelling must keep manual approval and digest-based promotion in place.
