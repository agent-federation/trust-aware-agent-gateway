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

- **Edge per-IP limit and gateway admission budgets (Issue #161).** The gateway
  enforces its own in-process admission budgets: a shared `/federation/*`
  per-source budget (default 30 requests/60 s per source) and a post-proof
  verified-participant quota (default 10 verified attempts/3600 s per
  `participant_id`), separate from the `/join/*` limiter; both reset on restart.
  Override them by pointing `GATEWAY_ADMISSION_QUOTA_CONFIG` at a strict JSON
  config (malformed config fails startup) — the defaults need no deployment
  change. The **edge per-IP limit (~120 requests/min via Caddy)** is a separate
  operator/staging action: stock Caddy has no built-in rate-limit directive, so
  it requires a plugin/custom build or another front edge and staging
  verification, and is deliberately not implemented or tested in this
  repository. The gateway budget/quota is a resource guard, not a substitute
  for that edge limit and never identity or authority.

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

`/healthz` reports the **package version** (`version`), read from `package.json` inside the image
rather than a second hard-coded constant. That is how you tell which build is actually serving: after
a deploy, the version must match the release you intended to ship (Issue #126).

The CI job `image` (`.github/workflows/ci.yml`) builds this Dockerfile, asserts
the pin labels, runs the container read-only and drives all three scenarios
through HTTP — the deployment path is tested on every pull request, not only
when someone deploys.

## Automated promotion (GitHub Actions, Issue #112)

`.github/workflows/deploy.yml` is the phase-1 SSH deploy for the production
`https://gateway.zae.life` environment. It is manual only:

1. `workflow_dispatch` on `main` in `agent-federation/trust-aware-agent-gateway`.
   The job guard rejects other refs, repositories and forks; no pull request or
   push can trigger a deploy.
2. The job waits for approval in the protected GitHub Environment `production`.
   Required reviewers are repository settings, not YAML: configure them in
   Settings → Environments (together with a deployment branch policy allowing
   only `main`). Without that setting the job is not protected.
3. It builds the dispatched `main` commit with `docker/build.sh`, asserts the
   `docs/pins.json` CB/UIA pin labels, runs the same read-only image smoke and
   three-scenario assertions as CI **before** pushing, then pushes
   `ghcr.io/agent-federation/trust-aware-agent-gateway:sha-<commit>` to GHCR
   and records the pushed manifest's exact digest.
4. Over SSH as `DEPLOY_USER` at `DEPLOY_HOST` (strict host-key checking against
   `DEPLOY_KNOWN_HOSTS`) it copies the reviewed `scripts/deploy.sh` from that
   commit to `/tmp/tagw-deploy-<run-id>-<attempt>/scripts/deploy.sh`,
   authenticates the host to GHCR with the read-only `GHCR_READ_TOKEN` piped
   over SSH stdin (`docker login ghcr.io --password-stdin`), pulls the exact
   digest `ghcr.io/...@sha256:<digest>`, and runs
   `scripts/deploy.sh --image <repo>@sha256:<digest>`. It logs out of GHCR on
   exit and in the `always()` cleanup. The workflow does not replace the
   script's candidate/backup/switch/verify logic with ad-hoc Docker commands.
5. From the runner it checks public `/healthz` (`"status":"ok"`) and
   `/api/audit` (`"chain":"VERIFIED"`). On failure it prints the rollback block,
   previous image and backup path from the deploy log to the job summary.
   `deploy-log/` (deploy output plus public checks) is uploaded as a
   secret-free artifact with `if: always()`.
6. One `deploy-production` concurrency group with `cancel-in-progress: false`
   prevents parallel production deploys.

### Required GitHub configuration

These are settings, not values committed to the repository. Configure them
before the first dispatch:

- Environment **`production`** with **required reviewers** (at least one human
  approver) and a deployment branch policy allowing only `main`.
- Environment secrets:
  - `DEPLOY_HOST` — gateway host name or IP address;
  - `DEPLOY_USER` — the dedicated deploy account (not an operator's personal
    account);
  - `DEPLOY_SSH_KEY` — that account's private key (raw OpenSSH/PEM text);
  - `DEPLOY_KNOWN_HOSTS` — the host's pinned `known_hosts` line(s) for
    `DEPLOY_HOST`;
  - `GHCR_READ_TOKEN` — a read-only token (`packages: read` for a fine-grained
    PAT, or classic `read:packages`) used on the host for `docker login ghcr.io
    --password-stdin`;
  - `GHCR_READ_USER` — optional GitHub username that owns `GHCR_READ_TOKEN`;
    defaults to the dispatching actor (`GITHUB_ACTOR`) when omitted.
- Optional environment **variable** `DEPLOY_PORT` — the SSH port on
  `DEPLOY_HOST` (default `22`). It is a variable, not a secret: the port is not
  a credential. Set it when the host's SSH does not listen on 22.
- The GHCR package visibility stays **private** (the default for a newly pushed
  package): the host pull authenticates with `GHCR_READ_TOKEN`, so no public
  package is required or assumed.
- The automatic `GITHUB_TOKEN` (job permissions: `contents: read`,
  `packages: write`) is used only on the runner for the GHCR push. It is not an
  environment secret and is never sent to the host; the host receives only the
  read-only `GHCR_READ_TOKEN`, over stdin, and logs out afterwards.

No secret value belongs in the workflow, commands, logs or artifacts. The
workflow writes the SSH key and known_hosts to mode-600 temporary files,
builds an SSH config that references them, and never prints their contents.
`GHCR_READ_TOKEN` is piped over SSH stdin to `docker login --password-stdin`,
never passed in argv or logged, and logged out on exit and in the `always()`
cleanup. That cleanup also removes the remote script copy and the runner's
temporary SSH material.

### Dedicated deploy-user assumption

The host must be provisioned before this workflow is useful:

- a dedicated non-root `DEPLOY_USER` with SSH key authentication, restricted to
  the deploy path (for example a dedicated account or an `authorized_keys`
  forced command) rather than the operator's personal account;
- Docker access for that account sufficient to run `scripts/deploy.sh`; Docker
  access is effectively root-equivalent on the host, so the account must be
  dedicated and its key kept separate;
- `bash`, `docker`, `curl`, `python3` and standard coreutils (what
  `scripts/deploy.sh` uses), writable `/tmp` for the copied script and ledger
  backups, and the production container/volume/network names the script expects
  (`tagw-demo`, `tagw-demo-data`, `caddy_default`, with its `DEPLOY_*` overrides);
- network access to GHCR and permission to pull the gateway image and the
  `alpine` image `deploy.sh` uses for ledger backups. The GHCR package stays
  private: the workflow supplies `GHCR_READ_TOKEN` over SSH stdin for the pull
  (`docker login ghcr.io --password-stdin`) and logs out on exit and in the
  `always()` cleanup, so no persistent GHCR login is expected on the host.

The host therefore does not need a git checkout; the workflow ships the
reviewed `scripts/deploy.sh` from the dispatched commit on every run.

### What remains unverified until a real dispatch

CI cannot test GitHub environment approval rules, SSH host state, GHCR pull
access or the real public endpoints. `tests/deployWorkflow.test.ts` checks the
workflow's static contract and `tests/deployScript.test.ts` checks the script's
contract; the first approved dispatch is the remaining end-to-end verification.
If it fails, the printed rollback details and the uploaded deploy log are the
record; the workflow does not silently leave a failed switch unreported.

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
