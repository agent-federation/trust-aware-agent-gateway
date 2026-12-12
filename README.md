# Trust-aware Agent Gateway

A verifiable, explainable gateway for agent-to-agent delegation.

The gateway evaluates a proposed delegation through three separate evidence
domains and an explicit local policy, returning `accepted`, `rejected` or
`needs_review` with source-labelled evidence. It never issues authority, never
invokes the target agent, and never collapses evidence into a trust score.

- Issue #1 — Hackathon Project Brief v0.2
- Issue #2 — MVP Architecture v0.2
- Issue #5 — Implementation Authorization, Slices 1–3
- Issue #9 — Implementation Authorization, Slices 4–6
- Issue #19 — CI: full suite with pinned CB/UIA checkouts, dispatch-only live smoke

## What it does

One MCP tool, `evaluate_delegation`, runs the full pipeline:

1. resolves local `task_ref` / `target_ref` / policy references from checked-in
   registries (no dynamic discovery in the evaluation path);
2. runs a real Contract Builder build/check of the task-contract project on a
   controlled temp workspace and preserves its diagnostics;
3. runs real UIA library operations: boundary validation of the presented
   identity/assessment records, exact participant/version binding, lineage
   graph construction and the required proof under the frozen policy;
4. optionally attaches a fixture-backed Wellknown discovery/observation
   (supplementary context only);
5. applies the frozen `demo.strict` policy and returns the decision.

## Decisions (frozen, `demo.strict` v0)

| Decision | When |
|---|---|
| `accepted` | every required rule (contract, identity, provenance) is satisfied by appropriate evidence |
| `rejected` | a required rule is **demonstrably violated**; a violation dominates an unestablishable rule |
| `needs_review` | a required condition cannot be established: evidence missing, unavailable, unevaluable or ambiguous |

Wellknown observations are optional and supplementary: they never satisfy
identity/provenance rules and never flip the decision. Missing evidence is
never treated as positive evidence.

## Run the demo

Requires [Bun](https://bun.sh/) 1.4+. The demo uses the real Contract Builder
and the real UIA library from pinned sibling checkouts (`../contract-builder`,
`../uia`; override with `GATEWAY_CB_ROOT` / `GATEWAY_UIA_ROOT`).

```bash
bun install --frozen-lockfile
bun run demo
```

Expected output ends with `DEMO PASS` and demonstrates all three outcomes:

- **accepted** — valid contract input, matching identity binding, trusted
  assessment proof;
- **rejected** — real CB diagnostics: the invocation payload kind does not
  match the task input kind;
- **needs_review** — assessment evidence removed; a fixture-backed Wellknown
  observation is recorded as supplementary while provenance stays insufficient.

## Hosted demo (for judges)

> **Demo URL:** <https://gateway.zae.life>
>
> Serverful deployment: one container, pinned Contract Builder and UIA checkouts
> baked in at the SHAs from `docs/pins.json`, behind a TLS reverse proxy. Every
> click of a scenario button runs a real `bun spec/build.ts` process inside it.

One page over the same orchestrator the MCP server uses. Nothing on the page
decides anything: the verdict, the checks, the matched/unmet rules, the reasons,
the limitations, the decision id and the audit records are `evaluateDelegation`'s
output, rendered.

What a visitor can do:

- **Three scenario buttons** — accepted, rejected, needs_review. Each sends a
  bounded request built from the checked-in fixtures to `POST /api/evaluate`,
  which runs the **real** Contract Builder CLI and the **real** UIA library from
  the pinned revisions inside the container/session.
- **Read the verdict** — large and colour-coded (green / red / amber).
  `needs_review` is presented as a meaningful outcome with an explicit
  **"Why a human is needed"** box naming the check that could not be established
  and the source that could not establish it.
- **Check the evidence** — one row per check with its status, the **source that
  produced it** (`contract-builder-cli`, `uia-refimpl`, `wellknown-fixture`),
  the evidence references and the upstream diagnostics verbatim.
- **Read the policy** — which required rules matched and which are unmet, plus
  the reasons, the limitations and any registry resolution errors.
- **Reproduce it** — the decision id (a sha256 over the request, checks and
  decision), the pinned sources, the trusted assessor `domain:demo.assessor`
  marked as a **local demo anchor**, and the evaluation instant.
- **Watch the audit trail** — the page shows the JSONL ledger and recomputes its
  verdict on every request: `chain VERIFIED` when every record's digest and
  `prevDigest` link check out, `chain BROKEN` (with the first bad record) after
  any edit, deletion or reordering.

Boundary, visible on the page: no target agent is invoked, no authority is
issued, and the core demo is network-free — the Wellknown observation comes from
`fixtures/wellknown/observations.json`, and live Wellknown stays opt-in for the
MCP tool and the manual smoke job. The server **refuses to start** with
`GATEWAY_WELLKNOWN_LIVE=1` rather than quietly accepting a network dependence
it was not designed to have.

### Run it locally

```bash
GATEWAY_CB_ROOT=../contract-builder GATEWAY_UIA_ROOT=../uia PORT=8080 bun run demo:serve
curl -s -XPOST localhost:8080/api/evaluate -H 'content-type: application/json' -d '{
  "taskRef": "task:demo.analysis",
  "targetRef": "target:demo.analysis-agent",
  "invocations": [{"id": "INVOKE-001", "payload_kind": "dataset-ref", "relations": {"target_task": "TASK-ANALYSIS"}}],
  "policyProfile": "demo.strict"
}'
```

The adapter roots are **explicit**: the hosted demo does not walk up to a
sibling checkout, because a walk-up that fails would turn into a check that
says `error` instead of a startup that says why.

### API

| Route | What it does |
|---|---|
| `GET /` | the page (`public/`) |
| `POST /api/evaluate` | `{taskRef, targetRef, invocations, policyProfile, includeWellknownObservation?}` → the full `evaluateDelegation` result. Unknown fields are rejected (no path, shell or config input over HTTP); the body is capped; the evaluation is time-boxed; a crash is `503`, never an accept. Unknown registry IDs are forwarded so they become the same `needs_review` + `resolutionErrors` the orchestrator produces everywhere else. **At most 4 evaluations run at once** (each spawns a real CB process and a temp workspace); a request over that is refused with `429` + `Retry-After` before it starts anything. The slot belongs to the evaluation, not to the HTTP request: a request that hits the time budget frees nothing, because its evaluation is still running. |
| `GET /api/audit?limit=N` | the last N ledger records (newest first) + the recomputed `chain VERIFIED/BROKEN` verdict |
| `GET /api/scenarios` | the three button definitions and the local registry IDs |
| `GET /.well-known/agent-card.json` | the agent card |
| `GET /healthz` | liveness |

Cross-origin API calls are refused (same-origin only), the page ships with a
`default-src 'none'` content security policy, and responses are `no-store`.

**What reaches the ledger, and when.** The evaluator is never handed a ledger:
the server appends a decision itself, after the decision has been computed and
proven returnable and immediately before it is sent. So a request that times
out, crashes or overflows leaves no record, a late completion cannot append
one, and a refused (`429`) request never starts an evaluation at all. If the
append itself fails the request answers `503 persistence_failed` rather than
report a decision nobody can find later.

**Timeouts and slots.** The evaluation budget stops the *response* from waiting;
it does not stop the evaluation and it does not release its slot. A timed-out
evaluation keeps running (and keeps occupying one of the four slots) until it
finishes on its own, so repeated timeouts cannot push the number of live
evaluations past the limit. Its eventual result is never rendered, so it is
never persisted. The `503` says so and reports the number still running.

**No host internals.** HTTP responses carry stable categories, never an
exception message: internal errors can name absolute paths (a temp workspace,
the ledger, a pinned checkout). The audit view names the ledger logically, not
by path. Details go to the server log. This holds for **every** outcome,
including a `needs_review` produced by an unknown registry reference — that is
a decision too, and it is audited like any other.

### Deploy it (Docker)

The demo needs a **filesystem and child processes** (a real `bun spec/build.ts`
run per evaluation) and an append-only ledger file — a serverful runtime, not
serverless.

```bash
docker/build.sh                 # pins read from docs/pins.json, SHAs forwarded as build args
docker/run.sh                   # unprivileged, read-only rootfs, writable /app/data for the ledger
```

The image is multi-stage: one stage installs the gateway's locked dependencies,
one fetches `contract-builder` and `uia` **at the exact SHAs in
`docs/pins.json`** over HTTPS, asserts each `HEAD`, installs the Contract
Builder's own dependencies and then **proves the engine runs** by invoking
`bun spec/build.ts --json` on the demo fixture during the build. The runtime
stage copies the pinned checkouts read-only (`/pins/...`) and runs `bun
src/demoServer.ts` as an unprivileged user on `EXPOSE 8080`. The pin pair is
recorded as image labels, so `docker inspect` answers "which revisions is this
demo actually running".

## Agent card

The gateway publishes an A2A-style agent card at
[`.well-known/agent-card.json`](.well-known/agent-card.json) describing its two
tools with honest capability and limitation statements (no streaming, no push,
no runtime-behavior claims).

## Run as an MCP server

```bash
bun run start        # stdio MCP server exposing evaluate_delegation
```

The tool surface is exactly one public tool. `needs_review` is a meaningful
result and always explains why human review is required.

## Run the live Wellknown smoke (optional)

The core demo is network-free. A bounded read-only live smoke against the
documented Wellknown HTTP API v1 is strictly opt-in:

```bash
GATEWAY_WELLKNOWN_LIVE=1 bun run smoke:wellknown
```

The adapter performs at most 2 GET requests (`/api/v1/search`,
`/api/v1/agents/{handle}/status`), HTTPS-only with a host allowlist, a 10s
per-request budget and a 512 KB response cap, no redirects. **Any** live
outcome is a smoke PASS: the frozen invariant it verifies is that the live
observation never affects the decision — a missing required check still yields
`needs_review` and a demonstrably failed one still yields `rejected`, whether
the service reported `live`, degraded to `unavailable` or answered garbage.

Observed in practice: when the upstream search endpoint hangs, the smoke
records `unavailable` with a timeout note and the decision is unchanged —
exactly the degradation behavior the policy was designed for.

## Checks

[![CI](https://github.com/agent-federation/trust-aware-agent-gateway/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/agent-federation/trust-aware-agent-gateway/actions/workflows/ci.yml)

```bash
bun test tests              # full suite (includes real CB/UIA integration runs)
bun run typecheck    # tsc --noEmit
bun run lint         # biome check . (src, tests) — CI runs it on exactly those paths
bun run demo         # network-free end to end; prints DEMO PASS
bun run demo:serve   # hosted web demo on :8080 (needs GATEWAY_CB_ROOT / GATEWAY_UIA_ROOT)
```

With sibling checkouts of the pinned revisions in place (`../contract-builder`,
`../uia`, or `GATEWAY_CB_ROOT` / `GATEWAY_UIA_ROOT`), `bun test tests/*.test.ts tests/**/*.test.ts` runs the
integration tests against the real engine and the real library. Without them
those tests **skip** rather than pass, and `bun run demo` fails:

```
test.skip in 2 files: ... [27 skipped]
```

CI lists this repository's test files with `find tests -name '*.test.ts'` and
passes them to `bun test` explicitly: given only a filter, Bun also collects the
specs of the sibling checkouts, which belong to their own repositories. A run
with skips is a partial run. On every push and pull request,
`.github/workflows/ci.yml` checks out both pinned revisions into the runner
workspace, points the adapters at them and runs the suite, the typecheck, the
lint and the demo without skips. The live Wellknown smoke is a separate,
**manual-only** job (`workflow_dispatch`) — it is the only check that needs the
network, so it never gates a push.

## Pinned revisions

| Dependency | Pin | Note |
|---|---|---|
| Bun | 1.4.2 (`packageManager`) | CI/runtime parity |
| Contract Builder | `6f0d906e784c97503d09099706d8414caeb56745` (`main` at Slice 6) | engine `0.1.0`; re-pinned for CI ([#356](https://github.com/agent-federation/contract-builder/pull/356), [#357](https://github.com/agent-federation/contract-builder/pull/357)); the exact submission SHA is re-selected at the official build-window start |
| UIA | `4fc579125be9e1e5b9936afdc6432caff789b195` | `uia-core-001-refimpl` 0.1.0, CORE-001 rev 0.3.3; re-pinned for CI ([#92](https://github.com/agent-federation/uia/pull/92)) |
| MCP SDK | `@modelcontextprotocol/sdk` 1.32.2 | locked via `bun.lock` |
| Wellknown | fixture bundle only (core demo) | live smoke opt-in via `GATEWAY_WELLKNOWN_LIVE=1`; docs revalidated 2026-12-12 (API v1 shapes, anonymous 30 req/min) |

Both canonical repositories are used as **pinned dependencies** with organizer
approval; their specifications and repositories remain unchanged.

## Trust basis (read this)

- The trusted assessor `domain:demo.assessor` is a **local demo anchor** fixed
  in the checked-in fixtures. Trusting it is a local demo assumption, not a
  protocol or global trust decision. The gateway (`domain:demo.gateway`) and
  the target never self-attest.
- `demo.strict` v0 configures no UIA `conflictPredicate`: contested status is
  unreachable by design. Introducing one requires a documented, domain-specific
  contradiction rule.
- Cycles and unresolved parents in the lineage graph are recorded as facts; the
  decision is affected only when they break the **required** proof.

## What the gateway does not claim

- No universal trust, reputation score, or identity authority.
- No grants, capabilities, or transferable authorization.
- Contract Builder is not a runtime invocation validator: it checks the
  consistency of the declared task-contract project and the declared invocation
  document against the profile's schemas and rules. It says nothing about the
  runtime behavior of any agent.
- UIA evidence does not prove that an agent's declared behavior matches its
  runtime behavior.
- Wellknown `live`, ranking and `record_control_verified` (control of record,
  not runtime identity) are observations, not identity, safety or authorization.
- No target agent is invoked; no Wellknown network calls in the core demo.

## Audit trail

Every decision is appendable to an append-only JSONL ledger with a sha256 hash
chain (`src/audit.ts`): per-record digests linked through `prevDigest`, so any
edit, deletion or reordering of history is detectable by `verifyChain`. The
demo writes `data/audit-demo.jsonl` and verifies the chain on every run. The
ledger records decisions; it never mutates them.

## Evidence provenance

Every check in a decision carries: source label, adapter/source revision where
applicable, diagnostics preserved verbatim from the upstream tool, and evidence
references. `decisionId` is a deterministic sha256 over the canonicalized
request, checks and decision — it binds a decision to its inputs, it is not a
trust token.

## Repository layout

| Path | Contents |
|---|---|
| `src/types.ts` | evidence status vocabulary |
| `src/policy.ts` | frozen `demo.strict` decision function |
| `src/registry.ts` | local task/target/policy registries, trust constants |
| `src/evidence.ts` | normalized evidence check constructors |
| `src/adapters/cbAdapter.ts` | Contract Builder CLI adapter |
| `src/adapters/uiaAdapter.ts` | UIA in-process adapter |
| `src/adapters/wellknownAdapter.ts` | Wellknown fixture adapter |
| `src/orchestrator.ts` | `evaluateDelegation` pipeline |
| `src/mcpServer.ts` | MCP server (one tool) |
| `fixtures/contracts/demo-analysis` | self-contained CB task-contract project |
| `fixtures/targets/*.json` | UIA evidence fixtures per scenario |
| `fixtures/wellknown/observations.json` | pinned Wellknown fixture bundle |
| `docs/ARCHITECTURE.md` | as-built architecture, frozen semantics, fail-closed surfaces |
| `docs/ROADMAP.md` | post-MVP ideas, tiered by value/effort |
| `docs/pins.json` | machine-readable dependency pins |
| `docs/deployment.md` | hosted demo: why serverful, rebuild/redeploy, proxy gotchas, ledger lifecycle |
| `docs/spike-cb-adapter.md` | CB outcome shapes, verified by spike |
| `docs/spike-uia-adapter.md` | UIA surface and behaviours, verified by spike |
| `scripts/demo.ts` | end-to-end demo |
| `src/demoServer.ts` | hosted demo HTTP server (Issue #20) |
| `public/` | hosted demo page (plain HTML/CSS/JS, no build step) |
| `Dockerfile`, `docker/` | hosted demo image, build/run scripts with pins from `docs/pins.json` |
| `tests/demoServer.test.ts` | hosted demo: routes, bounds, fail-closed paths, end-to-end |

## License

Apache-2.0. Contract Builder and UIA are Apache-2.0 projects used as pinned
dependencies; their license notices remain in their repositories, and no code
or fixtures were copied into this repository.
