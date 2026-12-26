# Trust-aware Agent Gateway

A verifiable, explainable gateway for agent-to-agent delegation.

The gateway evaluates a proposed delegation through three separate evidence
domains and an explicit local policy, returning `accepted`, `rejected` or
`needs_review` with source-labelled evidence. It never issues authority, never
invokes the target agent, and never collapses evidence into a trust score.

**The one-sentence version:** instead of asking *"do I trust this agent?"* — a
question that invites a score nobody can audit — the gateway asks *"can this
specific delegation be justified from evidence I actually hold?"*, and when the
answer is no it says **which** evidence was missing and **why**.

### In 30 seconds

| | |
|---|---|
| **Try it** | <https://gateway.zae.life> — three scenario buttons, each running a real Contract Builder build in the container |
| **Call it** | MCP at `POST https://gateway.zae.life/mcp` (`evaluate_delegation`, `discover_agents`) |
| **Run it** | `bun install --frozen-lockfile && bun run demo` → ends `DEMO PASS` |
| **Read the argument** | [Decisions](#decisions-frozen-demostrict-v0), then [What the gateway does not claim](#what-the-gateway-does-not-claim) |
| **Working on it** | [`AGENTS.md`](AGENTS.md) — invariants, commands, gotchas |

### How to read this README

This document is long because the product **is** the reasoning. Three paths:

- **Just want to see it work** → [In 30 seconds](#in-30-seconds), then
  [Hosted demo](#hosted-demo-for-judges).
- **Deciding whether to trust it** → [Decisions](#decisions-frozen-demostrict-v0),
  [Trust basis](#trust-basis-read-this),
  [What the gateway does not claim](#what-the-gateway-does-not-claim).
- **Changing the code** → [`AGENTS.md`](AGENTS.md) first, then
  [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the as-built map.

To read, contribute, or join as a participant, follow the [join path](https://github.com/agent-federation/.github/blob/main/docs/federation/join.md).

A note on scope: several sections describe behaviour that exists **because a
review found it missing**, and the text says so. Where something is deliberately
absent, it is listed under [What the gateway does not claim](#what-the-gateway-does-not-claim)
rather than left to be discovered.

### Where the design came from

Every feature lands against an authorizing issue, and the reasoning lives there
rather than in the code. The load-bearing ones:

| Issue | What it fixed in the design |
|---|---|
| #1, #2 | Hackathon brief; MVP architecture with the frozen policy |
| #5, #9 | Implementation authorization for slices 1–6 |
| #19 | CI with pinned CB/UIA checkouts, dispatch-only live smoke |
| #22 | Who may vouch is **data**, not code (assessor registry) |
| #23 | Detached Ed25519 signatures for target evidence |
| #25 | Conformance diffing: `rejected` becomes actionable |
| #45 | Runtime registries load through a separate, capped path |
| #57 | Signed assessor verdicts; two assessors, disagreement unresolved |

The full list is `gh issue list`. [docs/ROADMAP.md](docs/ROADMAP.md) says what is
done and what is deliberately not.

## What it does

`evaluate_delegation` runs the full pipeline:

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

Expected output ends with
`DEMO PASS: all seven scenarios demonstrated (five decisions + two assessor-verdict scenarios)`.

The five decision scenarios:

- **accepted** — valid contract input, matching identity binding, trusted
  assessment proof;
- **rejected** — real CB diagnostics: the invocation payload kind does not
  match the task input kind;
- **needs_review** — assessment evidence removed; a fixture-backed Wellknown
  observation is recorded as supplementary while provenance stays insufficient;
- **`demo.strict.local_acceptance` upgrade** — an operator review record (fed
  through the real UIA boundary validator) turns an insufficient provenance into
  `ok`;
- **the same record revoked** — the real UIA lifecycle moves it back to
  `needs_review`.

And two assessor-verdict scenarios (Issue #57), which assert rather than print —
a scenario that only logs cannot fail:

- **two supporting verdicts** — assessor A and assessor B each sign supporting
  statements; both signatures verify, both are attributed, both are established;
- **the two contradict each other** — A signs `supports` and B signs
  `contradicts` on the same claim about the same target. Both verify, the
  decision reports `state: established`, `winner: none`, and says in
  `limitations` that it does not decide which assessor is authoritative.

## Hosted demo — production

> **Production URL:** <https://gateway.zae.life>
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
  the pinned revisions inside the container/session. (The page shows the three
  decision scenarios; the assessor-verdict scenarios run in `bun run demo`.)
- **Read the verdict** — large and colour-coded (green / red / amber).
  `needs_review` is presented as a meaningful outcome with an explicit
  **"Why a human is needed"** box naming the check that could not be established
  and the source that could not establish it.
- **Check the evidence** — one row per check with its status, the **source that
  produced it** (`contract-builder-cli`, `uia-refimpl`, `wellknown-fixture`),
  the evidence references and the upstream diagnostics verbatim.
- **Read the policy** — which required rules matched and which are unmet, plus
  the reasons, the limitations and any registry resolution errors.
- **Reproduce it** — the decision id (a sha256 over the request, checks, the
  verdicts considered and the decision), the pinned sources, the assessor
  registry the decision was made against and the assessors it allowed to vouch
  (`domain:demo.assessor`, `domain:assessor.a`, `domain:assessor.b`), and the
  evaluation instant.
- **Watch the audit trail** — the page shows the JSONL ledger and recomputes its
  verdict on every request: `chain VERIFIED` when every record's digest and
  `prevDigest` link check out, `chain BROKEN` (with the first bad record) after
  any edit, deletion or reordering.

Boundary, visible on the page: no target agent is invoked, no authority is
issued, and the **three delegation scenarios are network-free** — the Wellknown
observation comes from `fixtures/wellknown/observations.json`.

Live Wellknown is a *separate* feature (Issue #54), behind two switches on
purpose: `GATEWAY_WELLKNOWN_LIVE=1` enables the `/api/live-candidates` route, and
`GATEWAY_WELLKNOWN_LIVE_ACK=1` acknowledges what it is. The server **refuses to
start** with the first and not the second, because reading a live index next to
network-free scenarios is a decision someone should make deliberately, not a
default. See [docs/LIVE-DISCOVERY.md](docs/LIVE-DISCOVERY.md) — the live index is
an *index*, not evaluation evidence, and the page keeps declared and observed
facts apart.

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
| `GET /api/trust-snapshot` | the active trust configuration: status, epoch, digest, authority, active/revoked key ids, or the structured failure code (Issue #62). |
| `POST /api/trust-snapshot` | a signed trust-config snapshot (Issue #62). Body capped and strictly parsed (unknown fields and duplicate keys refused); authority signature, hash chain, monotonic epoch and freshness are verified **before** the in-memory state is atomically swapped and the head is appended to the ledger. There is no transport authentication: the signature is the authorization, and a refusal changes nothing. |
| `GET /api/audit?limit=N` | the last N ledger records (newest first) + the recomputed `chain VERIFIED/BROKEN` verdict. `?format=lines` returns the same view as tagged agent lines (`[AUDIT][chain]`, then one line per record; Issue #156) |
| `GET /api/scenarios` | the three button definitions and the local registry IDs |
| `GET /.well-known/agent-card.json` | the agent card, including the `registration` block naming the admission endpoints (`GET /federation/challenge`, `POST /federation/register`), the admission contract and the identity/profile publication paths |
| `GET /llms.txt` | machine-readable discovery index: live surfaces, admission endpoints, join path, calling rules and the demo caveat (Issue #96) |
| `GET /join` | the participant join recipe, served as one `text/markdown; charset=utf-8` document for every `Accept` (including a bare wildcard; no negotiation). Strong `ETag` over the document bytes with `If-None-Match` → `304`, `Cache-Control: public, max-age=300`, `HEAD` with the same headers and no body; other methods are `405`. The single checked-in source is [`docs/join-recipe.md`](docs/join-recipe.md), whose stable markers are synced with the `llms.txt` join section by test (Issue #146). |
| `POST /join/validate` | read-only dry-run of an assembled participant document set (Issue #147). `mode: "lint"` checks exact `identity_json`/`profile_json` texts plus optional `public_key` (signature check reported as `skipped`); `mode: "registration"` also checks the five-field signed v2 `statement`. Reuses the admission parsers/verifier and pinned UIA validators/descriptor hash, applies the same binding/`profile_ref`/legacy-URN rules as resolved registration, and recomputes `descriptor_hash` server-side. Returns `200` with `{mode, valid, findings:[{check, code, path, message}], skipped:[...]}` for valid or invalid outcomes (closed `check`/`code` vocabularies, static messages, fixed check order, all checks run); transport failures are `400`/`413`/`415`/`429`. Fetches no participant URL, reads no store, writes nothing, issues no challenge and consumes no nonce; 64 KiB body cap, `Cache-Control: no-store`, request bodies not logged, no private key accepted; bounded per-source limiter 30 requests/60 s keyed by trusted proxy `X-Forwarded-For` else peer address (1,024 source buckets, LRU eviction), `429` + `Retry-After` static JSON; a resource guard, not identity, and direct exposure must not trust arbitrary XFF. Design: [`docs/JOIN-ENTRYPOINT.md`](docs/JOIN-ENTRYPOINT.md). `?format=lines` returns the findings as tagged agent lines (`[JOIN-VALIDATE][check][code] path=…`, then a result line; Issue #156). |
| `POST /join/init` | public-input builder for a participant's `identity.json` and `profile.json` (Issue #148). Request `{domain, public_key, profile}`: `public_key` accepts the canonical raw 43-char unpadded base64url ed25519 public key, SPKI PEM (`-----BEGIN PUBLIC KEY-----`) and a public JWK OKP (`{"kty":"OKP","crv":"Ed25519","x":"..."}`), with **no multibase**; `profile` is the explicit Participant Profile v0 object. **No private key, ever**: PKCS#8 PEM, the `generate-key` JSON with `privateRaw` and private JWK are refused with static `no_verification_key`; no response field can carry `privateKeyPem`/`privateRaw`. Builds through `buildJoinInit` and the pinned UIA/profile modules; returns `{ok, domain, participant_id, identity_version_id, identity_json, profile_json, profile_sha256, profile_ref, descriptor_hash}` with exact canonical UTF-8 texts to write byte-for-byte (never re-serialized). Server time sets `registered_at`/`published_at`/`not_before`, so repeated calls need not be byte-identical; fixed `idv:<home_domain>@1` applies. Fetches nothing, reads/writes no store and publishes nothing; 64 KiB request cap (profile capped at 16,384 bytes), `Cache-Control: no-store`, request bodies not logged; shares the slice 2 rate limiter (`429` + `Retry-After` static JSON). Design: [`docs/JOIN-ENTRYPOINT.md`](docs/JOIN-ENTRYPOINT.md). |
| `GET /.well-known/agent-federation.json` | agent-federation manifest v0.1.0 core fields plus the participant profile URL, admission endpoints, join path and demo caveat (Issue #96; additive extension of the control-plane schema, see below) |
| `GET /.well-known/agent-federation/profile.json` | the gateway's own Participant Profile v0 declaration (`role: gateway`; claims, not grants) |
| `GET /federation/participants` | read-only member directory over the local acceptance store (Issue #118). A row is an **acceptance**, not a person: a participant with two active identity versions appears twice and no version is marked current. Lists `identity_basis: resolved` + non-terminal records only; keyset pagination over `(decided_at, acceptance_id)`, canonical JCS body with a strong `ETag` and weak `If-None-Match` comparison, `totalAcceptances` / `totalParticipants`, and `limitationIds[]` aligned 1:1 with the prose `limitations[]`. An unreadable store is `503 directory_unavailable`, never an empty list. Also serves the same page as markdown (`?format=text` / `Accept: text/markdown`, own `ETag`) and answers `HEAD`, with `Vary: Accept`. Design: [`docs/MEMBER-DISCOVERY.md`](docs/MEMBER-DISCOVERY.md) |
| `GET /federation/participants/declarations` | capability/role declarations over the **same** acceptance rows, bound to the accepted identity version (Issue #122): re-resolve `identity.json`, compare its digest with the stored one, resolve the descriptor's `profile_ref`, fetch `profile.json` and compare its canonical hash. A declaration that cannot be bound is `declarationUnavailable` with a reason — never a claim dressed as verified, never "capability absent". ≤20 rows, 4 in flight, 15 s budget, 300 s positive-only cache; `resolvedAt` is the cached resolution instant (not the request time); canonical JCS body with a stable strong `ETag`, weak `If-None-Match` → `304`, and `HEAD` (same headers, empty body, still resolves); also renders the same page as markdown (`?format=text` / `Accept: text/markdown`); `?capability=` / `?role=` filter **after** resolution within a page; `limitationIds[]` aligned 1:1 with `limitations[]`. Design: [`docs/MEMBER-DISCOVERY.md`](docs/MEMBER-DISCOVERY.md) |
| `GET /members` | the human page for the same local acceptances, served from `public/members.html` (Issue #121). A static page with no build step that fetches only `GET /federation/participants`; rows are grouped by participant **for display only**, every acceptance keeps its own line and date, no version is marked current. The six design states are implemented: empty (the default after a redeploy), loading, stale resolution (age, not a heartbeat), revoked detail, not listed, and error (503/network never reads as "no participants"). Agents get `?format=text` (markdown of the directory page) or `?format=json` (the directory JSON), and the HTML carries `Link: rel="alternate"` plus `<link rel="alternate">`. Design: [`docs/MEMBER-DISCOVERY.md`](docs/MEMBER-DISCOVERY.md) |
| `GET /healthz` | liveness and the deployed package version, read from `package.json` (Issue #126) |

Cross-origin API calls are refused (same-origin only), the page ships with a
`default-src 'none'` content security policy, and responses are `no-store`.

**Ledger append, timeouts and slots.** Exact append timing (only a proven-
returnable decision is persisted), timeout/slot semantics and sanitisation
rules are specified once in [docs/deployment.md](docs/deployment.md) — the
server contract has a single normative home.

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

Releases (`vX.Y.Z` tags, `CHANGELOG.md`, GitHub Releases) are release notes
only and never trigger a deploy; production promotion remains manual approval
by image digest (#112). See
[Releases and deployment are separate](docs/deployment.md#releases-and-deployment-are-separate-issue-116).

The rejected scenario also prints a human-readable conformance diff — see
[Why a delegation was rejected](#why-a-delegation-was-rejected-issue-25).

## Why a delegation was rejected (Issue #25)

`rejected` is a verdict; for a contract failure it can also be a direction.
Ask for it with `explain_conformance: true` (MCP) or `explainConformance: true`
(the orchestrator's config), and the gateway runs the **same Contract Builder
project twice**: once with the invocation from the request, once with the
task's reference example (the contract fixture's own `invocation.yml`), both
on controlled temp workspaces with `--no-write`. The diff is derived from what
CB reported in each run — never from what it would have reported.

The demo's rejected scenario prints exactly this:

```text
baseline: task:demo.analysis (0 code(s)), proposed: 1 code(s)
NEW     demo.invocation.payload-kind-mismatch at invocation.yml#/invocations/0 (invocation INVOKE-001) (1 vs 0)
        CB said: Invocation "INVOKE-001" payload kind "audio-blob" does not match task input kind "dataset-ref".
        baseline: clean
        change: This is a rule of the project's CB profile (its validator); change the cited field so the rule holds. See the draft document with CB `--no-write` before and after the change.
```

The explanation itself has three outcomes: `compared` (the two runs were
comparable), `inconclusive` (a run established nothing — see below) and
`unavailable` (the explanation could not be produced at all). Only `compared`
can be `conformant: true`.

Each delta is one of four kinds, in a fixed order:

| Kind | Meaning |
|---|---|
| `rule_appeared` | CB reported this code for the request and not for the reference example; carries the invocation id, the file/pointer, CB's own message, and a hint naming the input to change |
| `rule_unchanged` | the same code in both runs (`identicalMessages` says whether the same issues) |
| `rule_cleared` | the reference example reports it, the request does not |
| `document_missing` | a document the contract needs is absent from the request, so CB never judged it |

What it is, and is not:

- **Derived, never evidence.** `conformance` is computed *after* the policy and
  never feeds it: the decision, `decisionId`, checks and reasons are identical
  with or without the explanation. A small diff never yields `accepted`; a diff
  cannot override a failed or unestablishable rule.
- **Only CB's own words.** Codes, files, pointers and messages are CB's,
  verbatim. Location comes from CB's JSON pointer (`/invocations/<i>/…`); when
  CB's rule diagnostics point at the document root (`""`), the invocation whose
  id appears as a token in CB's message is matched against the document that
  was sent and its index used — the position is computed by the gateway, and
  CB's message itself is never rewritten. The hint maps a known CB code to the
  documented CLI behaviour; no code, finding or fix is invented.
- **Absence is reported as absence.** If the reference example itself could not
  have reported a code (it never contains that invocation), the delta says so
  instead of presenting the reference as clean.
- **Contract only.** Identity, provenance and Wellknown evidence are outside
  the diff by construction.
- **Fail-closed.** If either CB run does not produce a build result, or no
  reference is registered for the task, the explanation is `unavailable` with a
  reason — never an empty diff, which would read as conformance. If a run
  produced a build result but it is unsuccessful (non-zero exit or blocked) and
  CB reported **no diagnostics at all**, the comparison is `inconclusive`: an
  unexplained failure is not a clean run, and an empty diff from it is not
  conformance. The run status (`ok`, `blocked`, `blocked_without_diagnostics`,
  `no_build_result`) is reported for both sides.
- **Uncoded diagnostics are preserved, not classified.** A diagnostic CB emits
  without a code (a bare string, or an entry with no `code`) goes to
  `unclassified` with its message and location and is never grouped under an
  invented code or turned into a `rule_appeared` delta. An uncoded diagnostic at
  **error** severity is also an unattributable failure: it cannot be shown
  absent from the reference example, so it makes the comparison `inconclusive`
  rather than letting an empty coded diff read as conformance. Uncoded warnings
  are context and do not block the comparison.
- **A leaked temp workspace is visible.** If the controlled workspace cannot be
  removed after a run, the outcome stands (cleanup is not evidence about the
  contract) and the failure is reported — as `cleanupError` on the run, as a
  limitation in the explanation, and on the main evaluation path as
  `DelegationDecision.warnings` plus a stderr line — instead of being swallowed.
  `warnings` never touches `checks`, `decisionId`, the audit record or the MCP
  response shape.
- **No new tool, no auto-fix.** The CB CLI validates and reports; the gateway
  does not rewrite the invocation for you. Conformance rides on the existing
  `evaluate_delegation` response as an optional field.

Determinism is a test invariant: the same two runs produce a byte-identical
`conformance` object (`conformanceDigest`), including when CB's diagnostic order
changes.

## Agent card

The gateway publishes an A2A-style agent card at
[`.well-known/agent-card.json`](.well-known/agent-card.json) describing its two
tools with honest capability and limitation statements (no streaming, no push,
no runtime-behavior claims). Its additive `registration` block names
`GET /federation/challenge`, `POST /federation/register`, the admission contract
and the participant `identity.json`/`profile.json` publication paths so a
card-only reader can reach the challenge call without external documentation.

## Discovery surfaces

Alongside the agent card, the hosted demo serves read-only discovery documents
(Issue #96):

- [`llms.txt`](llms.txt) at `GET /llms.txt` — live surfaces, admission
  endpoints, join path, agent calling rules and the demo caveat;
- [`/.well-known/agent-federation.json`](.well-known/agent-federation.json) at
  its well-known path — the control-plane manifest v0.1.0 core fields
  (`federation`, `specVersion`, `node`, `pinnedContracts`, `surfaces`,
  `epistemicBoundary`) plus the gateway's participant profile URL, the
  admission endpoints and the demo caveat. Those three Issue #96 fields are an
  additive extension: the control-plane `well-known-agent-federation.schema.json`
  has `additionalProperties: false` and must be updated separately (gateway-only
  PR; the control-plane `llms.txt` "Planned surfaces" update is also a
  follow-up);
- [`.well-known/agent-federation/profile.json`](.well-known/agent-federation/profile.json)
  — the gateway's own Participant Profile v0 (`role: gateway`).

The admission endpoints remain the separate verifier-only path documented in
[docs/FEDERATION-ADMISSION.md](docs/FEDERATION-ADMISSION.md): nothing in
discovery issues authority, tokens, credentials or a trust verdict, and the
hosted gateway is a demo.

## Run as an MCP server

```bash
bun run start        # stdio MCP server exposing evaluate_delegation and discover_agents
```

The tool surface is `evaluate_delegation` plus the read-only `discover_agents`
(Issue #15). `needs_review` is a meaningful result and always explains why human
review is required. `evaluate_delegation` accepts `explain_conformance: true`
to attach the conformance diff described above.

## Run the live Wellknown smoke (optional)

**MCP over HTTP.** The hosted demo also exposes the same two tools at `POST /mcp`
(streamable HTTP, stateless, JSON responses), so any MCP client can call the
gateway directly:

```sh
npx @modelcontextprotocol/inspector --url https://gateway.zae.life/mcp
```

**Live agents from Wellknown.** `GET /api/live-candidates` reads the public
Wellknown index and shows ranked candidates with `declared` (publisher claims) and
`observed` (liveness) kept apart. It is **off by default** and never part of the
evaluation path — ranking is not trust, and discovery never selects a target. See
[docs/LIVE-DISCOVERY.md](docs/LIVE-DISCOVERY.md).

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

## Policy profiles (Issue #24)

The default profile is unchanged `demo.strict` v0.1 (frozen, Issue #5 decision
5). An optional stricter profile, `demo.strict.local_acceptance` v0.1, makes the
human-review path explicit: its semantics are described as data in
`src/registry.ts`, not as code in the UIA adapter. It follows full UIA §9 Local
Acceptance:

- accepting domain `domain:demo.gateway`, context scope
  `delegation:evaluate_delegation:v0`, subject bound to the exact identity
  version;
- an acceptance record may raise the provenance rule **only** from
  `insufficient` to `ok`; it never overrides `failed` / `error` /
  `unavailable`, so `rejected` still dominates and missing evidence is never
  positive;
- lifecycle `ACTIVE | SUSPENDED | REINSTATED | REVOKED | EXPIRED` comes from the
  pinned UIA library: `REVOKED` / `EXPIRED` are terminal and never applicable;
  `SUSPENDED` is conservatively not applicable until an explicit `REINSTATED`
  event; transitions go through UIA `applyLifecycle` under the profile's
  explicit transition policy;
- temporal basis `DECIDED_AT`; grounding assessments on the record must all be
  present in the current evaluation (`ALL_GROUNDED_IN_EVALUATION`);
- `POLICY_REQUIRED` and `NOT_APPLICABLE` — from UIA or from the gateway — are
  recorded as diagnostics and are never positive evidence. A missing
  applicability policy (`POLICY_REQUIRED`) therefore stays `needs_review`, it
  never becomes ok-by-default.

The profile is selected per request through the existing `policyProfile` field
(no new MCP tool):

```bash
# record a human verdict (validated by the real UIA boundary validator)
bun scripts/record-review.ts --target target:demo.analysis-agent-partial \
  --identity idv:demo.analysis-agent@1 --verdict ACCEPTED \
  --by operator:demo.human --grounding assess:demo.assessor:1 \
  --justification "confirmed lineage continuity out-of-band"

# evaluate under the explicit profile
bun scripts/demo.ts          # scenarios 4-5 demonstrate the profile end to end

# revoke it later; the revoked record is NOT_APPLICABLE from then on
bun scripts/revoke-acceptance.ts --id <acceptanceId> --reason "operator withdrew the acceptance"
```

Under `demo.strict` the same store keeps its frozen pre-#24 behaviour: an
`ACTIVE` record with grounding still upgrades an insufficient provenance, and
regression tests pin that mechanics did not change.

## Participant admission registry (Issues #87/#90, verifier-only)

A separate admission path records local acceptance of participants without
issuing authority, tokens or credentials and without any gateway signing key.
It uses the pinned UIA library's `LocalAcceptanceRecord` (§9.1) and lifecycle
events (§9.3), stores them append-only under `data/admission/`, and exposes:

- `GET /federation/challenge` — single-use nonce with a 120 s TTL and bounded
  outstanding table;
- `POST /federation/register` — two paths sharing the endpoint:
  - **resolved v2 (zero-step, no operator token):** derives `home_domain` from
    `participant_id`, fetches the UIA `ParticipantRecord` and
    `IdentityVersionDescriptor` from
    `https://<home_domain>/.well-known/agent-federation/identity.json` with the
    same SSRF-safe fetch envelope, strict-parses/validates them, applies the
    domain/participant/version binding rule, verifies the ed25519
    proof-of-possession signature over the v2 canonical statement including the
    UIA §7.1/§7.3 descriptor hash (Projection v2 when `profile_ref` is present),
    uses the descriptor's `profile_ref` (or, during the deprecation window, the
    single legacy profile URN in `declared_protocols`, removed in the next major
    revision of UIA-CORE-001), fetches and
    canonical-hashes the Participant Profile v0, and returns the exact UIA §9.1
    record. An optional registration `visibility` (`public | unlisted`, default
    `unlisted`) is recorded as append-only local metadata in `visibility.jsonl`
    beside the acceptance store — never on the §9.1 record and never in the
    signed v2 statement, so a third party cannot verify it. Re-registering with
    `visibility: "unlisted"` opts an existing acceptance out: it appends
    `unlisted` for the same `subject_version_id` and a participant-level hide
    covering older identity versions, without a new record or lifecycle event;
    repeats append nothing. Bounded positive
    resolution cache 300 s, bounded
    negative cache 60 s; all publication fetch/classification failures and
    unreachable/unknown domains surface to callers as `identity_fetch_failed`
    (precise reason logged server-side only);
  - **inline v1 (deprecated pilot valve):** requires the
    `GATEWAY_ADMISSION_OPERATOR_TOKEN` bearer token (closed with
    `registration_disabled` when unset), validates caller-supplied UIA records
    and the v1 proof-of-possession signature, and remains `self_asserted`;
- **request budget and verified-participant quota (Issue #161):**
  `GET /federation/challenge` and `POST /federation/register` share a separate
  bounded per-source budget (default 30 requests/60 s per source; `429` +
  `Retry-After`, `too_many_requests`, before body parse and nonce reservation;
  the `/join/*` limiter is a separate instance). The v2 resolved path charges
  a per-`participant_id` quota (default 10 verified attempts/3600 s) only after
  identity binding and signature proof, before profile resolution/fetch/commit;
  every verified attempt (including post-proof profile/hash/schema refusals) is
  charged, while invalid signatures/bindings and forged victim names are not;
  exceeding it returns `429` + `Retry-After` with static
  `admission_quota_exceeded`, consumes the reserved nonce and writes nothing.
  v1 inline operator attempts are excluded from the participant quota. Config
  is strict JSON via `GATEWAY_ADMISSION_QUOTA_CONFIG` or server/registry
  options (malformed config fails closed); all buckets are in-process and
  reset on restart;
- `discover_agents` bounded read-only `local_acceptances` state whose discovery
  projection carries `identity_basis` (`resolved` with publication URL, digest
  and resolution time, or `self_asserted`); neither is authority or ranking;
- `GET /federation/participants` — a read-only member directory over the same store (Issue #118):
  one row per acceptance (domain-resolved, non-terminal), canonical bytes with an `ETag` and weak
  `If-None-Match` comparison, `totalAcceptances` / `totalParticipants`, and the standing
  limitations in the payload. An unreadable store is `503`, never an empty directory. Design:
  [`docs/MEMBER-DISCOVERY.md`](docs/MEMBER-DISCOVERY.md);
- `GET /members` — the human face of that directory (Issue #121): a static page that reads the
  endpoint above and nothing else. It groups acceptances by participant for display only, says
  "declared by the participant, not verified by the gateway", keeps stale rows with their
  resolution age, and turns a failed read into "The directory is unavailable" rather than an empty
  list;
- a local operator CLI: `bun scripts/admission.ts list` / `revoke --id ... --reason ...`.
- `GET /federation/participants/declarations` — declared role, capability ids and interfaces for the
  same rows, each **bound** to its accepted identity version (Issue #122). A row whose publication no
  longer matches the stored digest, whose profile hash differs from the descriptor reference, or that
  the budget could not reach is reported as `declarationUnavailable`; the row stays listed and the
  answer never turns "cannot establish" into "does not have it". Filters narrow one page and never
  become a second membership rule.
- a read-only participant directory over this store, designed in
  [docs/MEMBER-DISCOVERY.md](docs/MEMBER-DISCOVERY.md) (#99): the JSON page, the
  human view, the capability query and the visibility rule. Post-field
  registrations are listed only with `visibility: public`; records admitted
  before the field keep the S1 basis-derived rule unless the participant opts
  out.

`probation` is the only scope; `did:web`, portable attestations,
`member`/`trusted`, multi-gateway convergence and durable quota state are out
of scope (the admission budget/quota is in-process and resets on restart, and
the edge per-IP limit is an operator deployment action). Full contract, binding
rule, reason codes, store layout and limitations:
[docs/FEDERATION-ADMISSION.md](docs/FEDERATION-ADMISSION.md).

### Participant join path (Issues #103/#108)

`join init` prepares the two files a participant hosts, offline and without
contacting the gateway:

```bash
bun scripts/join.ts init \
  --domain agent.example.com \
  --out .well-known/agent-federation \
  --profile ./profile.json \
  --generate-key ./participant-ed25519.pem
```

It writes `identity.json` (UIA `ParticipantRecord` +
`IdentityVersionDescriptor` with normative `profile_ref`) and RFC 8785 JCS
`profile.json`. The canonical profile SHA-256 equals `profile_ref.hash.value`;
the CLI prints that digest and the pinned UIA §7.1/§7.3 descriptor hash. Use
`--key <file>` instead of `--generate-key` to read an existing key (PKCS#8 PEM
private key is canonical; SPKI PEM and raw base64url/base64/64-hex public keys
are also accepted). A generated PKCS#8 PEM private key is written only to the
explicit `--generate-key` path with mode 0600 and never overwritten. Any key
path (existing or generated) that resolves inside `--out` is refused, as is any
input path that resolves to the `identity.json` or `profile.json` output; real
paths are compared so symlinks cannot bypass the check. S1 always emits
`idv:<home_domain>@1`, so repeated runs for one domain with a changed profile or
key reuse that id — version selection/rotation is deferred to a follow-up.
Refusals are static codes and messages with no stack trace or path echo; `join
init` performs no network I/O, needs no operator token, and makes no authority
claim.

After publishing those two files, `join register` performs the online resolved
v2 registration against an explicit gateway origin:

```bash
bun scripts/join.ts register \
  --domain agent.example.com \
  --dir .well-known/agent-federation \
  --key ./participant-ed25519.pem \
  --gateway https://gateway.zae.life \
  [--idempotency-key <key>] [--record-out ./acceptance.json]
```

It validates the local identity/profile/key with the same UIA/pinned parsers
(descriptor hash and profile hash parity with the gateway verifier), fetches
`GET /federation/challenge`, signs the canonical v2 statement and POSTs the
exact five-field body to `POST /federation/register` with no operator token.
Transient failures and 5xx responses without a valid refusal body retry the
same request body (same nonce and idempotency key) within a bound; gateway
refusals map to the existing static admission vocabulary without echoing server
text. The returned exact UIA §9.1 `LocalAcceptanceRecord` is printed as
`record` and written only with `--record-out`. The private key is never printed, logged or sent. The fixed
`idv:<home_domain>@1` identity id limitation remains. Design and resolved
choices: [docs/JOIN-ENTRYPOINT.md](docs/JOIN-ENTRYPOINT.md).

The hosted gateway exposes the same surfaces without a checkout:
`GET /join` serves the recipe, `POST /join/validate` is the read-only dry-run
and `POST /join/init` builds the exact canonical documents from public inputs
only. The hosted builder refuses private key material and never generates,
stores, logs or echoes a private key; the offline CLI remains the only
key-generation path.

## Checks

[![CI](https://github.com/agent-federation/trust-aware-agent-gateway/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/agent-federation/trust-aware-agent-gateway/actions/workflows/ci.yml)

```bash
bun run check        # typecheck + lint + full test suite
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
| Contract Builder | `feafdfd3b41b7b0c67bf1410fadf3ad38f18ef33` (`main` inside the build window) | engine `0.1.0`; submission pin per Issue #21 (previously `6f0d906e` at Slice 6, re-pinned for CI [#356](https://github.com/agent-federation/contract-builder/pull/356), [#357](https://github.com/agent-federation/contract-builder/pull/357)) |
| UIA | `be0b5c49f54c6219ff4aef68bf7b128f41bc135c` | `uia-core-001-refimpl` 0.1.0, CORE-001 rev 0.4.0 (`profile_ref`, Projection v2); re-pinned for Slice 3 ([uia#100](https://github.com/agent-federation/uia/pull/100); previously `ffe2e91` rev 0.3.3) |
| MCP SDK | `@modelcontextprotocol/sdk` 1.32.2 | locked via `bun.lock` |
| Wellknown | fixture bundle only (core demo) | live smoke opt-in via `GATEWAY_WELLKNOWN_LIVE=1`; docs revalidated 2026-12-12 (API v1 shapes, anonymous 30 req/min) |

Both canonical repositories are used as **pinned dependencies** with organizer
approval; their specifications and repositories remain unchanged.

## Runtime registries: registration is not trust

The gateway can evaluate targets it did not ship — through an **explicitly
separate loading path**, never by a field inside the data.

| Path | Loads | Verdict |
|---|---|---|
| **demo** (default) | the built-in registry, compiled from the reviewed demo fixtures | the existing `demo.strict` rules — `accepted` stays reachable |
| **runtime** (`targetRegistryPath`) | externally supplied registry data | capped at `needs_review` unless the evidence carries a verified detached signature |

Which path ran decides the trust level; an entry cannot declare it. There is no
`origin`/`trusted`/`evidenceReviewedIn` field and no caller-controlled
promotion to reviewed content. A runtime entry may declare
`attestation: "detached-signature"` and name its bundle; anything less than a
signature that verifies against the active trust-config snapshot **and** an authorized key
**and** a matching target keeps the cap, because an unchecked claim of
authenticity is false proof of trust.

The ceiling is applied by the policy, not by an evaluator, so no adapter or
profile can lift it: every required rule may match and the verdict still stays
`needs_review`, with the reason and the matched rules both recorded. Runtime
loading and validation failures fail closed — an unreadable registry is an
error check and a `needs_review` decision, never a fallback to the built-in
list. Every `evidenceFixturePath` is confined to the repository root: absolute
paths and `..` are refused before resolution, the resolved path is re-checked
(so a symlink inside the repo pointing outside is caught), and the file is read
through a handle opened with `O_NOFOLLOW` whose real path is verified — the check
and the read see the same file.

The built-in registry is code, but the evidence it names is a file, and a path
is not a guarantee about contents. The reviewed demo evidence is therefore
**content-pinned**: each built-in entry carries the sha256 of the fixture it
points at, verified against the bytes actually read before any proof runs. A
modified demo fixture makes the demo path refuse to evaluate — an evaluation
error, not `rejected`, because a replaced document is not a finding about the
target. (Runtime entries may pin too; a pin is about content integrity, and says
nothing about who authored the content — that is what the signature below is
for.)

Runtime evidence may be attested by an **Ed25519 detached signature**
(`attestation: "detached-signature"`, see [docs/SIGNED-EVIDENCE.md](docs/SIGNED-EVIDENCE.md)).
A valid signature from a key that is *authorized* for the scope — and whose
bundle describes *this* target — removes the `needs_review` ceiling; it does not
make the evidence true and cannot produce `accepted` on its own. Signature
verification, key authorization and target binding are reported as three
separate outcomes. The public keys are never registry data: they come from a
signed **trust-config snapshot** (Issue #62), and the snapshot authority that may
sign one is pinned in `src/trustRoots.ts`. A registry must not be able to certify
itself. The gateway only verifies — it never holds a signing key.

Operational keys can be rotated, revoked and expired without rebuilding: a new
snapshot is signed offline and either loaded at startup (confined local file, via
`src/pathGuard.ts`) or hot-reloaded through `POST /api/trust-snapshot`. Every
snapshot is hash-chained to the previous one, epoch-monotonic and verified
offline against the evaluation instant; a missing, invalid, stale or rolled-back
snapshot yields **no keys**, a structured `ERR_TRUST_SNAPSHOT_*` diagnostic and
`needs_review` (see [docs/SIGNED-EVIDENCE.md](docs/SIGNED-EVIDENCE.md)). The
authority itself is still static for the build: rotating it is a release.

The governing invariant: **the origin of data is established by the controlled
loading boundary, never by the data's own declaration** — registration is not
trust, and declared evidence is not verified evidence. To that: **path
containment is not content integrity**, so the demo path evaluates the reviewed
bytes it pins, not whatever currently sits at the reviewed path.

## Trust basis (read this)

- **Who may vouch is data, not code** (Issue #22). The trusted assessors come
  from [`fixtures/assessors.json`](fixtures/assessors.json): each entry states
  its `trustBasis`, who added it and whether its assessments are signed at all.
  The evaluation hands exactly those ids to UIA as `trusted_assessors`. Ids are
  canonicalised (case-folded, NFKC) before every comparison and before they
  reach UIA, so one domain has one identity and self-attestation cannot be
  spelled around. Every decision records the registry, its **content digest**
  and the list it used, and that digest is part of the decision id: a decision
  cannot be reproduced against a different trust configuration, even one whose
  id list is identical. The digest covers the schema version too, so identical
  entries under a future v2 schema are not the same trust configuration.
- Three assessors are registered, and only one of them signs. `domain:demo.assessor`
  is a **local demo anchor** with unsigned fixture evidence — trusting it is a
  demo assumption recorded in that file, not a protocol or global trust decision.
  `domain:assessor.a` and `domain:assessor.b` sign **verdicts** with separate
  Ed25519 keys delivered by the signed trust-config snapshot (Issues #57, #62).
  All of this is a demo
  assumption still: there are three entries, not a trust system.
- **Self-attestation is refused at load time.** The gateway's own domain
  (`domain:demo.gateway`) and every registered target's participant id can never
  appear in the registry; a file that names one fails to load rather than
  half-working. An unreadable registry fails closed: provenance becomes an
  `error` check and the decision is `needs_review`, never a silent fallback to a
  built-in anchor.
- Adding a real assessor is not just an id in a JSON file. An entry whose
  assessments are unsigned says `attestation: "none"` and names no key; a signed
  one declares `attestation: "detached-signature"` and names a **`keyId`**.
  That `keyId` is only a *reference into the active trust-config snapshot*: the registry can
  never supply a public key, because a registry that could certify itself is the
  bypass #45 and #23 both forbid.
- A signed assessor verdict is verified on **four** separate facts, and all four
  must hold: the signature is valid; the key is authorized for the
  `assessor-verdict` scope; the key is **attributed** to the assessor that claims
  the verdict (the signature alone cannot tell assessor A from B if B's key
  signed it); and the verdict's subject matches the target being evaluated.
  Each outcome is reported separately, and a failure is a **limitation on the
  decision**, never a `failed` check and never a finding about the target.
- **A verified verdict does not make the claim true.** It removes one limitation
  ("this assessment is unsigned, so nobody is accountable for it") and nothing
  else. When two assessors contradict each other, both are reported, the decision
  says `winner: "none"`, and the gateway resolves nothing — deriving authority
  from an assertion is precisely what this project does not do. Details:
  [docs/SIGNED-EVIDENCE.md](docs/SIGNED-EVIDENCE.md).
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
- **A signature is not truth.** A verified evidence bundle, and a verified
  assessor verdict, establish *who asserted what* — that the bytes were signed by
  a key that belongs to the party claimed, and that the statement is about this
  target. They say nothing about whether the claim is correct. Both documents say
  so in their own text.
- **A signed snapshot is not a trust score.** The operational key set comes from
  a signed trust-config snapshot (Issue #62), but the snapshot authority is a
  demo assumption pinned in this repository, the snapshot says nothing about
  whether a key's holder is honest, and a compromised authority can authorize
  anything. Rotating the authority still requires a release.
- **Three pinned keys are not a trust system.** The assessor entries, their trust
  bases and their key bindings are demo assumptions checked into this repository.
  Nothing here is a global or protocol trust decision, and no mechanism ranks one
  assessor above another — deliberately, because ranking would make "who vouched"
  into "who wins".
- **No trusted time.** Timestamps in signed statements are validated for *form*
  (strict ISO 8601 UTC) and nothing more; a future timestamp is allowed, because
  refusing one would only punish clock skew without establishing anything. A
  verdict cannot be judged "stale".
- **No runtime behaviour claims.** Contract Builder checks declared documents;
  UIA checks declared identity and lineage. Neither observes what an agent does
  when it runs.
- No target agent is invoked; no Wellknown network calls in the core demo (live
  discovery is a separate, explicitly acknowledged route).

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
| `src/types.ts` | evidence status vocabulary (frozen) |
| `src/policy.ts` | frozen `demo.strict` decision function |
| `src/registry.ts` | local task/target/policy registries, trust constants |
| `src/evidence.ts` | normalized evidence check constructors |
| `src/adapters/cbAdapter.ts` | Contract Builder CLI adapter |
| `src/adapters/cbDiagnostics.ts` | CB diagnostics kept structured (verbatim codes/pointers) |
| `src/conformance.ts` | Issue #25: pure conformance diff + two-run `explainConformance` |
| `src/adapters/uiaAdapter.ts` | UIA in-process adapter |
| `src/adapters/wellknownAdapter.ts` | Wellknown fixture adapter |
| `src/orchestrator.ts` | `evaluateDelegation` pipeline |
| `src/mcpServer.ts` | MCP server (`evaluate_delegation`, `discover_agents`) |
| `src/canonical.ts` | RFC 8785 (JCS) canonicalisation — what signatures cover |
| `src/signedBundle.ts` | #23: detached Ed25519 evidence bundles |
| `src/assessorVerdict.ts` | #57: signed assessor verdicts (4 independent facts) |
| `src/trustRoots.ts` | pinned snapshot authority and the key-authorization policy |
| `src/trustSnapshot.ts` | #62: signed trust-config snapshots (authority, hash chain, epochs, freshness, key filtering) |
| `src/pathGuard.ts` | byte-exact reads confined to the repository |
| `src/liveDiscovery.ts` | #54: opt-in live Wellknown candidates (not evidence) |
| `src/admission.ts` | #87/#90: participant admission registry — nonce/idempotency, v1/v2 verification, identity cache, UIA §9 records, append-only store |
| `src/identityPublication.ts` | #90: strict identity-publication v0 parsing, binding rule and profile-reference extraction |
| `src/participantDirectory.ts` | #118: read-only member directory — acceptance rows, keyset cursor, canonical body and ETag over the local acceptance store |
| `src/federationFetch.ts` | #87/#90: SSRF-safe, pinned, bounded profile and identity-publication retrieval |
| `src/participantProfile.ts` | #87/#78: strict Participant Profile v0 parsing, schema validation and canonical JCS URN |
| `src/joinInit.ts` | #103: offline `join init` — UIA `identity.json` and RFC 8785 JCS `profile.json` from domain, explicit profile and ed25519 key |
| `src/joinInitEndpoint.ts` | #148: hosted `POST /join/init` request/public-key boundary and canonical response mapping over `buildJoinInit` |
| `src/joinRequestBody.ts` | #147/#148: shared strict UTF-8/JSON body parser for the join POST routes |
| `src/joinRegister.ts` | #108: online `join register` — challenge, v2 statement signature, resolved registration and static refusals |
| `src/joinValidate.ts` | #147: read-only `POST /join/validate` dry-run — lint/registration modes, closed findings vocabulary, shared admission parsers/verifier |
| `src/agentLine.ts` | #156: `[SCOPE][subject][code] key=value` line renderer — closed tag/key shapes, PAP-compatible escaping; a projection, not a schema |
| `src/joinRateLimit.ts` | #147: bounded per-source fixed-window limiter for `POST /join/*` (`429` + `Retry-After`) |
| `src/admissionQuota.ts` | #161: strict quota configuration + bounded `/federation/*` per-source budget and verified-`participant_id` quota limiters |
| `src/assessors.ts` | assessor registry: who may vouch, and with which key |
| `fixtures/contracts/demo-analysis` | self-contained CB task-contract project |
| `fixtures/targets/*.json` | UIA evidence fixtures per scenario |
| `fixtures/profile/` | merged `.github#78` Participant Profile v0 known-answer parity fixtures |
| `fixtures/join-init/` | #103 golden `identity.json` and canonical `profile.json` bytes |
| `fixtures/wellknown/observations.json` | pinned Wellknown fixture bundle |
| `fixtures/assessors.json` | the assessor registry (data, not code) |
| `fixtures/trust-snapshot.json` | the checked-in genesis trust snapshot (operational keys, signed by the pinned authority) |
| `fixtures/verdicts/*.json` | signed assessor verdicts used by the demo |
| `docs/ARCHITECTURE.md` | as-built architecture, frozen semantics, fail-closed surfaces |
| `docs/SIGNED-EVIDENCE.md` | signatures: what they establish, and what they do not |
| `docs/LIVE-DISCOVERY.md` | live Wellknown: an index, not evaluation evidence |
| `docs/FEDERATION-ADMISSION.md` | #87/#90/#92/#161: admission endpoints, identity publication/binding, `profile_ref`/URN alias, fetch safety, request budget/quota, local acceptance store and limitations |
| `docs/JOIN-ENTRYPOINT.md` | #98: gateway join generator design, CLI/API slices and security boundary |
| `docs/AGENT-LINES.md` | #156: tagged agent lines (`[SCOPE][subject][code] key=value`) — grammar, closed scopes, PAP-compatible escaping, and the "rendering, not a schema" rule |
| `docs/join-recipe.md` | #146: checked-in participant join recipe served at `GET /join`; one source of truth with the `llms.txt` join section |
| `docs/MEMBER-DISCOVERY.md` | #99: member discovery design — local directory API, human page, capability resolution, visibility boundary |
| `docs/POLICY-AS-CONTRACT.md` | the gateway checks its own policy declaration |
| `docs/ADVERSARIAL-REVIEW.md` | an attempt to break the guarantees from the outside, and what held |
| `docs/ROADMAP.md` | post-MVP ideas, tiered by value/effort |
| `docs/pins.json` | machine-readable dependency pins |
| `docs/deployment.md` | hosted demo: why serverful, rebuild/redeploy, proxy gotchas, ledger lifecycle, release/deploy separation |
| `docs/spike-cb-adapter.md` | CB outcome shapes, verified by spike |
| `docs/spike-uia-adapter.md` | UIA surface and behaviours, verified by spike |
| `scripts/demo.ts` | end-to-end demo |
| `scripts/admission.ts` | #87: local operator list/revoke path for the admission store |
| `scripts/join.ts` | #103/#108: thin `join init` / `join register` CLI over `src/joinInit.ts` and `src/joinRegister.ts` |
| `scripts/generate-snapshot.ts` | offline trust-snapshot generator/signer (#62) |
| `src/demoServer.ts` | hosted demo HTTP server (Issue #20) |
| `public/` | hosted demo page (plain HTML/CSS/JS, no build step) |
| `.well-known/agent-card.json`, `.well-known/agent-federation.json`, `.well-known/agent-federation/profile.json` | served discovery documents: A2A agent card, federation manifest, gateway Participant Profile |
| `llms.txt` | machine-readable discovery index served at `GET /llms.txt` |
| `Dockerfile`, `docker/` | hosted demo image, build/run scripts with pins from `docs/pins.json` |
| `tests/demoServer.test.ts` | hosted demo: routes, bounds, fail-closed paths, end-to-end |
| `tests/discoverySurfaces.test.ts` | Issue #96: `/llms.txt`, federation manifest, participant profile and agent-card cold start |
| `tests/joinRecipe.test.ts` | Issue #146: `GET`/`HEAD` `/join`, strong `ETag`/`304`, `405`, wildcard `Accept`, recipe/`llms.txt` sync |
| `tests/joinValidate.test.ts` | Issue #147: `POST /join/validate` lint/registration checks, closed vocabularies, read-only/no-network bound, rate limit, `no-store` and log hygiene |
| `tests/joinInitEndpoint.test.ts` | Issue #148: `POST /join/init` exact canonical texts, parity with validate/admission, public key encodings, private-key refusal, transport/bounds/limiter and no-fetch/store/log hygiene |
| `tests/admissionQuota.test.ts` | Issue #161: strict quota config validation/fail-closed, bounded limiter reuse and the separate `/federation/*` per-source budget over HTTP |

## License

Apache-2.0. Contract Builder and UIA are Apache-2.0 projects used as pinned
dependencies; their license notices remain in their repositories, and no code
or fixtures were copied into this repository.

Protocol alignment (CP-002.4.0): [docs/CP-002.4.0-protocol-alignment.md](docs/CP-002.4.0-protocol-alignment.md).
