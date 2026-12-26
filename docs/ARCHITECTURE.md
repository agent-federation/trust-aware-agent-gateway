# Architecture — Trust-aware Agent Gateway (MVP as-built)

This document records the architecture **as implemented** (PRs #6–#34). For the
proposal history see Issue #2 (v0.2/v0.3) and the spike reports
([CB](spike-cb-adapter.md), [UIA](spike-uia-adapter.md)).

## One-paragraph summary

`evaluate_delegation` (MCP) receives a local `task_ref`, `target_ref` and a
proposed invocation; it resolves them against checked-in registries, runs a
real Contract Builder build/check of the declared task-contract project, runs
real UIA library operations for identity binding and the required lineage
proof, optionally attaches Wellknown discovery/observation context, applies
the frozen `demo.strict` policy, and returns `accepted | rejected |
needs_review` with source-labelled evidence. The gateway never invokes the
target agent and never issues authority.

## Component map (as built)

```text
evaluate_delegation (MCP, src/mcpServer.ts)
  └─ evaluateDelegation (src/orchestrator.ts)
       ├─ registries (src/registry.ts)          task_ref / target_ref / policy_profile
       ├─ CB adapter (src/adapters/cbAdapter.ts)      real CLI, temp workspace, --no-write
       ├─ UIA adapter (src/adapters/uiaAdapter.ts)    real library in-process
       ├─ Wellknown fixture/live (src/adapters/wellknown*)  optional, supplementary
       └─ demo.strict policy (src/policy.ts)          pure decision function

discover_agents (MCP, src/mcpServer.ts) — Issue #15, read-only discovery
  ├─ Wellknown live search (src/adapters/wellknownLive.ts)  ranked, evidence-labelled
  └─ demo surfaces (src/demoServer.ts)  /mcp (MCP over HTTP), /api/live-candidates

human review loop (src/reviews.ts) — Issue #18: operator verdicts recorded as
  local acceptance records consulted as explicit evidence by later evaluations

participant admission registry (src/admission.ts) — Issues #87/#90/#92/#161,
  separate from evaluate_delegation: GET /federation/challenge,
  POST /federation/register (v1 inline token-gated self_asserted + v2 resolved
  zero-step without the operator token), UIA §9.1 records + §9.3 lifecycle
  events in an append-only local store, discover_agents bounded read-only
  acceptance projection with identity_basis resolved/self_asserted; profile and
  identity-publication fetch via src/federationFetch.ts (HTTPS-only, pinned,
  bounded, no redirects), strict v0 profile parsing/canonical URN via
  src/participantProfile.ts and identity publication parsing/binding via
  src/identityPublication.ts; in-process `/federation/*` per-source request
  budget and post-proof verified-participant quota via src/admissionQuota.ts
  over the bounded limiter in src/joinRateLimit.ts (separate instance from
  `/join/*`)

discovery surfaces (Issue #96, served by src/demoServer.ts) — read-only
  /.well-known/agent-federation.json (control-plane manifest v0.1.0 core plus the
  participant profile URL, admission endpoints and demo caveat),
  /.well-known/agent-federation/profile.json (gateway Participant Profile v0) and
  /llms.txt; the agent card carries the same admission pair in `registration`

offline join init (src/joinInit.ts, scripts/join.ts) — Issue #103, S1, separate
  from the gateway runtime: participant-side generation of identity.json (UIA
  ParticipantRecord + IdentityVersionDescriptor with profile_ref) and RFC 8785
  JCS profile.json from a home_domain, explicit Participant Profile v0 and
  ed25519 key (loaded or locally generated); reuses the pinned UIA validators
  and §7.1/§7.3 descriptor hash, src/canonical.ts, src/participantProfile.ts and
  the fixed well-known URL rules; performs no network I/O, no register call, no
  operator token and claims no authority.

online join register (src/joinRegister.ts, scripts/join.ts) — Issue #108, S2,
  participant-side only: validates the S1 identity.json/profile.json/key
  (pinned UIA descriptor hash, binding, canonical profile hash and credential
  parity), fetches GET /federation/challenge, signs the canonical v2 statement
  through src/admission.ts and POSTs the exact five-field body to
  POST /federation/register with no operator token; bounded retry of the same
  idempotent request on transport/5xx failure, static refusal mapping from the
  existing admission vocabulary, exact UIA §9.1 LocalAcceptanceRecord validation
  and print/optional --record-out; contacts only the two fixed endpoints and
  claims no authority.

explainConformance (src/conformance.ts) — Issue #25, after the decision, on request
  ├─ CB run A: proposed invocation   (temp workspace, --no-write)
  ├─ CB run B: reference example     (same project, temp workspace, --no-write)
  └─ diffConformance (pure)          CB codes/locations → ordered deltas + hints
```

### Where conformance diffing sits (Issue #25)

`rejected` on the contract rule is turned into a direction by running the CB
project twice and diffing what CB reported in each run.

- **Input**: the same `taskRef` and proposed invocations; the reference example
  comes from the task registry entry (`baselineInvocation`, kept identical to
  the fixture's `invocation.yml` by a test).
- **Runs**: both go through the CB adapter (`runCbEvaluation`) on separate
  materialized temp workspaces, `--json --no-write`; neither writes into the
  repository, and both are cleaned up.
- **Run status**: each captured run is `ok`, `blocked`, `blocked_without_diagnostics`
  or `no_build_result`. A run that failed without reporting any diagnostic
  cannot support a verdict: the comparison is then `inconclusive`, with a
  `reason`, and `conformant` is always false. An empty diff from a successful
  run stays distinguishable from an unexplained failure.
- **Diff**: `diffConformance` is pure over two captured runs. Deltas are
  `rule_appeared | rule_cleared | rule_unchanged | document_missing`, ordered by
  kind then code, with codes counted once per distinct reported issue. Every
  finding carries CB's code, file, pointer and message verbatim, plus the
  invocation id taken from CB's JSON pointer; for CB's rule diagnostics
  (`pointer: ""`) the id is matched as a whole token in the message and the
  index is withheld when the match is ambiguous. Diagnostics without a code are
  reported under `unclassified` and never grouped as rules; one at error
  severity makes the comparison `inconclusive` (it is an unattributable
  failure, and its absence from the reference cannot be established).
- **Output**: `DelegationDecision.conformance?: { outcome, reason, baselineRef,
  baselineDescription, baselineFixturePath, proposed, baseline, diffs,
  conformant, digest, limitations, source, version }`, present only when it was
  requested and the contract check failed. `outcome` is `compared`,
  `inconclusive` or `unavailable`. The MCP tool exposes it through
  `explain_conformance: true` and appends the human-readable form to its text
  content; no existing response field changes.
- **Position in the pipeline**: strictly downstream of the policy. It is not
  evidence, is not policy input, cannot produce `accepted`, and does not appear
  in the audit ledger's decision fields. A run that produces no build result on
  either side yields `outcome: "unavailable"`, never an empty diff, and a
  workspace that cannot be materialized is an adapter `error` outcome, not an
  exception that would abort the evaluation.

## Operational warnings (not evidence)

`evaluateDelegation` keeps the raw CB run, not only the `EvidenceCheck` derived
from it, so an operational failure of the gateway's own side effects stays
visible in the **main policy path** as well:

- a workspace that cannot be removed is reported as `DelegationDecision.warnings`
  (`string[]`, absent when empty), and to stderr for an operator watching the
  MCP server; the conformance explanation reports it under `limitations` too;
- `warnings` never enter `checks`, `reasons`, `limitations`, the policy input,
  the `decisionId` (which hashes request + checks + decision only) or the audit
  ledger record, and the MCP response shape is unchanged;
- a cleanup failure never changes an outcome or a decision — it is not evidence
  about the contract.

CB diagnostics keep two representations: the frozen `EvidenceCheck.diagnostics`
(`string[]`, unchanged) and, on the run result, the structured entries the diff
reads (`src/adapters/cbDiagnostics.ts`). Neither is inferred from the other.

| Evidence domain | Source | What it proves | What it never proves |
|---|---|---|---|
| `checks.contract` | Contract Builder CLI (pinned SHA) | consistency of the declared task-contract project and the declared invocation document | runtime behavior of any agent |
| `checks.identity` | UIA `validateIdentityVersionDescriptor` + binding check | the presented identity version matches the local target binding | honesty, runtime behavior |
| `checks.provenance` | UIA `buildLineageGraph` + `evaluateBinding` | the required lineage proof holds under the frozen policy | semantic truth, authorization |
| `checks.discovery_observation` | Wellknown fixture or bounded live read | operational context (liveness, record control) | identity, safety, authorization |

## Evidence status vocabulary (frozen)

`ok | failed | insufficient | unavailable | error | not_requested | unknown`

Mapping rules that the tests enforce:

- `failed` requires a demonstrable violation (completed CB diagnostics, UIA
  boundary rejection, cycle breaking the required proof); tooling failures map
  to `error`, never to a fabricated `failed`;
- `insufficient` covers missing/unverified required claims, no applicable
  trusted assessment, unresolved parents blocking the required proof;
- optional evidence (`discovery_observation`) never affects the decision and is
  recorded as a limitation when present.

## Target registry: two loading paths (Issue #45)

`src/targetRegistry.ts` holds the built-in registry as **code** (the reviewed
demo fixtures) and loads a **runtime** registry from a file. The loader that ran
is what establishes the data's origin:

- demo path (default): built-in entries, existing rules, `accepted` reachable;
- runtime path (`targetRegistryPath`): entries are capped at `needs_review` by
  the policy (`VerdictCeiling` in `src/policy.ts`) unless their evidence is
  verified by a detached signature (below), and fail closed if the registry
  cannot be read — never falling back to the built-in list.

Built-in entries also pin the **sha256 of their evidence fixture**
(`evidenceDigest`), verified over the bytes read by `readTargetEvidence` before
the proof runs: the registry is code, the evidence is a file, and only a digest
ties the two. A mismatch is an `error` and withholds the proof — never
`rejected`.

Evidence may additionally be attested by a detached Ed25519 signature
(#23): `src/signedBundle.ts` verifies the JCS-canonicalised payload
(`src/canonical.ts`), the operational key set comes from a signed trust-config
snapshot (#62, `src/trustSnapshot.ts`) whose authority is pinned in
`src/trustRoots.ts`, and the orchestrator checks the bundle's target context
before the proof runs. Verification, key authorization and target binding are
separate outcomes; only all three together lift the runtime ceiling. Details and
key-management limitations: `docs/SIGNED-EVIDENCE.md`.

### Trust configuration (Issue #62)

Two tiers: `src/trustRoots.ts` pins only the snapshot authority key(s); the
operational keys (target-evidence and assessor-verdict scopes) live in
`fixtures/trust-snapshot.json`, a JCS-canonicalised document signed with DSSE v1
PAE framing (`tagw.trust-config-snapshot.v1`). Verification is offline and
deterministic against the evaluation instant: boundary validation, authority
authorization, Ed25519 signature, `previous_snapshot_digest` chain continuity,
strictly monotonic `epoch`, `[issued_at, expires_at]` freshness, then revocation
and per-key validity-window filtering. Any failure yields no keys and one of
`ERR_TRUST_SNAPSHOT_{MISSING,INVALID,STALE,ROLLBACK}`, which caps the decision at
`needs_review` (a demonstrable violation still dominates) and never falls back
to an older or built-in key set. The snapshot digest is part of `decisionId`;
the accepted head is persisted in the audit ledger (decision records and
dedicated head records share one chain), so rollback protection survives a
restart. `POST /api/trust-snapshot` hot-reloads a verified snapshot; the head is
durable before the in-memory swap, and evaluations capture the snapshot at
admission so a reload cannot change one mid-flight.

No entry field declares its own origin or trust. `src/pathGuard.ts` confines
every `evidenceFixturePath` to the repository root (absolute/`..` refused before
resolution, realpath re-checked afterwards, read through an `O_NOFOLLOW` handle
whose real path is verified), so the registry cannot become a file-read
primitive or a TOCTOU escape.

## Decision semantics (frozen `demo.strict` v0)

- `rejected` — a required rule is demonstrably violated; a violation dominates
  an unestablishable rule.
- `needs_review` — no violation, but a required rule cannot be established.
- `accepted` — every required rule satisfied by evidence appropriate to it.

Assessment policy: which assessors may vouch is **data**, read from the local
assessor registry (`fixtures/assessors.json`, Issue #22) and handed to UIA as
`trusted_assessors`. Today the registry holds one entry, the non-self demo
anchor `domain:demo.assessor`; adding, removing or re-basing a trust anchor is a
reviewed commit to that file, not a code change. The registry refuses self-
attestation (the gateway's own domain and every registered target's participant
id can never be assessors — ids are case-folded first, so spelling cannot get
around it) and fails closed if it cannot be read. The registry's identity —
schema version plus content — is part of the decision id, so a decision is bound
to the exact trust configuration it was made under. Required
claims `claim:target_binding`,
`claim:lineage_continuity`; disallowed verified claims `PARENT_UNRESOLVED`,
`CYCLE_DETECTED`; **no `conflictPredicate` in v0** (CONTESTED unreachable by
design). Cycles and unresolved parents outside the required proof are graph
facts recorded as limitations only.

## Profile semantics (Issue #24: optional `demo.strict.local_acceptance` v0.1)

The profile's semantics are data in `src/registry.ts`, consumed only by the
provenance path (`applyAcceptanceUpgrade` in the UIA adapter). The decision
math in `src/policy.ts` is identical for both profiles. Selecting it per
request goes through the existing `policyProfile` request field — no new MCP
tool.

| Dimension | `demo.strict` v0.1 (frozen) | `demo.strict.local_acceptance` v0.1 |
| --- | --- | --- |
| Acceptance path | implicit: hardcoded `ACTIVE`-only policy in the adapter | explicit: registry profile data |
| Accepting domain | record's own domain echoed into the query | `domain:demo.gateway`, mismatches reported by UIA |
| Context scope | `delegation:evaluate_delegation:v0` | same, from profile data |
| Subject binding | exact identity version | exact identity version |
| Applicable lifecycle states | `ACTIVE` | `ACTIVE`, `REINSTATED` (UIA §9) |
| `SUSPENDED` | not applicable (hardcoded) | not applicable — documented conservative choice; suspension pauses until explicit `REINSTATED` |
| `REVOKED` / `EXPIRED` | not applicable | terminal, never applicable; transitions via UIA `applyLifecycle` under the profile's transition table |
| Temporal basis | `published_at` | `DECIDED_AT` (the record's `decided_at`) |
| Grounding policy | every grounding id present in the evaluation, non-empty | same rule, named `ALL_GROUNDED_IN_EVALUATION`; the only supported variant — any other value in profile data fails closed (records are never evaluated, never upgrade) |
| Upgrade allowed | `insufficient` → `ok` only | `insufficient` → `ok` only; never overrides `failed`/`error`/`unavailable` |
| `POLICY_REQUIRED` / `NOT_APPLICABLE` | never positive evidence | never positive evidence, on any layer; `POLICY_REQUIRED` keeps the decision at `needs_review` — a missing applicability policy never makes the profile softer |

`demo.strict` behaviour is pinned unchanged by regression tests: the legacy
path upgrades an `ACTIVE` record with grounding exactly as before Issue #24.

The profile remains a Human+Tech surface, not an authorization mechanism: an
operator acceptance record is a local, source-labelled evidence artifact
(`source: operator-review`) that supplements missing assessment evidence. It
grants no authority, satisfies no identity rule, is never self-attestation
(the accepting domain is the gateway's local demo anchor), and every decision
that used it remains explainable, audited and revocable through the UIA
lifecycle.

## Participant admission registry (Issues #87/#90/#92, Slices 1-3)

Separate verifier-only path: it never issues authority, never holds a signing
key and never affects `evaluate_delegation`, its decision vocabulary or the
evidence statuses. It validates UIA `ParticipantRecord`/`IdentityVersionDescriptor`
records structurally, verifies an ed25519 proof-of-possession signature over
the RFC 8785 canonical statement (including the UIA §7.1/§7.3 descriptor hash),
adopts CORE-001 Rev 0.4.0 `profile_ref` with the legacy `declared_protocols`
URN alias during the deprecation window (removed in the next major revision of
UIA-CORE-001; both present is rejected; descriptors without `profile_ref` stay
on Projection v1), and
fetches the Participant Profile v0 from the participant's `home_domain` with
HTTPS-only resolve-then-pin SSRF protections, strict JSON/schema validation,
RFC 8785 JCS canonical hashing and size/time/content-type bounds. Slice 2 adds
the resolved v2 path: publication fetch from
`/.well-known/agent-federation/identity.json` through the same fetch envelope,
pilot binding (host, `home_domain`, `participant:<home_domain>`, record and
descriptor ids), v2 canonical signing statement, single profile reference
(`profile_ref` or the legacy URN alias), and
bounded 300 s positive / 60 s negative identity caches (expired entries swept,
deterministic FIFO eviction, collapsed caller-facing fetch failures with precise
operator-log only); resolved v2 registration needs
no operator token while inline v1 stays token-only and `self_asserted`. It
persists exact UIA §9.1 `LocalAcceptanceRecord` plus §9.3 lifecycle events in
append-only JSONL with a commit-intent log for crash-consistent
supersession/revocation, an in-process commit lock and a single-writer
store-directory constraint; gateway-local discovery projection metadata
(`identity_basis`, publication URL/digest, resolution time) lives in a separate
append-only sidecar and never adds fields to the §9.1 record; registration-time
visibility metadata (`public | unlisted`, default `unlisted`, Issues #123 S4a
and #124 S4b) is append-only local metadata in `visibility.jsonl`, never in the
signed v2 statement and never on the §9.1 record; an unlisted re-registration
opts an existing acceptance out (appending `unlisted` for the same
`subject_version_id` and a participant-level hide for older identity versions)
without a new record or §9.3 event, and the member directory lists only
`public` post-field records while pre-field records keep the basis-derived rule
unless opted out. Nonces (120 s,
single-use, atomic, bounded), idempotency and identity caches are in-process;
lifecycle revoke/supersede append events and never mutate the record;
`discover_agents` exposes a bounded latest-N projection with total count; the
operator list/revoke path is `scripts/admission.ts`. Issue #161 adds in-process
resource guards (no authority or record fields): a shared `/federation/*`
per-source fixed-window budget (default 30 requests/60 s, separate from the
`/join/*` limiter; `429 too_many_requests` before body/nonce work) and a
verified-`participant_id` quota for the v2 resolved path (default 10 verified
attempts/3600 s, charged only after proof of possession and before profile
resolution/fetch/commit; `429 admission_quota_exceeded`, reserved nonce
consumed, nothing written; v1 operator path excluded). Strict JSON config
(fail-closed on malformed, defaults `30/60 s` and `10/3600 s`) via server/registry
options or the `GATEWAY_ADMISSION_QUOTA_CONFIG` file; buckets reset on restart.
See [docs/FEDERATION-ADMISSION.md](FEDERATION-ADMISSION.md).

## Determinism and reproducibility

- the demo pins the evaluation instant to the Wellknown fixture bundle, so
  freshness is reproducible;
- `decisionId` = sha256 over the canonicalized request + checks + decision;
  it binds a decision to its inputs and is not a trust token;
- pins live in `docs/pins.json` (Bun, CB SHA, UIA SHA, MCP SDK); the exact
  submission SHAs are re-selected at the start of the official build window;
- the conformance diff is a pure function of the two CB runs: canonically
  ordered, no paths or timestamps in it, and `conformanceDigest` is stable
  across runs and across a changed diagnostic order.

## Fail-closed surfaces

- unknown registry references → `needs_review` with `resolutionErrors`;
- adapter exceptions inside the MCP tool → `isError` response with
  `decision: needs_review`;
- missing required evidence → never `accepted` (invariant-tested).

## Integration boundaries

- Contract Builder and UIA are **pinned external dependencies**; canonical
  repositories remain unchanged (no PRs into them from this project).
- The CB integration is the documented CLI JSON boundary (`--spec <temp>
  --json --no-write --allow-executable-profile --renderer-module …`);
  `--allow-executable-profile` is consent to execute pinned, reviewed profile
  code, not sandboxing.
- The UIA integration is an in-process import of the pinned checkout
  (`GATEWAY_UIA_ROOT` / walk-up default); no invented service endpoints.
- Wellknown live access is strictly opt-in (`GATEWAY_WELLKNOWN_LIVE=1`), HTTPS
  with host allowlist, 2-request budget, 10s timeout, 512KB cap, GET-only,
  no keys. The core demo is network-free.

## Test layout

| Suite | What it locks down |
|---|---|
| `tests/policy.test.ts` | the full decision matrix (A1, R1–R4, N1–N5) and policy invariants |
| `tests/adapters/cbAdapter.test.ts` | CB classification tiers + real runs + temp-workspace hygiene |
| `tests/adapters/uiaAdapter.test.ts` | real-library proof evaluation across the acceptance matrix |
| `tests/adapters/wellknownAdapter.test.ts` | fixture states + policy-level liveness invariants |
| `tests/adapters/wellknownLive.test.ts` | bounded-fetch contract + live-gated integration test |
| `tests/liveDiscovery.test.ts` | live-candidates route, switch isolation, MCP over HTTP |
| `tests/conformance.test.ts` | Issue #25: pure diff (determinism, verbatim, ordering, no invented codes) + real two-run explanation |
| `tests/orchestrator.test.ts` | end-to-end decisions and response invariants; conformance is additive to them |
| `tests/mcpServer.test.ts` | MCP protocol surface (`evaluate_delegation`, `discover_agents`) over InMemoryTransport |
| `tests/demoServer.test.ts` | hosted-demo API contract (routes, sanitisation, ledger-append timing, slot accounting) |
| `tests/agentCard.test.ts` | agent-card honesty: declared capabilities match what is implemented; admission endpoints named |
| `tests/discoverySurfaces.test.ts` | Issue #96: `/llms.txt`, federation manifest, participant profile, cold start to `/federation/challenge` |
| `tests/audit.test.ts` | append-only ledger: record shape, chain hash, verification verdict |
| `tests/discovery.test.ts` | `discover_agents` evidence labelling and discovery-is-not-selection boundary |
| `tests/reviews.test.ts` | human review loop: `needs_review` verdict → local acceptance record (Issue #18) |
| `tests/trustSnapshot.test.ts` | #62: boundary validation, DSSE PAE preimage, authority, chain/epoch/rollback, freshness, revocation and validity windows, fail-closed decisions, decision identity, hot reload and persisted head |
