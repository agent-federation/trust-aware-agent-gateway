# Roadmap — ideas to strengthen and extend the gateway

Post-MVP ideas, ordered by (hackathon value ÷ effort). Each keeps the frozen
invariants: separate evidence domains, fail-closed decisions, no authority
issuance, no target invocation.

## Tier 1 — high value, small effort — **all shipped** (keep for history)

### 1. `discover_agents` as a second MCP tool — **implemented** (Issue #15, PR #32)
Wellknown live search is already implemented (`wellknownLive.ts`); expose it as
a read-only discovery tool returning ranked candidates **with evidence labels**
(declared/derived/observed/record-control). Discovery stays strictly separate
from evaluation: candidates are context for a human, never selected as targets
by the gateway. Small effort, big demo value ("the gateway can find agents but
refuses to bless them").

### 2. Agent Card submission / interop — **implemented** (Issue #16, PR #33)
Wellknown publishes `agent-card.json` conventions. Publish our own agent card
so other agents can discover the gateway itself — the gateway becomes a
participant in the ecosystem it evaluates.

### 3. Decision audit trail (gateway-local, CORE-002-flavored) — **implemented** (Issue #17, `src/audit.ts`)
Append-only local ledger of decisions: `decisionId`, evidence references,
policy revision, timestamps. Enables "why did the gateway decide differently
yesterday?" and gives the Human+Tech track a concrete artifact: an operator
can audit every decision without trusting the gateway's memory.

### 4. Human review loop closure — **implemented** (Issue #18, `src/reviews.ts`)
`needs_review` → operator verdict → recorded as a **local acceptance record**
(UIA `LocalAcceptanceRecord`, already exported by the pinned library) that
subsequent evaluations consult as explicit, source-labelled evidence. This
completes the Human+Tech story: human judgment enters the pipeline as first-
class evidence, not as an invisible override.

### 5. CI on GitHub Actions — **implemented** (Issue #19, PR #34, `.github/workflows/ci.yml`)
Started as local checks; see the workflow for the as-built pipeline. One workflow: checkout + `bun install
--frozen-lockfile` + `bun test` with CB/UIA cached at pinned SHAs. Makes the
repo trustworthy to judges at a glance.

## Tier 2 — medium effort, protocol-deepening

### 6. Second assessor / assessor registry — **mechanism done (#22); trust system still open**
What exists is the *mechanism*: `fixtures/assessors.json` with validated
`trustBasis`/`addedBy`/attestation/key, canonical (case-folded) ids, refused
self-attestation, a content digest bound into the decision id, and fail-closed
loading. The evaluation reads its ids as `trusted_assessors`.

That is **not** an independent trust system yet, and should not be read as one:
there is exactly one registered assessor, it is the demo anchor, and its
evidence is unsigned (`attestation: "none"`). The registry makes the assumption
visible and auditable; it does not make it true.

**Implemented (Issue #57):** a second assessor with its own pinned key signs
verdicts about a target's claims, and a decision reports *which* assessor vouched
and for what. Signature, key scope and subject binding are separate outcomes; a
verification failure is a limitation, never a finding about the target. Two
assessors that disagree are both reported and the gateway resolves neither — see
`docs/SIGNED-EVIDENCE.md`.

What this still is **not**: a trust *system*. There are two demo assessor keys
(delivered by the signed trust snapshot, so rotation and revocation are now
possible, Issue #62), and no policy that makes one assessor outrank another.

### 6b. Runtime task/target registries — **Phase 1 and 2 implemented (Issues #45, #23)**
The built-in registry is code and the runtime registry is file-loaded through a
separate path. Phase 1 capped every runtime entry at `needs_review` because its
evidence was declared, not verified.

Phase 2 landed with #23: a runtime entry may now declare
`attestation: "detached-signature"`, and the ceiling is lifted only when the
bundle's signature verifies against a key in the active trust-config snapshot,
that key is authorized for the scope, and the bundle describes this very target
(`src/signedBundle.ts`, `src/trustSnapshot.ts`). A failure keeps the cap and is
an `error`, never a `rejected`. See `docs/SIGNED-EVIDENCE.md`.

### 7. Signed evidence bundles — **implemented for target evidence (Issue #23)**
Target evidence can be attested by a detached Ed25519 signature over an RFC 8785
(JCS) canonical payload; verification, key authorization and target binding are
three separate outcomes, and only all three together remove the runtime verdict
ceiling. Keys are delivered by a signed trust snapshot (authority pinned in
code), never supplied by a registry.

What is **not** done, and should not be read into it:

- a signature says "these bytes were signed by this key". It does not make
  evidence true, and it does not by itself produce `accepted`;
- assessor verdicts are not yet signable — that is the remaining half of #6;
- multi-signature is not supported, and the snapshot authority itself is static
  for the build: rotating it still requires a release (`docs/SIGNED-EVIDENCE.md`
  states this and the operational consequence);
- Wellknown's keyed task receipts (`POST /receipts/verify`) need network access
  and remain unused; the core demo is network-free by design.

### 7b. Trust-config snapshots — **MVP implemented (Issue #62)**

Operational keys are no longer compiled in. `src/trustRoots.ts` pins only the
snapshot authority; a JCS-canonicalised, DSSE-PAE-signed snapshot carries the
keys, their scopes and validity windows plus a revocation list. Verification is
offline against the evaluation instant, hash-chained and epoch-monotonic, and
any failure yields no keys and a structured `ERR_TRUST_SNAPSHOT_*` code instead
of a fallback. The snapshot digest is part of `decisionId`, and the accepted
head is persisted in the audit ledger so rollback protection survives restarts.
`POST /api/trust-snapshot` hot-reloads a verified snapshot.

Deferred to the full RFC #29 design: a contiguous revocation journal with a
signed head statement, clock-correction witness overlays, and historical
key-validity replay at past instants.

### 8. `demo.strict.local_acceptance` profile — **implemented (Issue #24)**
UIA §9 Local Acceptance semantics (accepting domain, context scope, grounding
assessments, temporal basis, lifecycle + applicability policies) as an optional
stricter profile, scoped exactly as issue #5 decision 5. The profile's semantics
are declared as data in the registry, and human review records feed it as
`LocalAcceptanceRecord`s; they may satisfy an *insufficient* provenance rule and
never override a failed or errored one.

### 9. Contract-conformance diffing — implemented (Issue #25)
Two CB builds (proposed invocation vs reference example) → explain **what
changed** in conformance terms (which profile rules newly fail). Turns
`rejected` from a verdict into actionable diagnostics for the delegating agent.
As built: `src/conformance.ts` (`diffConformance` pure, `explainConformance`
two `--no-write` runs), attached to `evaluate_delegation` as an optional
`conformance` field via `explain_conformance: true`. Deliberately not included:
auto-fix, and a separate MCP tool.

## Tier 3 — bigger swings (post-hackathon)

### 10. Policy profiles as declared CB projects
"Policy-as-contract": express `demo.strict` itself as a declared CB project so
policy changes produce deterministic artifacts with build identity — the
gateway would then verify its own policy the same way it verifies task
contracts. Meta and on-brand.

### 11. Multi-target comparison
Evaluate the same delegation against several candidate targets and return a
ranked, evidence-labelled comparison with per-target limitations — an
"explainable delegation marketplace view" without ever auto-selecting.

### 12. UIA CORE-002/CORE-003 read-only surfacing
If the canonical UIA projects grow interaction-ledger (CORE-002) or authority
(CORE-003) modules, surface them read-only in evidence (never redefining their
semantics — the frozen boundary).

## Explicit non-goals (unchanged)

Universal trust scores, authority issuance, target invocation, dynamic
discovery inside the evaluation path, changes to canonical CB/UIA semantics.
