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

### 6. Second assessor / assessor registry
Replace the single demo anchor with an explicit local registry of assessors
(id → public key → trust basis note). Evaluates "who gets to vouch" as data,
not code. Prerequisite for any real-world claim.

### 7. Signed evidence bundles
Sign the target/assessment fixtures (UIA credentials or detached signatures)
so `needs_review`-derived human verdicts and trusted assessments are
cryptographically attributable. Natural synergy: Wellknown has signed task
receipts (`POST /receipts/verify`) — a delegation could reference a receipt as
evidence.

### 8. `demo.strict.local_acceptance` profile
Full UIA §9 Local Acceptance semantics (accepting domain, context scope,
grounding assessments, temporal basis, lifecycle + applicability policies) as
an optional stricter profile, exactly as scoped in Issue #5 decision 5.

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
