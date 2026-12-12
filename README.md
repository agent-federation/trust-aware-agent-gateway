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
- **needs_review** — assessment evidence removed; a live Wellknown observation
  is recorded as supplementary while provenance stays insufficient.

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
no runtime-behavior claims).

## Run as an MCP server

```bash
bun run start        # stdio MCP server exposing evaluate_delegation
```

The tool surface is `evaluate_delegation` plus the read-only `discover_agents`
(Issue #15). `needs_review` is a meaningful result and always explains why human
review is required. `evaluate_delegation` accepts `explain_conformance: true`
to attach the conformance diff described above.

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
| `src/adapters/cbDiagnostics.ts` | CB diagnostics kept structured (verbatim codes/pointers) |
| `src/conformance.ts` | Issue #25: pure conformance diff + two-run `explainConformance` |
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
| `docs/spike-cb-adapter.md` | CB outcome shapes, verified by spike |
| `docs/spike-uia-adapter.md` | UIA surface and behaviours, verified by spike |
| `scripts/demo.ts` | end-to-end demo |

## License

Apache-2.0. Contract Builder and UIA are Apache-2.0 projects used as pinned
dependencies; their license notices remain in their repositories, and no code
or fixtures were copied into this repository.
