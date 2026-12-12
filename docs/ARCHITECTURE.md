# Architecture — Trust-aware Agent Gateway (MVP as-built)

This document records the architecture **as implemented** (PRs #6–#13). For the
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
```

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

## Decision semantics (frozen `demo.strict` v0)

- `rejected` — a required rule is demonstrably violated; a violation dominates
  an unestablishable rule.
- `needs_review` — no violation, but a required rule cannot be established.
- `accepted` — every required rule satisfied by evidence appropriate to it.

Assessment policy: trusted assessor is the non-self demo anchor
`domain:demo.assessor`; required claims `claim:target_binding`,
`claim:lineage_continuity`; disallowed verified claims `PARENT_UNRESOLVED`,
`CYCLE_DETECTED`; **no `conflictPredicate` in v0** (CONTESTED unreachable by
design). Cycles and unresolved parents outside the required proof are graph
facts recorded as limitations only.

## Determinism and reproducibility

- the demo pins the evaluation instant to the Wellknown fixture bundle, so
  freshness is reproducible;
- `decisionId` = sha256 over the canonicalized request + checks + decision;
  it binds a decision to its inputs and is not a trust token;
- pins live in `docs/pins.json` (Bun, CB SHA, UIA SHA, MCP SDK); the exact
  submission SHAs are re-selected at the start of the official build window.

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
| `tests/orchestrator.test.ts` | end-to-end decisions and response invariants |
| `tests/mcpServer.test.ts` | MCP protocol surface (single tool) over InMemoryTransport |
