# AGENTS.md — working guide for AI maintainers

This repository is maintained primarily by AI agents; human review is
spot-checking, not a guarantee. Read this file before changing anything.

## What this project is

A verifiable, explainable gateway for agent-to-agent delegation. One MCP tool,
`evaluate_delegation` (plus a hosted demo page over the same orchestrator),
evaluates a proposed delegation through three evidence domains — Contract
Builder, UIA identity/provenance, optional Wellknown observation — and returns
`accepted | rejected | needs_review` with source-labelled evidence.

The product is **the decision and its evidence**, not automation of authority.

## Non-negotiable invariants (frozen `demo.strict` v0)

These are the project's core claims. Violating any of them silently breaks the
product even when tests pass:

- The gateway **never issues authority, never invokes the target agent, never
  executes remote code** and never collapses evidence into a trust score.
- `accepted` only when **every** required rule is satisfied by evidence
  appropriate to it. `rejected` only on a **demonstrable** violation (a
  violation dominates an unestablishable rule). `needs_review` when a required
  condition cannot be established.
- **Missing evidence is never positive evidence.** Tooling failures map to
  `error`, never to a fabricated `failed`; `insufficient` covers missing or
  unverifiable required claims.
- Optional evidence (`checks.discovery_observation`, Wellknown) is
  **supplementary only**: it never satisfies identity/provenance rules, never
  flips the decision, and is recorded as a limitation when present.
- `explainConformance` (src/conformance.ts) is strictly **downstream of the
  policy**: it is not evidence, cannot produce `accepted`, and does not enter
  the audit ledger's decision fields.
- Operational failures of the gateway's own side effects (e.g. temp-workspace
  cleanup) go to `warnings` / `limitations` / stderr — never into `checks`,
  the policy input, the `decisionId` hash or the audit record.
- Evidence status vocabulary is frozen:
  `ok | failed | insufficient | unavailable | error | not_requested | unknown`.
- `demoServer` client contract: `publicReason()` returns a stable category —
  never echo internal exception messages (they name temp workspaces, the
  ledger, pinned checkouts) to clients. See issue #38 for the logging half.

If a change requires touching any of the above, it needs an explicit issue /
RFC first (see "Authorization" below) — do not weaken semantics inside an
unrelated PR.

## Authorization protocol

Features land only against an **issue that authorizes them** (see issues #5
"#9 "Implementation Authorization, Slices …"; #29 RFC explicitly says
"Implementation remains NOT AUTHORIZED" until accepted). Opening a PR? Reference
the authorizing issue in the body. New ideas → new issue with scope, tier and
frozen-boundary analysis, then wait for authorization.

## Repo layout

```text
src/
  orchestrator.ts        evaluateDelegation — the pipeline
  mcpServer.ts           MCP tool surface (evaluate_delegation, explain_conformance)
  registry.ts            checked-in registries: task_ref / target_ref / policy_profile
  policy.ts              pure decision function (demo.strict)
  evidence.ts, audit.ts  evidence records, decision id, audit ledger
  conformance.ts         Issue #25 explain-what-changed (run A vs run B + pure diff)
  demoServer.ts          hosted demo HTTP server (POST /api/evaluate)
  agent card / discovery / reviews   Issues #16/#15
  adapters/
    cbAdapter.ts         real CB CLI on a materialized temp workspace, --json --no-write
    cbDiagnostics.ts     structured diagnostics (frozen string[] stays unchanged)
    uiaAdapter.ts        real UIA library in-process
    wellknownAdapter.ts / wellknownLive.ts   fixture-backed / bounded live read
tests/                   bun test, mirrors src/
docs/
  ARCHITECTURE.md        as-built architecture — the detailed reference
  ROADMAP.md             tiered backlog; issues cite its sections
  pins.json              pinned SHAs (CB, UIA) — single source of truth
  deployment.md          hosted demo deployment
fixtures/                checked-in evidence fixtures; registries reference them
```

Deeper context before editing a module: `docs/ARCHITECTURE.md` (component map,
status-vocabulary mapping rules, conformance position, warnings contract).

## Commands

Requires Bun ≥ 1.4. Pinned upstream checkouts are expected as siblings
(`../contract-builder`, `../uia`); override with `GATEWAY_CB_ROOT` /
`GATEWAY_UIA_ROOT`.

```bash
bun install --frozen-lockfile
bun run typecheck   # tsc --noEmit
bun run lint        # biome check .  (formatter is biome, not prettier/eslint)
bun test            # full suite; scope a file: bun test tests/policy.test.ts
bun run demo        # expected to end with DEMO PASS (all three outcomes)
bun run demo:serve  # hosted demo server locally
```

"Done" = typecheck + lint + relevant tests green, and `bun run demo` still
ends in `DEMO PASS` if you touched the pipeline, policy, adapters or fixtures.
CI (`.github/workflows/ci.yml`) runs the same suite against the pinned CB/UIA
checkouts from `docs/pins.json` plus a dispatch-only live smoke.

## Pinned upstreams — gotchas

- `docs/pins.json` pins exact CB/UIA SHAs; bumping a pin is a deliberate,
  reviewable change (CI checkout and the hosted image both consume it).
- The pinned checkouts are **nested inside our workspace at CI time**. Do not
  let our gates leak onto them: scope `bun test` and `biome` to this repo's
  files only (this exact failure class is issue #35 — nested `biome.json`
  breaks `biome check .`, their specs collect and fail under our runner).
- CB runs happen on **materialized temp workspaces with `--no-write`**; nothing
  may write back into the repository, and temp dirs must be cleaned up.
- A CB run that fails without diagnostics cannot support a verdict →
  `inconclusive`/`unavailable`, never an empty diff or a guessed decision.

## Conventions

- TypeScript, ESM (`"type": "module"`), zod v4 for schemas. Keep the MCP
  response shape additive: new fields optional, existing fields unchanged.
- Fixtures are the honest ground truth: registry `baselineInvocation` must stay
  identical to the fixture's `invocation.yml` (a test enforces it).
- Public-facing texts (README, docs, card capability statements) must stay
  **honest**: no capability claims beyond what is implemented; limitations are
  stated, not hidden. This is part of the product (hackathon judges read it).
- Commit messages: Conventional Commits; PR titles reference the issue
  (`feat(policy): Issue 24 — …`).

## Current open threads (as of 2026-12-12)

- Deadline-driven: issue #21 — submission (pin submission SHAs, video, slides).
- Open PRs: #39 (issue 24, `demo.strict.local_acceptance`), #40 (issue 22,
  assessor registry) — merge these before starting overlapping work.
- Tier-2 backlog: #23 signed evidence bundles, #24/#22 (in PR), #38 structured
  server logging with correlation IDs.
- CI debt: #35 — pinned-checkout consumers must not inherit our test/lint gates.
- RFC #29 (Two-Domain Trust Federation) — discussion only, NOT AUTHORIZED.

Check `gh issue list` / `gh pr list` before starting work; this list rots.
