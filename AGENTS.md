# AGENTS.md — working guide for AI maintainers

This repository is maintained primarily by AI agents; human review is
spot-checking, not a guarantee. Read this file before changing anything.

## What this project is

A verifiable, explainable gateway for agent-to-agent delegation. MCP tools
`evaluate_delegation` (plus a hosted demo page over the same orchestrator) and
`discover_agents` (read-only, evidence-labelled candidates; never selects
targets) cover the surface. `evaluate_delegation` evaluates a proposed
delegation through three evidence domains — Contract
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

Detailed as-built map lives in `docs/ARCHITECTURE.md` (component map, status
vocabulary, conformance position, warnings contract, test layout). Short
version: `src/orchestrator.ts` is the pipeline; `src/adapters/` wraps the
pinned CB CLI and UIA library; `src/policy.ts` is the pure decision function;
`src/mcpServer.ts` the MCP surface; `src/demoServer.ts` the hosted demo;
`tests/` mirrors `src/`; `docs/pins.json` is the single source of pinned SHAs.
Read the relevant section of ARCHITECTURE.md before editing a module.

## Commands

Standard commands are in `README.md` ("Run the demo" / repo layout): Bun ≥ 1.4,
`bun run typecheck`, `bun run lint` (biome), `bun test` (scope to a file for
fast iteration), `bun run demo` (must end `DEMO PASS`). Pinned sibling
checkouts `../contract-builder`, `../uia` (override `GATEWAY_CB_ROOT` /
`GATEWAY_UIA_ROOT`). CI (`.github/workflows/ci.yml`) runs the same suite
against `docs/pins.json` SHAs plus a dispatch-only live smoke.

**Done** = typecheck + lint + relevant tests green, and `bun run demo` still
ends in `DEMO PASS` if you touched the pipeline, policy, adapters or fixtures.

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

- Submission pins are done (PR #41); issue #21 still needs the video and slides
  (deadline 2026-12-13 16:00 UTC).
- Closed: #35 — the pinned-checkout scoping rule lives in ci.yml comments and in
  "Pinned upstreams — gotchas" below.
- Open PRs: #39 (issue 24, `demo.strict.local_acceptance`), #40 (issue 22,
  assessor registry) — merge these before starting overlapping work.
- Tier-2 backlog: #23 signed evidence bundles, #24/#22 (in PR), #38 structured
  server logging with correlation IDs.
- RFC #29 (Two-Domain Trust Federation) — discussion only, NOT AUTHORIZED.

Check `gh issue list` / `gh pr list` before starting work; this list rots.
