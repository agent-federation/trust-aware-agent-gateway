# trust-aware-agent-gateway

A verifiable, explainable gateway for agent-to-agent delegation (MVP).

Evaluates a proposed agent-to-agent delegation through three separate evidence
domains and an explicit local policy, returning `accepted`, `rejected` or
`needs_review` with source-labelled evidence. It never issues authority,
never invokes the target agent, and never collapses evidence into a trust score.

- Issue #1 — Hackathon Project Brief v0.2
- Issue #2 — MVP Architecture v0.2
- Issue #5 — Implementation Authorization (Slices 1–3)

## Status

Slice 1 (contracts, registries, `demo.strict` policy v0, fixtures-as-tests) — in progress.
No Contract Builder or UIA imports yet; adapters arrive in Slices 2–3.

## Development

Requires Bun 1.4+.

```bash
bun install --frozen-lockfile
bun test
bun run typecheck
bun run lint
```

## Boundaries (frozen decisions, see Issue #5)

- `demo.strict` v0: `rejected` only for a demonstrably violated required rule;
  `needs_review` when required evidence is missing/unavailable/unevaluable;
  `accepted` only when every required rule is satisfied.
- Wellknown discovery/observation is optional supplementary evidence and never
  satisfies identity/provenance requirements.
- Trusted assessor is a local demo anchor (`domain:demo.assessor`); the gateway
  never self-attests.
