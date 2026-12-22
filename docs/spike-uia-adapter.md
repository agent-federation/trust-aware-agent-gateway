# UIA Adapter Spike — 2026-12-12

Spike report for Issue #5 Slice 3. All cases verified by loading the real UIA
reference library in-process (`../uia/src/index.ts`) with Bun and running the
frozen `demo.strict` proof evaluation.

> **Later pin:** Slice 3 (Issue #92) moves the UIA pin in `docs/pins.json` to
> `be0b5c4` (CORE-001 rev 0.4.0, `profile_ref` / Projection v2). This section
> records the 2026-12-12 spike revision; `docs/pins.json` is authoritative.

## UIA revision at spike time

- Checkout `../uia`, `main` at commit `ffe2e91c033100c84ecf6414ab180a45b32ed058`,
  package `uia-core-001-refimpl` `0.1.0` (`UIA_CORE_001_REVISION = '0.3.3'`).
- The exact pinned SHA for the hackathon submission is selected at the start of
  the official build window (Issue #5; superseded by `docs/pins.json`, Issue #21). `GATEWAY_UIA_ROOT` overrides the path.

## Exported surface used (verified against the pinned checkout)

| Operation | Use in the gateway |
|---|---|
| `validateIdentityVersionDescriptor` | R2: boundary validation of presented descriptor records |
| `validateContinuityAssessment` | R3: boundary validation of presented assessment records |
| `buildLineageGraph` | R3: real graph construction; `unresolvedParents`/`cycles` preserved as facts |
| `evaluateBinding` | R3: required proof (precheck → path discovery → per-path validation → merge closure) |

Not used in v0: credentials deep checks (`evaluateCredentialUsage` — no signature
verification inputs in the demo fixtures), Local Acceptance (optional in v0,
informational only), selectors beyond the `*` wildcard, merge closure paths.

## Verified behaviours driving the frozen mapping

1. `validateIdentityVersionDescriptor` rejects unknown fields outright
   (`additionalProperties` boundary) — a malformed required record is
   demonstrable, so `failed` (rejected), per the frozen malformed-vs-error rule.
2. `validateContinuityAssessment` rejects a claim that is both verified and
   unverified, unknown fields, missing parents, self-parent. Same rule.
3. `evaluateBinding` precheck: participant mismatch → `ERR_AUTHORITY_BINDING_MISMATCH`
   (mapped by the adapter to identity `failed` before proof evaluation, because
   the binding belongs to R2).
4. `CYCLE_DETECTED` is returned only when a cycle intersects the required path
   (`cycleForPath`); cycles elsewhere stay graph facts and do not flip the
   decision (verified: unrelated-version cycle test).
5. `ERR_NO_TRAVERSAL_PATH` covers unresolved-parent-blocked proof (the declared
   edge to a missing parent cannot reach the origin) → `insufficient`.
6. Unverified required claims and no applicable trusted assessment both surface
   as `ERR_ASSURANCE_PREDICATE_UNSATISFIED` → `insufficient` (needs_review),
   matching UIA's `required-claim-not-verified; no-negative-finding-established`.
7. No `conflictPredicate` configured → `CONTESTED` unreachable in v0; the
   adapter still maps it fail-closed (`insufficient`) for future profiles.
8. Trusted assessor: `evaluateAssurance` filters by `trusted_assessors`; an
   assessment by the target itself is ignored → `insufficient`, never accepted
   (no self-attestation, verified by test).

## Adapter integration

- `src/adapters/uiaAdapter.ts`:
  - `loadUia` — in-process import of the pinned checkout (`GATEWAY_UIA_ROOT` /
    walk-up default), cached per root;
  - `evaluateUiaProof` — validates presented records at the UIA boundary,
    checks the exact participant/version binding, builds the graph, evaluates
    `evaluateBinding` with the frozen requirement (`required_claims:
    claim:target_binding, claim:lineage_continuity`; `disallowed_claims:
    PARENT_UNRESOLVED, CYCLE_DETECTED`; `trusted_assessors:
    domain:demo.assessor`) and maps outcomes per the frozen table;
  - graph facts (cycles/unresolved parents outside the required proof) are
    preserved in `diagnostics` as limitations only.
- `tests/adapters/uiaAdapter.test.ts` — 11 integration cases on the real
  library: valid proof, binding mismatch, missing record, malformed descriptor,
  cycle in required proof, unresolved parent blocking proof, missing
  assessment, unverified required claim, untrusted assessor, disallowed claim
  verified, malformed assessment, cycle outside proof.

## Limitations recorded

- No credential signature verification in v0 fixtures (UIA supports historical
  signature evaluation; out of demo scope, recorded as a non-goal).
- Selector is `*` (wildcard) — the demo does not exercise version-range binding.
- Local Acceptance records are not required by `demo.strict` v0; UIA's
  `isAcceptable`/lifecycle paths remain unexercised until the optional profile
  is agreed (Issue #5 decision 5).
