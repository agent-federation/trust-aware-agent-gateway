# CB Adapter Spike — 2026-12-12

Spike report for Issue #5 Slice 2. All shapes captured by running the real
Contract Builder checkout (`../contract-builder`, current `main` at spike time)
with `bun spec/build.ts --spec <dir> --json --no-write`.

## Outcome shapes (verified)

### 1. Build result — success

```json
{
  "mode": "draft",
  "exitCode": 0,
  "blockedBy": null,
  "written": false,
  "output": "output/DEMO-ANALYSIS.draft.md",
  "identity": {
    "projectId": "demo-analysis",
    "engineVersion": "0.1.0",
    "manifestVersion": "0.1",
    "inputDigest": "sha256:085e0da6…",
    "extensions": [ … profile / adapter / renderer … ]
  },
  "diagnostics": []
}
```
No `kind` field. `exitCode 0 && blockedBy null` → adapter `ok`.

### 2. Build result — completed failure (diagnostics)

```json
{
  "mode": "draft",
  "exitCode": 1,
  "blockedBy": "errors",
  "written": false,
  "output": "…",
  "identity": { … },          // present when loading reached identity computation
  "diagnostics": [
    { "severity": "error", "code": "demo.invocation.payload-kind-mismatch",
      "file": "invocation.yml", "pointer": "", "message": "…" }
  ]
}
```
`exitCode != 0 || blockedBy != null` → adapter `failed`, diagnostics preserved verbatim.
Real examples seen: profile validation errors, schema errors, profile-hook findings.

### 3. CLI error document — no build result

```json
{
  "kind": "error",
  "exitCode": 1,
  "error": { "code": "cli.usage", "message": "Unknown argument: --bogus-flag" }
}
```
`kind === "error"` → adapter `error` (→ `needs_review`), never a fabricated contract failure.
Documented codes: `cli.usage`, `cli.engine-preflight`, `cli.renderer-load-failed`,
`core.cli.internal-error`.

### 4. Timeout / unparseable stdout / spawn failure

Adapter-level conditions; classified `error` (tested via a stub runner, labelled
simulated). The never-fabricate rule holds: no `failed` status without a real
completed build result.

### 5. Observed edge case: renderer load failure surfaces as a build result

With `--renderer-module /tmp/no-such-renderer.ts` the CLI emitted a **build
result** (not an error document) with `core.registry.missing` ("Renderer not
registered"), `exitCode 1`, `blockedBy "errors"`, `identity: null`.
Per the frozen mapping this is `failed`, not `error`. Recorded as an observed
M1 behaviour; the CLI's JSON error contract lists `cli.renderer-load-failed`
for module-import failures, so the registry-missing case is a build-result tier.

## Profile consent

M1 requires executable profiles: `profile.view` and `profile.validator` must be
declared; data-only profiles are rejected (`M1 requires an executable profile…`).
Our demo profile runs with `--allow-executable-profile`: consent to execute
pinned, reviewed profile code, not sandboxing (recorded in `CB_CONSENT_NOTE`).

## Path-resolution findings

- External profile sources (`"source": "../../../profiles/example"`) resolve
  relative to the caller's CWD, not the spec dir. The gateway fixture is
  therefore **self-contained** (`"source": "./profile"`, `external` unset).
- The renderer module is registered through `--renderer-module <path>`; a
  missing registration yields shape 5 above.
- Relation values come from an entity `relations` object keyed by relation name
  (`target_task: TASK-ANALYSIS`); relation names must not collide with entity
  field names.

## Adapter integration points

- `src/adapters/cbAdapter.ts` — materializes the controlled temp workspace,
  serializes the proposed invocation as deterministic JSON text (valid YAML 1.2)
  into `invocation.yml`, runs the real CLI with `--json --no-write
  --allow-executable-profile --renderer-module <workspace>/profile/renderer.ts`,
  classifies per the frozen mapping, always cleans up the temp workspace.
- `fixtures/contracts/demo-analysis/` — self-contained task-contract project:
  contract.yml (task kinds), invocation.yml (invocation entities), profile with
  view/validator hooks encoding the demo contract rules (unknown task,
  payload-kind mismatch, uncovered task).

## CB revision at spike time

- CB checkout: `../contract-builder` `main`, engine version `0.1.0`
  (from the build identity). The exact commit SHA is pinned at the start of the
  official build window (Issue #5; final pins now live in `docs/pins.json`, Issue #21). `GATEWAY_CB_ROOT` overrides the checkout
  path in tests.
