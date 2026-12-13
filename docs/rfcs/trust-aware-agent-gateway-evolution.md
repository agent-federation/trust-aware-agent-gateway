# Trust-aware Agent Gateway v1 RFC

**Status:** PROPOSED
**Ratification:** PENDING
**Implementation authorization:** NONE

**Issue:** [agent-federation/trust-aware-agent-gateway#29](https://github.com/agent-federation/trust-aware-agent-gateway/issues/29)
**Maintainer decisions:** MDR-1 (Issue #29, comment 7657562884)
**Evidence-semantics ownership:** Issue #49
**Upstream baselines (as reviewed):** UIA `ffe2e91c033100c84ecf6414ab180a45b32ed058` (UIA-CORE-001 Rev 0.3.3), Contract Builder/PAP `feafdfd3b41b7b0c67bf1410fadf3ad38f18ef33`. `docs/pins.json` is authoritative.

> This document is the reduced v1 scope. It supersedes earlier RFC text **for v1 scope only**. Shared-ledger, ownership, migration and recovery material remains in the Issue #29 comment history as a deferred profile; it is not withdrawn as research and not authorized as implementation.

## 1. Summary

The gateway evaluates a proposed agent-to-agent delegation against native evidence from Contract Builder (CB), UIA and optional observation sources, applies a local trust policy and policy profile, and returns `accepted | rejected | needs_review` with source-labelled evidence.

Central invariant: **evidence may be portable; trust and policy decisions are local.** An accepted preflight result is a historical policy outcome, not an execution authorization and not a trust assertion another domain must inherit.

## 2. Motivation

Delegation boundaries are underspecified. A delegating agent or operator needs two separate answers:

1. whether the proposed interaction data is consistent with the declared task contract;
2. what identity/provenance evidence exists about the target and whether it suffices under local policy.

These answers must not collapse into one trust score or an implicit authorization.

## 3. Scope and non-goals

### 3.1 In scope

- CB contract consistency for a declared task-contract project and invocation document.
- UIA identity-version binding, lineage construction and required continuity proof under an explicit local policy.
- Optional Wellknown discovery/observation context, supplementary only.
- A pure local policy producing one of three outcomes.
- An immutable local DecisionRecord and a local append-only decision log.
- An MCP surface for one evaluation tool; discovery remains a separate read-only tool.

### 3.2 Out of scope

- shared mutable ledger, retirement slots, ownership transfer, fencing, decommission, provider migration;
- recovery after archive loss or storage rollback;
- cross-authority ordering;
- global trust registry, universal trust score, global PKI;
- credential or capability issuance;
- target-agent invocation, remote execution or execution enforcement;
- universal evidence semantics (UIA CORE-004 owns that when it lands).

No guarantee may depend on an out-of-scope component. Excluding infrastructure from the threat model does not preserve a guarantee that relies on it.

## 4. Terminology

- **Evidence:** information presented for evaluation. Transport does not imply acceptance.
- **Claim:** a proposition made by an identified source. A claim is not true because it is present or signed.
- **Source/provenance:** where evidence came from, how it was produced, which transformations and attestations apply.
- **Integrity verification:** mechanical checks of bytes/digests, signatures, structure, canonical form and declared source relationships, with stated coverage and limitations.
- **Trust assessment:** a decision by an evaluating domain under its own trust policy, using available evidence and verification results.
- **Authorization decision:** a separate decision whether an action is permitted in a domain and scope. Assessment is an input, not authorization.
- **Execution result:** the outcome of an authorized operation; distinct from evidence, assessment and authorization.

Never infer one property from another: a digest is not data; a retrieved object is not authentic; a trusted issuer is not a verified claim; an assessment is not authorization.

## 5. Trust and threat model

### 5.1 In scope

- A faulty or malicious evidence presenter.
- Evidence that is stale, replayed, substituted, truncated or modified in transit.
- An incorrect local trust configuration.
- An adapter that misreports a native status.

### 5.2 Out of scope

Compromise of a relying domain's trusted key, a malicious anchor or storage provider, global coordination across independent domains, archive-loss recovery, live shared-ledger migration. These require explicit infrastructure guarantees and a separate design.

### 5.3 Required behavior

The relying domain verifies presented evidence and applies its own policy. Unknown issuer or profile cannot yield a positive result.

- A **demonstrable violation** (for example a malformed required record, a digest/signature mismatch that was actually computed, or a proven binding mismatch) MUST map to `rejected` when the rule is required. It cannot be softened to `needs_review` by profile configuration.
- **Missing, unverifiable, stale or unavailable** required evidence yields `needs_review`, never `accepted`. These are not violations: no violation was established.
- A document that fails integrity verification with a computed mismatch is a demonstrable violation of authenticity/integrity. A check that could not run, could not read the bytes, or lacks the inputs to decide is an `error` or an unverifiable status, not a violation. The distinction is "the predicate was evaluated and is false" versus "the predicate could not be established".

## 6. Architecture

```text
MCP client
  -> evaluate_delegation (gateway)
       -> local registries (task/target/policy)
       -> CB adapter (CLI JSON boundary, temp workspace, --no-write)
       -> UIA adapter (in-process exported library)
       -> optional Wellknown observation adapter
       -> pure local policy
       -> DecisionRecord
       -> local decision log (append-only)
  -> discover_agents (separate read-only discovery; never selects a target)
```

The gateway never invokes the target agent and never issues authority. There is no shared or distributed audit ledger in v1; the local decision log is the durable form of the decision record.

## 7. Normative contracts

### 7.1 EvaluationRequest (MCP input)

- `task_ref`: local task-contract registry ID.
- `target_ref`: local target registry ID.
- `invocations[]`: bounded structured invocation entities (`id`, `payload_kind`, `relations.target_task`), validated by the declared task profile.
- `policy_profile`: local policy profile ID.
- `include_wellknown_observation?`: boolean.

References are exact local registry keys. No arbitrary path, URL, shell command or caller-supplied policy document.

Client retry semantics (normative for the API documentation): `evaluate_delegation` is **at-least-once** for clients. A retry after a timeout or lost response is a **new evaluation** with a new `operation_id`. Exactly-once recovery applies only to persisted gateway operations. Matching `decision_fingerprint` values remain distinct events. Neither event grants authority or triggers execution.

### 7.2 Evidence input and EvidenceRef

The gateway accepts native evidence documents and preserves them verbatim for evaluation. `EvidenceRef` is a **transport-only envelope**; it assigns no meaning to the evidence and does not compete with UIA CORE-004:

```text
EvidenceRef = {
  evidence_type,   // native type label chosen by the adapter, e.g. "uia.continuity-assessment"
  version,         // native specification revision, copied from the document/adapter
  source,          // adapter/source label, e.g. "uia-refimpl"
  digest,          // exact bytes, urn:hash:sha256:<hex>
  issuer?,         // copied self-declared domain; not authenticated
  native_id?,      // the document's own identifier, copied verbatim
  temporal_claims?,// copied verbatim native timestamps and their names
  provenance       // see below
}
```

**Declared versus verified provenance.** A provenance assertion is `declared` unless the gateway actually checked it. Nothing may be silently promoted.

```text
provenance = {
  native:       { declared: { type, version }, verified: boolean, basis },
  source:       { declared: { artifact, revision }, verified: boolean, basis },
  adapter:      { id, version, implementation_digest,
                  verified: boolean, basis },
  dependencies: [{ name, version, digest, verified: boolean, basis }]
}
basis = "declared" | "verified_by_gateway" | "verified_by_independent_verifier"
```

- `basis` is per assertion, not global: mixed states are represented directly.
- `adapter.verified` is true only if the loaded module's implementation digest was checked against the declared one. v1 does not do that, so it is `declared`.

- `native` and `source` describe the upstream evidence type/version and the artifact revision it came from.
- `adapter` identifies the running adapter, not the upstream source.
- `dependencies` lists the upstream pins the adapter was built against; `verified` is true only if they were checked at runtime against the pinned values.
- **FACT:** the current gateway does not verify CB/UIA checkout revisions against `docs/pins.json` at runtime, so v1 must report `verified: false` and `basis: "declared"` for those assertions. A self-declared version or issuer is never sufficient to establish authenticity or upstream compatibility.
- An independent verifier may confirm a declared assertion only from evidence it can check itself (for example a recorded revision plus a reproducible digest), and must label the result accordingly.

- The adapter assigns `evidence_type`, `version` and `source`; they are labels, not normative semantics.
- `digest` identifies exact bytes. `issuer` is self-declared until authenticated by local trust policy.
- `native_id` and `temporal_claims` are copied from the native document, never reinterpreted.
- v1 does **not** depend on UIA CORE-004. If CORE-004 later defines a universal evidence model, this envelope may be migrated to it by a separate decision; until then, native semantics remain upstream-owned.

### 7.3 TrustPolicy (local configuration)

```text
trust_policy = {
  schema, id, revision,
  issuers: [{ domain, keys[], evidence_types[], claim_types[],
              scope, not_before, not_after, basis, revocation_refs[] }],
  default: "deny",
  conflict: { default: "needs_review" }
}
```

- `default: "deny"` is the local default for **issuer trust**, not an authorization decision: an issuer not listed is not trusted, which normally leads to `UNKNOWN`/`needs_review`, never to a positive result.
- `keys[]` are local trust anchors (key id, algorithm, public key). Key validity and revocation are evaluated as evidence at the applicable time.
- `claim_types[]` and `evidence_types[]` scope what the issuer may speak to. Trusting an issuer for identity does not trust its assessments.
- `conflict.default` is exactly `needs_review` in v1. An unresolved conflict on required evidence can never produce `accepted`, and it is not itself a demonstrable violation of the underlying evidence predicate. A domain that wants to reject on conflict must declare an explicit rule with predicate `no_conflict` and `on_failed: rejected`; that rule's failure is the demonstrable violation. The policy profile's conflict rules take precedence over this default; neither can weaken the constraints in Section 7.4.

The trust policy is local, versioned and hashed into the DecisionRecord. It is never exchanged as evidence.

### 7.4 PolicyProfile (local configuration)

```text
policy_profile = {
  schema, id, revision,
  rules: [{ id, evidence, requirement, predicate,
            on_failed, on_missing, waivable }],
  decision: { outcomes, precedence, unknown },
  freshness: { per_evidence_type: { max_age, age_basis,
                                    on_missing, on_stale, on_unavailable } },
  conflict: { default, per_claim },
  allow_operator_acceptance: false
}
```

- `requirement`: `required` or `optional`.
- `predicate` uses a **closed v1 vocabulary**: `status_ok`, `status_failed`, `status_in [..]`, `authenticated_by_trusted_issuer`, `claim_verified`, `fresh_within`, `no_conflict`. An unknown predicate invalidates the profile; it is never silently ignored.
- `on_failed`: for a `required` rule, `rejected` only. A demonstrably false required predicate is never softened to `needs_review`.
- `on_missing`: for a `required` rule, `needs_review` only. Missing, unavailable and unverifiable evidence are not violations, and they are never accepted.
- `error` from a required rule is always `needs_review` (fail closed); it is not a violation and cannot be configured to `accepted`.
- For `optional` rules, `on_failed`/`on_missing` have no effect: optional evidence never changes the outcome except to be recorded as a limitation.
- `decision.outcomes` is exactly `[accepted, rejected, needs_review]`. `precedence` MUST be exactly `[rejected, needs_review, accepted]` in v1: `accepted` is strictly last, and a demonstrated violation precedes an unknown condition. `unknown` MUST be `needs_review`.
- `waivable` has no effect while `allow_operator_acceptance` is false (v1).
- `conflict.default` and every `conflict.per_claim` value are exactly `needs_review` in v1. Aggregation: evaluate per required claim; any unresolved conflict yields `needs_review` unless an explicit `no_conflict` rule independently establishes a demonstrable violation (then `rejected`). A conflict rule never selects one side as the winner and never yields `accepted`.
- `freshness.per_evidence_type.on_missing`, `on_stale`, `on_unavailable` are closed enums with exactly one permitted value for required evidence: `needs_review`. They are ignored for optional evidence. Configuration cannot turn a temporal `UNKNOWN` into `ALLOW` or into `accepted`.
- Extended predicates and rule composition beyond this vocabulary are an **OPEN QUESTION** requiring a later profile revision.

**Profile validity constraints (normative, not configurable).** A profile is invalid and MUST be rejected at load if it would permit any of the following:

1. `accepted` when a required rule is not satisfied (`status != ok`).
2. `accepted` from missing, unavailable, unverifiable or unknown required evidence.
3. `accepted` outranking `needs_review` or `rejected` in `precedence`.
4. `needs_review` outranking `rejected` when a required rule is demonstrably violated.
5. `on_failed: needs_review` (or any non-`rejected` value) for a required rule.
6. `accepted` from an unresolved conflict on required evidence, a conflict rule that ignores or picks a winner, or a conflict-policy value other than `needs_review` (rejection on conflict requires an explicit `no_conflict` rule).
7. Any freshness-policy value other than `needs_review` for required evidence.
8. Any value outside a closed enum.
9. Any `on_missing`/`on_failed`/conflict/freshness value that weakens 1–8.

These constraints are invariants of the gateway, not policy choices. A profile that violates them is not a stricter or more permissive profile; it is malformed.

Profiles are data. The selected profile governs evaluation, is recorded by digest, and has no silent fallback.

### 7.5 DecisionRecord v1

A local, versioned audit/replay contract, not a federation envelope:

```text
DecisionRecord = {
  schema, decision_fingerprint, evaluation_event_id,
  request: { task_ref, target_ref, invocation_digest,
             policy_profile: { id, revision, digest } },
  evidence: [{ evidence_type, digest, source_revision, issuer?, native_id? }],
  inputs_manifest_digest,
  trust_policy_digest,
  review_snapshot_digest?,   // audit metadata only; not a fingerprint input
  temporal: { evaluation_time, clock_basis,
              per_item_claims_used, freshness_policy_digest,
              revocation_as_of[] },
  evaluator: { id, version, implementation_digest,
               cb_revision, uia_revision, runtime_version },
  outcome, rule_outcomes: [{ rule, status, basis, reason_code }],
  reasons, limitations, conflicts,
  supersedes?,
  authorization: { is_authorization: false, note }
}
```

- `decision_fingerprint` is the semantic identity of the decision, with an exact preimage:

```text
decision_fingerprint =
  H(DS("tagw.decision-fingerprint.v1") || JCS({
    schema: "tagw.decision-fingerprint/1",
    request_digest,
    evidence_digests: [sorted urn:hash:sha256 values],
    inputs_manifest_digest,
    trust_policy_digest,
    temporal_inputs_digest,
    policy_profile_digest,
    outcome,
    rule_outcome_digests: [one per rule, ordered by rule id]
  }))
```

- `evaluation_event_id` identifies one occurrence:

```text
evaluation_event_id =
  H(DS("tagw.evaluation-event.v1") || JCS({
    decision_fingerprint, event_time, evaluator_instance_id, nonce
  }))
```

- `decision_fingerprint` excludes evaluator build identity and wall-clock event time. `evaluation_event_id` includes them.
- `review_snapshot_digest` is **audit metadata**, not part of the semantic fingerprint, because human review is display/audit-only in v1 (Section 10). If a later profile makes acceptance decision-bearing, that profile must add its snapshot to the semantic inputs explicitly.
- `decision_fingerprint` is **not** the current implementation's `decisionId`, which hashes request + checks + decision + `evaluatedAt` and is truncated. Whether `decisionId` is replaced or kept as a separate display identifier is an implementation decision; the RFC requires the fingerprint above.
- Both use full cryptographic digests, RFC 8785 JCS and domain separation.

### 7.5.1 Canonical primitives and component digests

- `H(x)` = SHA-256 over bytes `x`, rendered lowercase hex.
- `DS(tag)` = UTF-8 bytes of `tag` followed by `0x00`.
- `digest(tag, value)` = `"urn:hash:sha256:" + H(DS(tag) + JCS(value))`.
- `JCS(value)` = RFC 8785 canonical JSON over I-JSON. In v1: object member names are sorted by **UTF-16 code-unit order**, as RFC 8785 specifies; no insignificant whitespace; integers only (no floats); timestamps are RFC 3339 UTC strings; booleans and `null` as JSON literals.
- Pre-validation (reject, never repair): before canonicalization, v1 rejects strings that are not NFC, strings containing unpaired surrogates, and integers outside the I-JSON safe range `|n| <= 2^53 - 1`. Floats, `NaN` and `Infinity` are rejected. At the JSON text boundary, duplicate object member names are rejected, and number tokens must be plain integers matching `-?(0|[1-9][0-9]*)`: decimal and exponent forms such as `1.0` and `1e0` are rejected, never rounded into an integer. A rejected value makes the input unverifiable; it is never canonicalized on a best-effort basis.
- Absent values are represented as `null`; keys are never omitted from a canonical object whose schema declares them.
- Arrays are sorted only where the definition says so; otherwise their order is significant.

Component definitions:

```text
request_digest = digest("tagw.request.v1", {
  task_ref, target_ref, invocations, policy_profile,
  include_wellknown_observation: <boolean or null>
})
  // invocations preserve caller order; each is
  // { id, payload_kind, relations: { target_task } }

inputs_manifest_digest = digest("tagw.inputs-manifest.v1",
  [ {kind, id, digest} sorted by (kind, id) ])

temporal_inputs_digest = digest("tagw.temporal-inputs.v1", {
  evaluation_time,
  clock_basis: { source, uncertainty_ms, health },
  revocation_as_of: [ {source_id, as_of, head_digest, availability}
                      sorted by source_id ]
})

rule_outcome_digest(rule) = digest("tagw.rule-outcome.v1",
  { rule, status, basis, reason_code })
```

`evidence_digests` are the `EvidenceRef.digest` values sorted lexicographically as strings. `rule_outcome_digests` is the digest per rule, in ascending order of `rule` id.

**Fixture vector (checkable).** Input:

```json
{
  "request": {
    "task_ref": "task:demo.analysis",
    "target_ref": "target:demo.analysis-agent",
    "invocations": [{ "id": "INVOKE-001", "payload_kind": "dataset-ref",
                      "relations": { "target_task": "TASK-ANALYSIS" } }],
    "policy_profile": "demo.strict",
    "include_wellknown_observation": null
  },
  "evidence_digests": [
    "urn:hash:sha256:5108deb71ee1d00d8e14ad48f2ddee3dca264528a5ae802ac5a682ee11ecc0d7",
    "urn:hash:sha256:fce153950ced26bb8fb13e9b6c8212fc720fedf231615f9a5c3ce2e2cde90451"
  ],
  "manifest_entries": [
    { "kind": "policy", "id": "demo.strict", "digest": "urn:hash:sha256:af08a1c640d06273855d5effed69325f201e944f8be52a8f8a41db2f194c5fa8" },
    { "kind": "request", "id": "tagw.request.v1", "digest": "<request_digest below>" },
    { "kind": "trust", "id": "domain-a/demo", "digest": "urn:hash:sha256:770ce2a0fba9c36e056cbe3e2d9eca09520b4345c3690a8a8a2b68199d45e478" }
  ],
  "temporal": {
    "evaluation_time": "2026-12-12T22:00:00Z",
    "clock_basis": { "source": "host-utc", "uncertainty_ms": 50, "health": "healthy" },
    "revocation_as_of": [{ "source_id": "review-store", "as_of": "2026-12-12T21:59:00Z",
                           "head_digest": "urn:hash:sha256:577f785dc4e741e5b1ad74928e855d0f81124305ad674338706cbb06919059b5",
                           "availability": "available" }]
  },
  "trust_policy_digest": "urn:hash:sha256:770ce2a0fba9c36e056cbe3e2d9eca09520b4345c3690a8a8a2b68199d45e478",
  "policy_profile_digest": "urn:hash:sha256:063dcca0ed263fd8bfbf38affb5a676577e0537567ff23d2757a4904c9ae84c0",
  "outcome": "accepted",
  "rule_outcomes": [
    { "rule": "contract", "status": "ok", "basis": "upstream_proof", "reason_code": "CB_BUILD_OK" },
    { "rule": "identity", "status": "ok", "basis": "upstream_proof", "reason_code": "EXACT_VERSION_MATCH" },
    { "rule": "provenance", "status": "ok", "basis": "upstream_proof", "reason_code": "REQUIRED_CLAIMS_VERIFIED" }
  ],
  "event": { "event_time": "2026-12-12T22:00:01Z",
             "evaluator_instance_id": "gateway-1",
             "nonce": "00000000-0000-4000-8000-000000000001" }
}
```

Expected values (an implementation MUST reproduce these for the input above):

| Value | Expected |
|---|---|
| `request_digest` | `urn:hash:sha256:393e85428284ac3d051aa739048ef5e4455d04ce5145bde8fbfc5455b09c06f0` |
| `inputs_manifest_digest` | `urn:hash:sha256:2b0a2f4fbc4d38a6a6bd63c33d2737b7f0f6e647cb847cac1116aec440ace619` |
| `temporal_inputs_digest` | `urn:hash:sha256:369a2a11a923b9426504ff7533e3dbca17011495d8d903af6c92e59e332193bd` |
| `rule_outcome_digests` (by rule id) | `urn:hash:sha256:98adfd2732f081cbc04b2c33638c340b13e120262efda60569c61f53860d49ec` (contract), `urn:hash:sha256:3af6e9bc08d3cad3d7dab7e35f8f6017c6dee4066b6a825185bca7acf89ef652` (identity), `urn:hash:sha256:7306169651a9d7d6c34cc7dc392f4402744f39c38104363a1ce848127d4fa746` (provenance) |
| `decision_fingerprint` | `urn:hash:sha256:b1a2893db4d5b1520edd1b2f178ffb9105be37d0fc8bd03796c901428b373654` |
| `evaluation_event_id` | `urn:hash:sha256:12324405d54254e6512ce03277ac739065b2e02c49f84f582bada4e82f30be83` |

The vector is generated from the definitions above; it is a cross-implementation check, not an independent trust anchor.

### 7.6 Local decision log

The local decision log is required. It provides consistent replay and detection of accidental corruption within the local account boundary. It is **not tamper-evidence** against a principal with write access: the chain is unanchored and can be recomputed. It is not rollback resistance against the host administrator, and it is not the OQ-33 archive.

```text
decision_log_record = {
  schema, seq, prev_digest,
  operation_id,
  decision_fingerprint, evaluation_event_id,
  evaluation_time, clock_basis, outcome, commit_status,
  decision_record_digest, replay_inputs_manifest_digest,
  recorded_at, record_digest
}
record_digest = H(DS("tagw.decision-log-record.v1") ||
                  JCS(body_including_prev_digest))
```

**Commit ordering (the log append is the commit point).**

1. Write every replay-input object to the content-addressed store; `fsync` each file and its directory.
2. Read back and verify each object's digest and length.
3. Write the canonical DecisionRecord; `fsync`; read back and verify.
4. Append the log entry referencing `decision_record_digest` and `replay_inputs_manifest_digest`; `fsync` the log and its directory.
5. Return the receipt with `commit_status = committed`.

A committed entry never references an object that was not durable and verified first. A crash before step 4 may leave orphan objects; GC reclaims an orphan only after proving no committed entry references its digest. A crash after step 4 leaves a committed entry, and recovery reconstructs the receipt. A torn tail is uncommitted and truncated only if never acknowledged.

**Commit status is not a policy outcome.** `commit_status = committed | uncommitted | indeterminate` is separate from the decision. An append failure after evaluation does not alter `checks`, policy inputs, outcome semantics, `decision_fingerprint` (or the legacy `decisionId`) or audit decision fields; it is reported through `commit_status`, `warnings` and stderr. An uncommitted result is not authoritative and must not be represented as a completed decision. Pre-evaluation log unavailability is different: a required temporal input is unavailable, and the legitimate policy result is `UNKNOWN` -> `needs_review`.

**Operation identity and retries.** `operation_id` is created once and durably recorded in an `operation_record` (`prepared | appended | committed | indeterminate`) before the first append; it is never regenerated after restart, timeout or lost response. Under the single-writer lock, an existing `operation_id` with the same binding returns the committed result, and a different binding is a conflict. Client resubmission after a lost response is a new evaluation with a new `operation_id` (v1 has no client-supplied retry handle); internal recovery is the only exactly-once path.

**Replay inputs.** The full DecisionRecord and every input needed to replay it (canonical request, native evidence documents, policy/trust/review snapshots, decision-input manifest, clock/revocation as-of records) are retained in the content-addressed store. A digest without retrievable bytes is not replay. Missing or mismatched inputs yield `unverified_historical_record`.

**Retention and high-water.** The authoritative temporal high-water is exactly `effective_high_water` as defined in Section 8.5, including the correction overlay. Records with an unhealthy or bound-violating clock remain committed and auditable but carry `clock_trusted: false` and do not advance the high-water. A prefix may be deleted only after appending and `fsync`ing a `compaction_genesis` record that preserves `effective_high_water` of the deleted prefix; otherwise deletion is prohibited. A prefix missing without such a record makes the high-water `unavailable` -> `UNKNOWN` -> `needs_review`; the system never recomputes a lower value and treats it as valid. Corrections follow the overlay rules in Section 8.5; they are never silent. Deleted history is no longer replayable.

## 8. Temporal semantics (F-37)

Temporal semantics is a **ratification blocker**. Its limits are part of the contract.

### 8.1 Definitions

- `evaluation_time` (policy time): the local policy instant used by one evaluation, with a declared clock basis and uncertainty interval. It is supplied by the clock contract and frozen in the record; it is not an independently trusted timestamp. Never caller-selected. Replay uses the recorded value and is labelled historical.
- `clock_basis`: source, authority, precision, uncertainty interval `[t_lo, t_hi]`, health status and rollback detection.
- Native temporal claims (`asserted_at`, `signed_at`, `observed_at`, `published_at`, `assessed_at`, `not_before`, `not_after`, `expires_at` when present) are claims, not facts.
- `ingested_at`: local receipt time; never substitutes for native time.
- `revocation_as_of`: per source `{source_id, as_of, head_digest, availability, verification_result}`.
- `freshness_policy`: per evidence type `{max_age, age_basis, required_fields, on_missing, on_stale, on_unavailable}`.

### 8.2 Three-valued verdict

For each evidence item: `ALLOW | DENY | UNKNOWN`.

- `ALLOW` only if every required temporal predicate holds under conservative interval arithmetic.
- `DENY` only if a predicate is definitely false.
- `UNKNOWN` otherwise (missing field, uncertain interval, unavailable source, disagreement).

Conjunction: overall `ALLOW` iff all required items allow; `DENY` if any denies; otherwise `UNKNOWN`.

- `UNKNOWN` never maps to accepted. It arises from uncertainty, missing data, or unavailable/unverifiable revocation information, and yields `needs_review`.
- `DENY` means a required temporal predicate was evaluated and is demonstrably false. It is a required-rule violation and MUST yield `rejected`; profile configuration cannot soften it to `needs_review`.
- The distinction between a proven false predicate and an unestablishable one is fixed by this RFC, not by the profile.

**Normative temporal verdict to outcome mapping** (for required evidence):

| Case | Temporal verdict | Required final outcome |
|---|---|---|
| Valid temporal evidence | `ALLOW` | Rule may be `ok`; continue normal policy |
| Proven expiration (`t_lo >= not_after`) | `DENY` | `rejected` |
| Proven `not_before` violation (`t_hi < not_before`) | `DENY` | `rejected` |
| Confirmed revocation effective at `evaluation_time` | `DENY` | `rejected` |
| Revocation effective only after `evaluation_time` | `ALLOW` for that time | Record the residual; a current answer requires re-evaluation |
| Missing temporal claims | `UNKNOWN` | `needs_review` |
| Unavailable revocation source | `UNKNOWN` | `needs_review` |
| Stale or unverifiable revocation information | `UNKNOWN` | `needs_review` |
| Clock uncertainty undeclared or outside bounds | `UNKNOWN` | `needs_review` |

For optional evidence, the verdict is recorded as a limitation and never changes the outcome.

### 8.3 Conservative comparisons

Native claim timestamps are treated as **exact asserted values** (`u_claim = 0`) unless the native document declares its own uncertainty. Local clock uncertainty `[t_lo, t_hi]` is always applied, and claim uncertainty is applied in the worst-case direction. The verdict is conditional on the presented claims being accurate: the RFC guarantees the comparison, not the truth of the claims.

- `not_before <= t`: require `t_lo >= not_before + u_claim`.
- `t < not_after`: require `t_hi + u_claim < not_after`.
- age `t - observed_at <= max_age`: require `t_hi - (observed_at - u_claim) <= max_age`.
- If the clock uncertainty is undeclared: no `ALLOW` for time-sensitive required evidence.

### 8.4 Rules

1. No caller-supplied time in the live API. Replay uses recorded time and snapshot, is labelled `historical`, and cannot authorize a live action.
2. Missing native temporal field: `UNKNOWN` unless the freshness policy declares a conservative default; a default never makes required evidence positive.
3. A future timestamp beyond declared uncertainty: `UNKNOWN`.
4. Revocation source unavailable, stale beyond policy, or unverifiable: `UNKNOWN`; no positive decision.
5. A revocation after `revocation_as_of` is a TOCTOU residual, not prevented. The record stores the as-of values and does not claim absence of later revocations.
6. Clock rollback below the persistent high-water, forward jump beyond the admissible bound, or disagreement between declared time sources: `UNKNOWN`/fail closed. A record whose clock basis is unhealthy does not advance the high-water (Section 7.6).
7. Two domains with different freshness policies may legitimately reach different verdicts; each records its policy digest.
8. The DecisionRecord binds `evaluation_time`, `clock_basis`, per-item claims used, `freshness_policy_digest`, every `revocation_as_of` entry and the temporal verdicts.
9. A decision has no `valid_until` and is not a bearer authorization. Any consumer needing a current answer re-evaluates.

### 8.5 Clock and high-water assumptions (narrowed guarantee)

- The host clock with a declared uncertainty is the only time source assumed. No external trusted time authority is assumed.
- The persistent temporal high-water is derived from the committed decision log, over records whose clock basis was healthy and admissible (Section 7.6). A cache of it is a non-authoritative optimization: a cache read/write failure is an operational warning and does not alter the decision, `checks`, policy inputs, fingerprint or audit fields.
- A failed read/verify of the log or of the clock is a required-input failure: `UNKNOWN` -> `needs_review`.
- Rollback protection is best effort within the local account boundary. v1 does **not** protect against a host administrator or a compromised account that can rewrite local storage and set the clock. That principal is outside the threat model.
- The process monotonic clock is used only for elapsed time within its lifetime; it is not evidence across restarts.

**Clock contract (normative).**

```text
clock_contract = {
  source, uncertainty_ms, max_forward_step_ms,
  health_check, clock_authority
}
```

- `clock_basis.health` is derived from the **previous clock observation**, not from the high-water directly:

```text
expected_now = last_host_time + (monotonic_now - last_monotonic)
deviation_ms = host_now - expected_now
healthy                     iff -uncertainty_ms <= deviation_ms <= max_forward_step_ms
rollback_suspected          iff deviation_ms < -uncertainty_ms
forward_jump_suspected      iff deviation_ms > max_forward_step_ms
```

  Within one process this distinguishes ordinary elapsed time from a clock jump: elapsed time is already accounted for by the monotonic term, so it does not appear as deviation. `clock_adjustment_ms = deviation_ms` is recorded. Any `rollback_suspected` or `forward_jump_suspected` yields `UNKNOWN` and does not advance the high-water.

  At restart there is no monotonic continuity, so a forward difference from the high-water cannot be distinguished from ordinary downtime. The status is then `unverified_after_restart`: time-sensitive required evidence is `UNKNOWN` and yields `needs_review`. There is no policy-level override in v1. A backward difference below `high_water - uncertainty_ms` is a rollback and is `UNKNOWN` as well.
- An admissible forward step is at most `max_forward_step_ms`; a larger jump yields `UNKNOWN` and does not advance the high-water.
- `clock_authority` is a configured principal, distinct from the evaluation requester, that may append a `clock_correction` record. Its authorization is necessary but does **not** establish the underlying clock defect.
- A record may be covered by a correction only when its clock basis is demonstrably defective:
  - `clock_basis.health` at commit was not `healthy` and the defect class is one of `clock_rollback`, `clock_forward_jump`, `clock_source_disagreement`, `clock_unavailable`, `uncertainty_exceeded`; or
  - `contradicted_by_trusted_time`: evidence proves that a record ordered later by `seq` has a trusted `evaluation_time` earlier than the covered record's time beyond the declared uncertainty, so the covered time is impossible under monotonic log order; or
  - another proof-based criterion added by a future policy revision.
  A record with `clock_trusted: true` and `health: healthy` can be covered only by a proof-based criterion such as `contradicted_by_trusted_time`, never by assertion or authority alone.
- Each covered record entry binds `{record_id, record_digest, defect_code, evidence_digests}`. Every evidence digest must resolve to a verifiable object that binds the covered record digest and supports the defect criterion. An independent verifier recomputes the criterion. If any evidence is missing, unrelated or unverifiable, the correction is not applied (`correction_disposition: not_applied`), the effective high-water is unchanged, and `reason_code: correction_unverifiable` is reported.

Canonical correction identity:

```text
correction_body = {
  schema: "tagw.clock-correction/1",
  covered_records: [ { record_id, record_digest, defect_code,
                       evidence_digests: [sorted lexicographically] }
                     sorted by record_id ],
  new_value,
  old_high_water,
  reason_code,
  reason_text_digest,
  clock_authority,
  authorization_digest
}
correction_id = "urn:hash:sha256:" +
  H(DS("tagw.clock-correction.v1") || JCS(correction_body))
```

`correction_seq` and `created_at` are assigned by the log and excluded from `correction_id`, so retries are deterministic.

**Evidence trust and dependency model.**

- A temporal witness `w` for a covered record `r` is *trusted at correction sequence s* iff all hold:
  1. `r.seq < w.seq < correction.seq` — the witness is committed after the covered record and before the correction that consumes it;
  2. `w.clock_trusted` is true, and `w` is not covered by any correction with `correction_seq < s`;
  3. `w.clock_basis.health` was `healthy` at commit and its uncertainty is declared;
  4. `w.evaluation_time + uncertainty < r.evaluation_time` (the contradiction exceeds uncertainty);
  5. provenance satisfies the authentication contract below.
- Sequence positions are verified against the authoritative committed log order. Ordering is strict: equal or ambiguous positions are rejected. Rejection codes: `witness_order_invalid` when `w.seq <= r.seq`; `witness_not_available_at_correction` when `w.seq >= correction.seq`. A witness committed after the correction cannot retroactively justify it, regardless of timestamp, provenance or later trust state.
- Witness trust is evaluated against the overlay **as of `s - 1`**, never against the overlay produced by the correction being validated. A correction cannot justify itself with evidence that depends on itself.
- Evidence dependencies form a DAG over `{record, correction}` nodes. A correction is invalid if any evidence path reaches that correction or a later correction, or if the graph contains a cycle. The verifier rejects it as `circular_evidence`.
- Minimum evidence object:

```text
clock_evidence = {
  schema: "tagw.clock-evidence/1",
  evidence_id, covered_record_id, covered_record_digest, defect_code,
  observation: { observed_at, clock_value, source, uncertainty_ms, health },
  witness?: { witness_record_id, witness_digest, witness_time },
  provenance: {
    source:  { source_id, source_revision,
               assertions: [authentication_assertion] },
    adapter: { adapter_id, adapter_revision,
               assertions: [authentication_assertion] },
    binding: { evidence_to_source: binding_assertion,
               evidence_to_adapter: binding_assertion },
    limitations
  },
  limitations
}
authentication_assertion = { property, status, method, basis_digest? }
binding_assertion        = { property, status, protocol_version, basis_digest? }
status = "verified" | "declared" | "unavailable"
evidence_digest = "urn:hash:sha256:" +
  H(DS("tagw.clock-evidence.v1") || JCS(clock_evidence_without_digest))
```

- **Authentication is per property, not one flag.** Exactly one assertion exists per property per subject:

| Property | Subject | Allowed methods | Required basis type |
|---|---|---|---|
| `artifact_integrity` | source, adapter | `artifact-digest-match` | `artifact-basis` |
| `artifact_identity` | source, adapter | `pin-revision-match` | `pin-entry` |
| `origin_authentication` | source, adapter | `local-signature`, `independent-verifier-report` | `signature`, `verifier-report` |
| `evidence_to_source` | binding | `binding-attestation`, `independent-verifier-report` | `binding-attestation`, `verifier-report` |
| `evidence_to_adapter` | binding | `binding-attestation`, `independent-verifier-report` | `binding-attestation`, `verifier-report` |

  `status: "verified"` requires the method and basis type to match that row. `artifact-digest-match` can never set `origin_authentication = verified`. A second assertion for the same property is a conflict and fails closed.
- **Adapter production attester.** `evidence_to_adapter = verified` requires all of: `artifact_identity` verified for the adapter, a verified production binding, and `origin_authentication` verified for the attester. The attester is authorized by a local `adapter_attester_authority` entry:

```text
adapter_attester_authority = {
  attester_id, domain, key_id, public_key, algorithm,
  adapter_ids[], adapter_revisions[], authorized_evidence_types[],
  not_before, not_after, revocation_refs[]
}
```

`public_key` is the base64-encoded DER SubjectPublicKeyInfo (SPKI) of the attester key. The signature is verified under exactly this key after resolving `attestation_signature.key_id` to `authority.key_id`.

  Verification is exact: recompute `binding_attestation_digest`; recompute the PAE input and verify the Ed25519 signature under the resolved key; require `attester_id`/`attester_domain` to match the authority entry; require the attested adapter id, revision and evidence type to be authorized; evaluate the key at `issued_at` (historical validity) and at `evaluation_time` (current usability). An unsigned `binding-attestation` can never produce `verified` (it is at best `declared`). If the artifact is verified but the attester is not authorized or its key status is unknown, the binding is `unavailable` or `declared`, the reason is `correction_unverifiable`, and it cannot cover a healthy trusted record. This contract is separate from the verifier-report DSSE PAE contract: different payload type, different preimage, different authority.
- **Basis objects** are content-addressed; `basis_digest = "urn:hash:sha256:" + H(DS("tagw.auth-basis.v1") || JCS(basis_body))`:

```text
tagw.auth-basis/artifact-basis = {
  schema, artifact_digest, byte_length, canonicalization_version
}
tagw.auth-basis/pin-entry = {
  schema, subject_kind, subject_id, subject_revision, pinned_revision,
  artifact_digest, trust_config_digest
}
tagw.auth-basis/signature = {
  schema, issuer_domain, key_id, algorithm, signed_digest,
  signature, trust_config_digest, signed_at
}
tagw.auth-basis/binding-attestation = {
  binding_attestation_body,
  binding_attestation_digest,
  attestation_signature
}
binding_attestation_body = {
  schema: "tagw.auth-basis/binding-attestation/1",
  evidence_digest, evidence_type, subject_kind, subject_id, subject_revision,
  subject_artifact_digest, bound_native_ids: [sorted],
  protocol_version, attester_id, attester_domain,
  issued_at, nonce
}
binding_attestation_digest =
  H(DS("tagw.binding-attestation.v1") ||
    JCS(binding_attestation_body))
attestation_signature = {
  key_id, algorithm: "Ed25519",
  signed_payload_type: "application/vnd.tagw.binding-attestation.v1+json",
  signature
  // Ed25519 over PAE(payload_type,
  //                  JCS(binding_attestation_body))
}
tagw.auth-basis/verifier-report = {
  schema, verifier_id, verifier_version, implementation_digest,
  input_evidence_digests: [sorted], claims_checked: [sorted],
  source_binding_result, adapter_binding_result, result,
  correction_basis_digest, nonce, issued_at,
  report_authentication, key_verdict
}
```

- **Report authentication.** `pin-revision-match` may authenticate only the verifier *implementation identity/version*; it never authenticates report contents. The report itself requires a `local-signature` over the exact canonical body:

```text
report_body_without_authentication = {
  schema: "tagw.auth-basis/verifier-report/1",
  report_type: "tagw.verifier-report/authentication",
  verifier_id, verifier_version, implementation_digest,
  input_evidence_digests: [sorted], claims_checked: [sorted],
  source_binding_result, adapter_binding_result, result,
  correction_basis_digest, nonce, issued_at
}
verifier_report_digest =
  H(DS("tagw.verifier-report.v1") || JCS(report_body_without_authentication))

report_authentication = {
  method: "local-signature",          // the only permitted method
  key_id, algorithm: "Ed25519",
  signed_payload_type: "application/vnd.tagw.verifier-report.v1+json",
  signed_digest: verifier_report_digest,
  signature
}
```

  Exact signature input (normative):

```text
signature_input = PAE(signed_payload_type,
                      UTF8(JCS(report_body_without_authentication)))
PAE(type, payload) = "DSSEv1" SP <len(type)> SP <type> SP
                     <len(payload)> SP <payload>
SP = 0x20; lengths are ASCII decimal BYTE lengths.
signature = Ed25519.Sign(private_key, signature_input)
```

  `signed_digest = verifier_report_digest` is a commitment to the same body, not the bytes signed. A verifier recomputes `signature_input` from the canonical body and verifies it; it does not verify `signed_digest` alone.

  Key authorization: the key is valid for a report only if a local `verifier_trust_entry` matches all of:

```text
verifier_trust_entry = {
  verifier_id, allowed_versions[], allowed_implementation_digests[],
  key_id, public_key, algorithm, allowed_report_types[],
  allowed_claims[], not_before, not_after, revocation_refs[]
}
```

  The entry must match the report's `report_type` (which MUST be a member of `allowed_report_types`), `verifier_id`, `verifier_version`, `implementation_digest`, and `claims_checked ⊆ allowed_claims`. A key authorized for another verifier id, another implementation digest, or another report type is not authorized, even if the signature is cryptographically valid.

  `report_authentication` is excluded from the signed body. Any change to any report body field changes `verifier_report_digest` and `signature_input` and invalidates the signature. A report with a correct implementation pin but a substituted body is rejected as `report_authentication_invalid`.

  The basis body is exactly `basis_body = report_body_without_authentication ∪ {report_authentication, key_verdict}`; `basis_digest` is computed over it (Section 7.5.1 primitives), so a missing or altered `key_verdict` changes the basis digest.

  **Basis scope and reuse.** A basis has a scope that depends on its class; reuse requires the same scope and an applicable assertion property:

| Basis type | Class | Scope |
|---|---|---|
| `artifact-basis` | `reusable_configuration` | `(subject_kind, artifact_digest)` |
| `pin-entry` | `reusable_configuration` | `(subject_kind, subject_id, subject_revision, artifact_digest)` |
| `signature` | `reusable_configuration` | `(signed_digest)` |
| `binding-attestation` | `evidence_specific` | `(evidence_digest)` |
| `verifier-report` | `correction_specific` | `(correction_basis_digest, input_evidence_digests)` |

  Reuse is permitted when `(assertion property, subject, basis_scope)` matches. `evidence_digest` must match only for evidence-specific and correction-specific bases, because reusable configuration bases are shared across evidence and corrections by design. A reusable basis applied to a different subject/object is rejected as `basis_scope_mismatch`; a correction-specific basis used in another correction is rejected likewise. Replaying the same correction is idempotent. The basis must be committed before the correction (`basis_seq < correction.seq`). Reuse never carries trust forward: at every application the verifier revalidates the current trust configuration, key validity and revocation for the applicable time, and a changed configuration can make a previously reusable basis unusable.

  **Acyclic construction (normative order).**

```text
1. correction_basis_body = {
     schema: "tagw.clock-correction-basis/1",
     covered_records: [ { record_id, record_digest, defect_code }
                        sorted by record_id ],
     new_value, old_high_water, reason_code, reason_text_digest,
     clock_authority, authorization_digest
   }
   correction_basis_digest =
     H(DS("tagw.clock-correction-basis.v1") || JCS(correction_basis_body))

2. Evidence objects are produced and verified. A verifier report MUST
   reference correction_basis_digest (never correction_id) and MUST bind
   input_evidence_digests (sorted, excluding itself) and nonce.

3. evidence_digest values are computed.

4. correction_body = {
     schema: "tagw.clock-correction/1",
     covered_records: [ { record_id, record_digest, defect_code,
                          evidence_digests } ],
     new_value, old_high_water, reason_code, reason_text_digest,
     clock_authority, authorization_digest
   }
   correction_id =
     H(DS("tagw.clock-correction.v1") || JCS(correction_body))

5. The correction is committed.
```

  Forbidden references: no evidence object may contain `correction_id`, its own `evidence_digest`, or any value derived from the full correction body. The report's `input_evidence_digests` must equal the correction's evidence set minus the report itself; otherwise `correction_unverifiable`.

  Verifier-report authentication: `local-signature` is the **only** permitted method for `report_authentication`; it can never be `independent-verifier-report` or `pin-revision-match`. A verifier implementation pin is an additional identity check only and never authenticates report contents or substitutes for the report signature.

  Key lifecycle and applicable time: the signature key is evaluated at two distinct times, both recorded in the basis as

```text
key_verdict = {
  historical: { result, checked_at: issued_at,
                trust_snapshot_digest, revocation_snapshot_digest },
  current:    { result, checked_at: evaluation_time,
                trust_snapshot_digest, revocation_snapshot_digest }
}
result = "valid" | "revoked" | "expired" | "not_yet_valid" | "unknown"

trust_snapshot_body = {
  schema: "tagw.trust-config-snapshot/1",
  policy_version, entries: [verifier_trust_entry],
  effective_from, effective_until,
  issued_by: { domain, principal, key_id },
  issued_at, previous_snapshot_digest
}
trust_snapshot_digest =
  H(DS("tagw.trust-config-snapshot.v1") || JCS(trust_snapshot_body))
trust_snapshot_attestation = {
  key_id, algorithm: "Ed25519",
  signed_payload_type: "application/vnd.tagw.trust-snapshot.v1+json",
  signature                       // over PAE(payload_type, JCS(body))
}

revocation_snapshot_body = {
  schema: "tagw.revocation-snapshot/1",
  source_id, as_of,
  journal_head: { seq, digest },
  completeness: { mode: "contiguous", first_seq: 1,
                  last_seq, entry_count },
  entries: [journal_entry_body],
  issued_by: { domain, principal, key_id },
  issued_at
}
revocation_snapshot_digest =
  H(DS("tagw.revocation-snapshot.v1") || JCS(revocation_snapshot_body))
revocation_snapshot_attestation = {
  key_id, algorithm: "Ed25519",
  signed_payload_type: "application/vnd.tagw.revocation-snapshot.v1+json",
  signature
}

journal_entry_body = {
  schema: "tagw.revocation-journal-entry/1",
  source_id, journal_seq,
  subject_id, subject_kind, status, effective_at, reason,
  previous_entry_digest
}
journal_entry_digest =
  H(DS("tagw.revocation-journal-entry.v1") || JCS(journal_entry_body))
journal_genesis_digest =
  H(DS("tagw.revocation-journal-genesis.v1") || JCS({ source_id }))
// head(0) = { seq: 0, digest: journal_genesis_digest }
// head(n) = { seq: n, digest: journal_entry_digest(entry n) }
// entry n.previous_entry_digest MUST equal head(n-1).digest

snapshot_authority = {
  authority_id, domain, key_id, public_key, algorithm,
  scopes: ["trust-config", "revocation"],
  not_before, not_after, revocation_refs[]
}
revocation_source_authority = {
  source_id, domain, key_id, public_key, algorithm,
  not_before, not_after, revocation_refs[]
}
journal_head_statement_body = {
  schema: "tagw.revocation-journal-head/1",
  source_id, seq, digest, as_of, issued_at
}
journal_head_statement_digest =
  H(DS("tagw.revocation-journal-head.v1") ||
    JCS(journal_head_statement_body))
journal_head_statement_authentication = {
  key_id, algorithm: "Ed25519",
  signed_payload_type: "application/vnd.tagw.revocation-journal-head.v1+json",
  signature   // over PAE(payload_type, JCS(journal_head_statement_body))
}
```

  **Digest preimages.** `snapshot_digest` is not part of its own preimage: each digest is computed over the named `*_body` only, with the domain tags shown. The attestation is also excluded from the body digest. A body digest therefore proves byte identity of the body, nothing more.

  **Snapshot authentication (separate from content-addressing).** Each snapshot requires a valid `*_snapshot_attestation` over the exact PAE input, signed by a key resolved through a local `snapshot_authority` entry whose `scopes` include the relevant publication type and whose validity interval covers the attestation time. The issuer fields are checked against that authority; a self-declared `issued_by` with a valid self-computed digest is not authentic. If the authority entry, key or attestation cannot be verified, the corresponding `key_verdict` result is `unknown`.

  **Revocation journal and completeness.** The journal is an append-only chain: entry `n` binds `previous_entry_digest = head(n-1).digest`, and `head(n).digest = journal_entry_digest(entry n)`. A `revocation_snapshot` is usable only if:
  1. its `journal_head` equals an authenticated `journal_head_statement`, whose signature verifies under a `revocation_source_authority` entry matching `source_id`, with the exact PAE input above;
  2. its entries are exactly `journal_seq = 1..journal_head.seq`, each once, with recomputed digests and a chain from `journal_genesis_digest` to `journal_head.digest`;
  3. `completeness = {mode: "contiguous", first_seq: 1, last_seq: journal_head.seq, entry_count: journal_head.seq}`.

  A Merkle range-proof mode is **not defined in v1** and is deferred (OQ-52). An implementation MUST use contiguous mode or fail closed. Absence of a revocation is evidence only when the snapshot is authenticated and complete. An incomplete, unauthenticated or unavailable snapshot yields `unknown`, never `valid`.

  **Snapshot time binding.** The revocation snapshot and the journal-head statement must agree on time:
  - `revocation_snapshot_body.as_of == journal_head_statement_body.as_of` is required;
  - `journal_head_statement_body.as_of <= journal_head_statement_body.issued_at` is required: a signed statement cannot attest a journal state at a future instant the source could not yet have observed. A planned cutoff is not a verified state;
  - `journal_head_statement_body.issued_at <= revocation_snapshot_body.issued_at`;
  - the head-statement signing key is evaluated at `journal_head_statement_body.issued_at` (validity and revocation), and current usability at `evaluation_time`;
  - freshness of the absence-of-revocation claim is measured from the shared `as_of`, never from a later re-issue by the snapshot publisher.
  A correctly signed older head re-issued in a newer snapshot with a later `as_of`, or a head statement with a future `as_of`, is rejected as `correction_unverifiable`.

  **Trust snapshot chain.** `previous_snapshot_digest` is required except for the genesis snapshot. Genesis is identified by a pinned `trust_snapshot_genesis_digest` in protected local configuration, established out-of-band at deployment by the relying domain's operator/maintainer; a snapshot with no predecessor is genesis only if its digest equals that pin. Changing the pin is a maintainer-authorized re-bootstrap recorded as a new ownership-domain decision, not an ordinary update.

  The relying domain maintains a monotonic `trust_snapshot_head_digest` in protected configuration, initialized to the pinned genesis. A trust snapshot is selectable for time `t` only if: it is on the chain from the pinned genesis to the protected head, `effective_from <= t < effective_until`, and exactly one such snapshot exists. A snapshot not on that chain is rejected as rollback (`trust_snapshot_rollback`), even if correctly signed. Two different signed snapshots with overlapping effective intervals are equivocation and yield `unknown` (`trust_snapshot_equivocation`), never a silent choice. Head advancement requires an authorized snapshot attestation and is recorded; it can never move below the pinned genesis or the previously recorded head.

  `evaluation_time` is the frozen policy time of the correction evaluation, as defined in Section 8.1; it is recorded in the DecisionRecord and reused verbatim for replay. It is not the ledger read time or the process time. `key_verdict` is outside the signed report body and is included in the basis digest.

  Snapshot rules: both snapshots are content-addressed, retained with the decision, and verified against their digest before use. For the *historical* verdict, the trust snapshot must satisfy `effective_from <= issued_at < effective_until`, and the revocation snapshot must have `as_of >= issued_at`; entries with `effective_at <= issued_at` determine the key status at issuance. If either snapshot is unavailable or the digest does not verify, the historical result is `unknown` (never `valid`). For the *current* verdict, the trust snapshot in effect at `evaluation_time` and a revocation snapshot no older than the policy's freshness bound are used; unavailability yields `unknown`.

  Rules: (1) *Historical*: at `issued_at`, the key must satisfy `not_before <= issued_at < not_after` and must not have been revoked with an effective time at or before `issued_at`; otherwise the report was never authentically issued (`report_authentication_invalid`). (2) *Current*: a key revoked after attestation is historically authentic but not currently trusted; v1 conservatively makes the report unusable (`report_authentication_invalid`). (3) If either verdict is `unknown` because key or revocation evidence is unavailable, the reason is `correction_unverifiable`, not invalid. (4) The two verdicts are stored separately and never collapsed. A `historical = valid` is a verified result over the retrieved snapshot, never trust in a field signed by the verifier alone.
- **Binding protocol.** `binding_claim(property, evidence, subject) = {schema, property, evidence_digest, subject_kind, subject_id, subject_revision, subject_artifact_digest, bound_native_ids: [sorted], protocol_version}`; `binding_digest = H(DS("tagw.binding-claim.v1") || JCS(binding_claim))`. Verification recomputes it from the evidence and the subject record and requires equality with the attested digest.
  - `evidence_to_source`: every `bound_native_id` must match a native identifier declared by the source record, and the evidence payload digest must match the source artifact's recorded content digest. The binding is `verified` only if the attestation is authenticated; otherwise it is at best `declared`.
  - `evidence_to_adapter`: the adapter artifact digest must equal the attested one, and the adapter must attest that it produced `evidence_digest`. A digest of adapter code proves identity of code, not that this code produced this observation; without a production attestation the binding is `declared`.
  - A binding that cannot be established is `unavailable` and cannot support covering a healthy trusted record.
- **Fail-closed rules.** Missing fields, unsupported method, method/basis mismatch, or unresolved binding ⇒ the correction is **not applied** and `correction_unverifiable` is reported. A proven signature, key-authorization or key-lifecycle failure ⇒ not applied and `report_authentication_invalid`. When the failure cannot be classified because key status or evidence is unavailable ⇒ `correction_unverifiable`. In all cases the high-water is unchanged. Declared-only provenance is never promoted. A deployment policy cannot override failed or unavailable mandatory verification.
- **Disposition and reason are separate.** `correction_disposition = applied | not_applied`; `reason_code` is one of `correction_invalid` (authentic available evidence that does not establish the defect predicate, or an overlay constraint failure), `correction_unverifiable` (evidence missing, mismatched or unresolved, or authentication could not be established because required verification inputs are unavailable), `report_authentication_invalid` (the report signature or key authorization/lifecycle check failed), `duplicate_coverage`, `basis_scope_mismatch`, `witness_not_trusted`, `witness_order_invalid`, `witness_not_available_at_correction`, `circular_evidence`. Only `applied` changes the overlay.
- **Bounded exception.** Declared-only authentication is permitted only for corrections covering records already carrying `clock_trusted: false`, is recorded explicitly in the DecisionRecord, and MUST NOT be used to invalidate a `clock_trusted: true` record with a healthy basis.
- **Independent verifier duties.** Without gateway-private helpers, it verifies each property assertion separately, recomputes both binding claims, checks method/basis compatibility, validates basis resolution and ordering, checks the verifier report's own authentication and anti-replay binding, and establishes claim validity separately from authentication and integrity.
- **Negative fixtures.**

| # | Fixture | Expected |
|---|---|---|
| 1 | Source `origin_authentication` verified, adapter declared, covered record healthy and trusted | `not_applied` / `correction_unverifiable` (adapter origin not verified). If the record is already `clock_trusted: false`, the correction may apply on the source defect, with adapter recorded `declared` |
| 2 | Adapter verified, source declared | `not_applied` / `correction_unverifiable` for a healthy trusted record |
| 3 | `verified` without `basis_digest` | `not_applied` / `correction_unverifiable` |
| 4 | Correct digest, unauthenticated source | `not_applied` / `correction_unverifiable` |
| 5 | Authentic adapter artifact, no production attestation | `not_applied` / `correction_unverifiable` (binding not established) |
| 6 | Unsupported method | `not_applied` / `correction_unverifiable` |
| 7 | Valid authentication, evidence does not establish the defect | `not_applied` / `correction_invalid` |
| 8 | Declared-only provenance, policy attempts promotion | Remains `declared`; policy cannot promote; if used to cover a healthy trusted record, `not_applied` / `correction_unverifiable` |
| 9 | `artifact-digest-match` with `pin-entry` basis | `not_applied` / `correction_unverifiable` (method/basis mismatch) |
| 10 | `pin-revision-match` with `signature` basis | `not_applied` / `correction_unverifiable` |
| 11 | Basis committed after the correction | `not_applied` / `correction_unverifiable` |
| 12 | Verifier report authenticated by its own report method | `not_applied` / `circular_evidence` |
| 13 | Report references `correction_basis_digest`; evidence set matches; acyclic | `applied` |
| 14 | Report references `correction_id` | `not_applied` / `circular_evidence` |
| 15 | Report input set differs from the correction's evidence set minus the report | `not_applied` / `correction_unverifiable` |
| 16 | Unsigned `binding-attestation` used to claim `evidence_to_adapter = verified` | `not_applied` / `correction_unverifiable` (binding at best declared) |
| 17 | Adapter artifact verified, attester `declared`, covered record healthy trusted | `not_applied` / `correction_unverifiable` |
| 18 | Attester key expired, revoked or not authorized for this adapter/revision | `not_applied` / `correction_unverifiable` |
| 19 | Same reusable `pin-entry` basis used by two corrections for the same subject/property | Both may apply; reuse is permitted |
| 20 | `verifier-report` basis from correction C1 reused in correction C2 | `not_applied` / `basis_scope_mismatch` |
| 21 | Correct verifier implementation pin, but report body substituted | `not_applied` / `report_authentication_invalid` |
| 22 | Signature computed over a different report digest | `not_applied` / `report_authentication_invalid` |
| 23 | One report body field changed after signing | `not_applied` / `report_authentication_invalid` |
| 24 | `signed_digest` missing or not equal to `verifier_report_digest` | `not_applied` / `report_authentication_invalid` |
| 25 | Reusable `pin-entry` used by two corrections for the same subject/revision | Both may apply; reuse permitted |
| 26 | `pin-entry` reused after the subject revision changed | `not_applied` / `basis_scope_mismatch` |
| 27 | `artifact-basis` reused for the same artifact across evidence, then for a different artifact | First allowed; second `basis_scope_mismatch` |
| 28 | `signature` basis reused for the same `signed_digest`, then for a different one | First allowed; second `basis_scope_mismatch` |
| 29 | Report signature valid, but the signing key is revoked before the applicable verification time | `not_applied` / `report_authentication_invalid` |
| 30 | Report signature valid, but the key was outside its validity interval at `issued_at` | `not_applied` / `report_authentication_invalid` |
| 31 | Report signature valid, but key validity or revocation status cannot be established | `not_applied` / `correction_unverifiable` |
| 32 | Signature bytes are proven wrong | `not_applied` / `report_authentication_invalid` |
| 33 | Key authorized for a different `verifier_id` | `not_applied` / `report_authentication_invalid` |
| 34 | Key authorized for a different implementation digest | `not_applied` / `report_authentication_invalid` |
| 35 | Key historically valid, now revoked | `not_applied` / `report_authentication_invalid`; `key_verdict.historical = valid`, `current = revoked` |
| 36 | Caller supplies a verification time different from the recorded `evaluation_time` | `not_applied` / `correction_unverifiable`; replay must use the recorded `evaluation_time` |
| 37 | `signature` basis reused after the trust configuration changed, but the key is still authorized | Reuse permitted after revalidation; correction may apply |
| 38 | Signature over `signed_digest` bytes instead of the defined PAE input | `not_applied` / `report_authentication_invalid` |
| 39 | Basis scope matches, but the current trust entry no longer authorizes the key (revoked or absent) | `not_applied` / `report_authentication_invalid` |
| 40 | Current authorization status of the key cannot be established | `not_applied` / `correction_unverifiable` |
| 41 | Signature valid, but `report_type` is not in `allowed_report_types` | `not_applied` / `report_authentication_invalid` |
| 42 | `key_verdict` missing from the basis body | `not_applied` / `correction_unverifiable` (basis digest mismatch) |
| 43 | `key_verdict` altered after `basis_digest` was computed | `not_applied` / `correction_unverifiable` (basis does not resolve) |
| 44 | Historical trust/revocation snapshot unavailable, so `historical` would be `valid` only by trusting the field | `not_applied` / `correction_unverifiable` |
| 45 | Trust snapshot has a valid self-computed digest but no valid attestation from an authorized snapshot authority | `not_applied` / `correction_unverifiable` (`historical = unknown`) |
| 46 | Trust snapshot is signed by a key whose authority is not scoped for `trust-config` | `not_applied` / `correction_unverifiable` |
| 47 | Revocation snapshot `journal_head` does not match the authenticated journal-head statement | `not_applied` / `correction_unverifiable` |
| 48 | Revocation snapshot is authenticated but incomplete (entries do not cover `1..head.seq`) | `not_applied` / `correction_unverifiable` |
| 49 | Journal entry missing from the contiguous range | `not_applied` / `correction_unverifiable` |
| 50 | Journal entries reordered | `not_applied` / `correction_unverifiable` |
| 51 | One journal entry digest substituted | `not_applied` / `correction_unverifiable` |
| 52 | `previous_entry_digest` does not match the prior head | `not_applied` / `correction_unverifiable` |
| 53 | Journal-head statement signed by a key not authorized for that `source_id` | `not_applied` / `correction_unverifiable` |
| 54 | Merkle range mode requested (not defined in v1) | `not_applied` / `correction_unverifiable` |
| 55 | Trust snapshot is validly signed but not on the chain to the protected head (rollback) | `not_applied` / `correction_unverifiable` (`trust_snapshot_rollback`) |
| 56 | Two validly signed trust snapshots with overlapping effective intervals (equivocation) | `not_applied` / `correction_unverifiable` (`trust_snapshot_equivocation`) |
| 57 | Snapshot re-issues an old, correctly signed head with a later `as_of` than the head statement | `not_applied` / `correction_unverifiable` |
| 58 | Snapshot has no predecessor but its digest is not the pinned genesis | `not_applied` / `correction_unverifiable` (`trust_snapshot_rollback`) |
| 59 | Trust snapshot head is below the pinned genesis or the previously recorded head | `not_applied` / `correction_unverifiable` (`trust_snapshot_rollback`) |
| 60 | Journal-head statement has `as_of` later than its `issued_at` (future cutoff) | `not_applied` / `correction_unverifiable` |
| 61 | Binding attestation signed, but the adapter id/revision is not in the attester authority entry | `not_applied` / `correction_unverifiable` |
| 62 | Attester key was expired or not yet valid at the attestation `issued_at` | `not_applied` / `correction_unverifiable` |
| 63 | Binding attestation signature computed over raw JCS body instead of the defined PAE input | `not_applied` / `correction_unverifiable` |
| 64 | Attester key is currently revoked, though valid at `issued_at` | `not_applied` / `correction_unverifiable` |

- Fixture (witness later invalidated): r1 10:00 trusted; r3 13:00 committed healthy; r4 10:20 trusted witness. Correction C1 covers r4 using E0 (proof r4 is defective), base 10:10: effective = max(10:10, 13:00) = 13:00. Correction C2 tries to cover r3 using r4 as witness: at C2's sequence, r4 is already covered by C1, so the witness is not trusted and C2 is rejected as `witness_not_trusted`; effective stays 13:00. A witness ordered earlier than the covered record cannot be used regardless of its trust status.

- Corrections are an **overlay**, never a mutation of history:

```text
base_trusted(r)      = r.clock_trusted           // as committed
overlay_trusted(r)   = false if any correction covers r, else base_trusted(r)
clock_epoch_base     = new_value of the latest applied correction (by correction_seq),
                       or 0 if none
effective_high_water = max(clock_epoch_base,
                           max(evaluation_time(r) for overlay_trusted(r)))
```

  - A correction can only invalidate records, never resurrect them: no operation sets `overlay_trusted` back to true.
  - A correction MUST NOT lower the effective value below the maximum `evaluation_time` of records that remain trusted and are not covered. It may lower the effective value only when no trusted record above `new_value` remains. A second correction that invalidates additional records may therefore lower the value further.
  - `clock_epoch_base` is the **latest applied correction value**, not a running maximum: corrections are ordered by `correction_seq`, and each applied correction replaces the base.
  - Repeated coverage: if a record is already covered, a later correction covering it MUST reference the prior `correction_id` and provide new evidence for a distinct defect interval; otherwise it is rejected as `duplicate_coverage`. Reapplying an identical correction is idempotent by `correction_id`.
  - Historical DecisionRecords keep their original `evaluation_time`, `clock_trusted` field and fingerprint. The overlay applies only to future evaluations; replay uses the original recorded values.
  - The overlay is recomputable from the committed log, so it is auditable and reproducible.
  - Fixture (sequential corrections with evidence): r1 10:00 trusted healthy; r2 12:00 committed with `clock_forward_jump` and evidence E1; r3 13:00 committed as healthy but contradicted by r4 10:20, which is trusted and ordered later, so 13:00 is impossible beyond uncertainty; evidence E2 binds r3 and r4. Correction 1 covers r2 with E1, base 10:30: effective = max(10:30, 13:00) = 13:00. Correction 2 covers r3 with E2, base 10:45: effective = max(10:45, 10:00) = 10:45. Negative fixtures: covering r1 by authority alone is rejected; covering r2 with evidence that does not bind r2 is rejected; a missing E1 makes the correction unverifiable; covering r2 again without new evidence is `duplicate_coverage`.
- Replay of a historical decision uses the recorded values and does not apply later corrections to past records.
- Not provided: protection against the host administrator or a compromised gateway account, an external trusted time authority, or a global time reference. The uncertainty and forward-step configuration are local trust inputs and may be misconfigured (residual).

### 8.6 Tests

TM01–TM37 as recorded in the Issue #29 revision history (rev 2–7), including: missing field; expiry within uncertainty; future timestamp; clock rollback/forward jump; revocation source unavailable; post-as-of revocation residual; replay labelling; divergent domain policies; record binding; cache failure separated from input failure; log unavailability; torn tail; retention compaction; commit ordering; operation retry; client resubmission semantics.

## 9. Decision semantics and failure behavior

- `rejected`: at least one required rule was evaluated and its predicate is demonstrably false. This outcome dominates any unknown condition.
- `needs_review`: no required rule is demonstrably violated, but at least one required condition was not established (missing, unavailable, unverifiable, unknown, or tooling error).
- `accepted`: every required rule is `ok` and no unresolved conflict exists.

The three outcomes are exhaustive and mutually exclusive, and the order `rejected > needs_review > accepted` is fixed.

Identical duplicate checks collapse deterministically. Conflicting results for the same required check are an explicit conflict and fail closed; a definitely verified violation still forces `rejected`. First-wins is prohibited. Optional evidence never upgrades a decision.

Tooling failure maps to `error`, never fabricated `failed`. Missing evidence is never positive evidence.

These rules are profile-independent. A profile may add stricter requirements, but it cannot weaken the accept, precedence or fail-closed constraints listed in Section 7.4.

### 9.1 Native result to normalized status mapping

`failed` means the relevant predicate was evaluated and found false. It is never a tooling or availability failure.

| Source | Native result | Normalized status |
|---|---|---|
| CB | build result `exitCode == 0` and `blockedBy == null` | `ok` |
| CB | completed build result with `exitCode != 0` or `blockedBy != null` (real diagnostics) | `failed` |
| CB | CLI error document, timeout, spawn failure, unparseable output | `error` |
| UIA identity | required descriptor record rejected at the UIA boundary | `failed` |
| UIA identity | participant/version binding mismatch | `failed` |
| UIA identity | no valid record for the expected version | `unavailable` |
| UIA provenance | required claims unverified, no applicable trusted assessment, no traversal path | `insufficient` |
| UIA provenance | cycle breaks the required proof | `failed` |
| UIA provenance | mechanism failure | `error` |
| Wellknown | observation not requested | `not_requested` |
| Wellknown | fresh observation (supplementary only) | `ok` |
| Wellknown | stale observation | `unknown` |
| Wellknown | malformed fixture | `error` |
| Wellknown | rate-limited or unreachable | `unavailable` |

Predicate evaluation over the normalized status is exact: `status_ok` is true iff `status == "ok"`; `status_failed` iff `status == "failed"`; `status_in [..]` is membership. `authenticated_by_trusted_issuer`, `claim_verified`, `fresh_within` and `no_conflict` are evaluated over evidence metadata, not over the status string. An adapter MUST NOT map a tooling failure to `failed`, and MUST NOT map missing evidence to `ok`.

## 10. Human review in v1

Human review is **display/audit only** in v1 (MDR-1.4). Operator verdicts may be recorded and shown, but they are not positive decision evidence, do not satisfy required rules, and carry no anchor or lifecycle guarantee.

Shipped behaviour must be stated precisely: the current repository contains a `demo.strict.local_acceptance` profile and a UIA adapter path in which an applicable active operator acceptance can raise the provenance rule from `insufficient` to `ok`. That behaviour is **outside the v1 baseline** and is not a v1 guarantee. Retaining, restricting or removing it is a separate code decision requiring explicit maintainer approval; until then it must be documented as demo-only and must not be treated as a ratified trust mechanism. Stored acceptance records are retained for audit but are not decision-bearing in v1.

Any decision-bearing acceptance is a later, separately authorized profile with its own authentication, authorization, anchored lifecycle and threat model. The only open item in v1 is the exact local format for display-only verdicts, if they are recorded at all.

## 11. Security considerations and non-authorization

- `accepted` means only that the selected local policy accepted the evaluated evidence for the stated request/context. It is not a capability, credential, grant, invocation instruction or proof of runtime behavior.
- Execution authorization belongs to the CORE-003 execution runtime and is not implemented here.
- Signatures and digests establish integrity and, with a managed key and trust binding, origin of a statement. They do not establish truth, competence, honesty or authority.
- Discovery metadata and Wellknown observations are untrusted context, never identity or trust.

## 12. Conformance

- Deterministic fixtures for accepted, rejected and needs_review outcomes.
- An independent verifier (Experiment B) implementing this contract from text alone, reproducing DecisionRecord fingerprints for the fixture corpus.
- Experiment A (two configurations of one implementation) is optional and demonstrates policy isolation only, not interoperability.
- Unit tests, named test IDs and normative prose are not conformance evidence.

### 12.1 Versioned conformance corpus

The normative contract includes a self-contained, versioned corpus (`tagw.conformance/1`) that an independent implementation can execute using only the published RFC and fixtures. It contains:

1. Canonical input evidence (native documents and their exact bytes).
2. Expected normalized evidence (`EvidenceRef` and normalized statuses).
3. Expected temporal verdicts, including each case in the Section 8.2 mapping.
4. Expected policy outcomes, including conflict and freshness cases.
5. DecisionRecord preimages and expected canonical serializations.
6. Expected SHA-256 fingerprints and event identifiers, including the Section 7.5.1 vector.
7. Negative fixtures: malformed profile (each validity constraint), duplicate/conflicting required claims, unknown issuer, unavailable revocation source, stale/unverifiable revocation, invalid temporal evidence, undeclared clock uncertainty.

Rules:

- The corpus is versioned with the contract; a change to normative behavior requires a corpus version change.
- The independent verifier MUST NOT import private helpers or internal modules of the reference gateway. If it does, it tests internal consistency, not conformance.
- Expected values are generated from the normative definitions, not from the reference implementation's output alone; a mismatch is a finding against one of them.
- The corpus lives at `docs/rfcs/conformance/` (manifest + standalone runner + vectors). It must be executed by an independent implementation before the RFC is declared ratifiable.

## 13. Open questions

- Exact freshness policy per evidence type.
- TrustPolicy representation and key/identity binding.
- Scope and retention of the independent verifier experiment.
- Exact local format for display-only human verdicts.
- Archive/provider decisions (OQ-33) remain outside v1; no recoverability is claimed.

## 14. Acceptance criteria for ratification

- [ ] F-37 temporal contract accepted.
- [ ] Ownership boundaries per Issue #49 accepted.
- [ ] No v1 text claims ledger, recovery or execution guarantees.
- [ ] Every normative rule maps to a deterministic test.
- [ ] The component digest fixture vector in Section 7.5.1 is reproduced by an independent implementation.
- [ ] The native-to-normalized status mapping in Section 9.1 is implemented and tested.
- [ ] `review_snapshot_digest` is excluded from the semantic fingerprint; a fixture shows that changing only the review snapshot leaves the fingerprint unchanged.
- [ ] The conflict and freshness policy enums are validated, and negative fixtures prove a profile cannot weaken fail-closed behavior.
- [ ] The temporal verdict-to-outcome mapping in Section 8.2 is implemented for every listed case.
- [ ] The clock contract and `clock_correction` authority are documented and tested, including the correction that cannot lower a trusted high-water.
- [ ] Declared provenance is distinguished from verified provenance; no adapter reports a pin it did not check.
- [ ] The versioned conformance corpus in Section 12.1 exists in the repository (`docs/rfcs/conformance/`) and has been executed by an independent implementation without reference-gateway internals. **This is a ratification blocker until independent execution is recorded.**
- [ ] Clock health is derived from the previous observation (not the high-water); `unverified_after_restart` yields `needs_review` with no policy override; Section 7.6 and Section 8.5 use the same `effective_high_water`; sequential corrections are tested, including a valid second correction that lowers the effective value after invalidating additional records.
- [ ] A clock correction can cover a record only with verifiable defect evidence bound to that record; authority alone is insufficient; negative fixtures (healthy record, unrelated evidence, missing evidence, duplicate coverage) are tested; `correction_id` uses the complete canonical preimage excluding `correction_seq` and `created_at`.
- [ ] Correction evidence has a normative trust and dependency model: witness trust is evaluated against the overlay as of `s - 1`, evidence dependencies are acyclic, evidence provenance is declared-versus-verified, and a fixture shows a witness invalidated by an earlier correction being rejected.
- [ ] Witness sequence positions are strictly `r.seq < w.seq < correction.seq`, with fixtures for future, earlier and equal/ambiguous positions.
- [ ] Correction evidence provenance distinguishes integrity, source authenticity and claim validity; fail-closed rules and the bounded declared-only exception are tested.
- [ ] Source and adapter authentication are independently represented, every `verified` state has a mandatory verifiable basis, supported methods are a closed normative set, evidence-to-source and evidence-to-adapter bindings are explicit, and the negative fixture table in Section 8.5 is present.
- [ ] Each provenance property (`artifact_integrity`, `artifact_identity`, `origin_authentication`, `evidence_to_source`, `evidence_to_adapter`) has its own assertion; method/basis compatibility is enforced; all typed basis schemas and both binding-claim preimages are defined; verifier reports are authenticated against their exact canonical body (a pin authenticates only the implementation) and bound against replay; `correction_disposition` is separate from `reason_code`; basis reuse follows class-specific scope; the negative fixture table in Section 8.5 is present.
- [ ] Conflict policy is restricted to `needs_review`; rejection on conflict requires an explicit `no_conflict` rule.
- [ ] Provenance records per-assertion basis, including adapter identity, and represents mixed verification states without a global flag.
- [ ] Independent verifier scope agreed.
- [ ] Implementation authorization remains a separate maintainer decision.

## Appendix A — Upstream boundaries

- UIA (CORE-001) owns identity/credentials/lineage/assessment/acceptance; CORE-004 owns generic evidence semantics.
- CB/PAP owns declared-contract compilation, build identity, diagnostics and the PAP verification contract.
- `p-e` coordinates vocabulary only; its single-authority semantics are not a distributed-fencing precedent.
- The gateway owns local trust enforcement and this DecisionRecord; the execution runtime owns invocation and authority.

## Appendix B — Deferred ledger profile

The shared-ledger and archive-profile findings (F-35, F-36 recoverability, F-38–F-54, and the archive-durability finding) remain valid for a possible later RFC; they are not v1 evidence. **F-37 is explicitly excluded from that deferral:** it remains a v1 ratification blocker and is specified in Section 8. F-36 retention policy is a policy statement only; recoverability remains open. All deferred material requires a separate RFC, threat model and maintainer authorization.

**Reviewer-ID collision note.** Finding numbers are not globally unique across reviewers: `F-19` was used both for the ledger-profile archive-durability finding and for a provenance-verification task. Where ambiguity matters, ledger-profile findings are prefixed `L-` (for example `L-F19`). The revision history below names the reviewer context for each entry.

## Appendix C — Revision history

- v1 reduced outline: Issue #29 comment 7657643473.
- Rev 2 (consistency with MDR-1): comment 7657725297.
- Rev 3 (clock input versus cache side effect): comment 7657842188.
- Rev 4 (local decision log, not shared ledger): comment 7657989914.
- Rev 5 (append status, replay inputs): comment 7658100336.
- Rev 6 (commit ordering, retry identity, retention high-water): comment 7658172040.
- Rev 7 (retry scope is internal recovery only): comment 7658210626.
- Documentation requirement (at-least-once client semantics): comment 7658238393.
- Rev 8 (auditor F-01–F-05): component digest definitions and fixture vector; temporal DENY fixed to `rejected`; native status mapping; review snapshot excluded from the semantic fingerprint; `evaluation_time` described as local policy time, not an independently trusted timestamp.
- Rev 9 (PR review F-01–F-07): closed enums and validity constraints for conflict and freshness policy; normative temporal verdict-to-outcome table; clock contract with correction authority and limits; declared-versus-verified evidence provenance; audit-only review snapshot separation reaffirmed; versioned conformance corpus requirements.
- Rev 10 (second-round review F-08–F-11): conflict policy restricted to `needs_review` (rejection on conflict requires an explicit `no_conflict` rule); clock health measured against the previous observation with restart semantics; clock-correction overlay defined; provenance schema made per-assertion consistent, including adapter identity.
- Rev 11 (review F-12–F-13): restart clock status fixed to `UNKNOWN -> needs_review` with no policy override; Section 7.6 now uses the same `effective_high_water` as Section 8.5; `clock_epoch_base` is the latest applied correction value, with ordering, idempotency and a sequential-correction fixture.
- Rev 12 (review F-14): a clock correction may cover a record only with verifiable defect evidence bound to that record; authority alone is insufficient; complete `correction_id` preimage and repeated-coverage rules defined; negative fixtures added.
- Rev 13 (review F-15): correction evidence trust and dependency model defined; witness trust is evaluated against the overlay before the correction; circular evidence is rejected; evidence schema and provenance checks specified; witness-invalidated fixture added.
- Rev 14 (review F-16–F-17): witness sequence strictly between the covered record and the correction; provenance contract separates integrity, source authenticity and claim validity, with fail-closed rules and a bounded declared-only exception for already-untrusted records.
- Rev 15 (review F-18): source and adapter authentication represented independently; closed v1 authentication method set; mandatory verification basis with typed basis objects; explicit evidence-to-source and evidence-to-adapter bindings; independent verifier duties and eight negative fixtures; `correction_unverifiable` distinguished from `correction_invalid`.
- Rev 16 (review F-18 residual; the provenance task was also labelled F-19 by the reviewer): per-property authentication assertions with method/basis compatibility; five typed basis schemas and resolution/ordering rules; formal binding-claim preimages and verification; verifier-report anti-circularity and anti-replay; disposition separated from reason code; twelve negative fixtures.
- Rev 17 (review P1-A/P1-B/P2): acyclic correction construction with `correction_basis_digest` and a normative computation order; adapter production-attester authentication contract; basis classes and reuse rules; fixture count references reconciled; reviewer-ID collision between the ledger archive finding and the provenance task documented with the `L-` prefix convention.
- Rev 18 (review report authentication and basis reuse): verifier report has an exact signed preimage (`report_body_without_authentication`), domain-separated digest and mandatory `local-signature`; `pin-revision-match` authenticates only the verifier implementation; basis reuse is defined by class-specific scope rather than a full tuple that included `evidence_digest`; eight further fixtures added.
- Rev 19 (review report authentication residual): removed the obsolete `pin-revision-match` alternative for report authentication; `local-signature` is the only permitted method; key-validity and revocation applicable-time semantics defined with historical versus current verdicts; three key-lifecycle fixtures added.
- Rev 20 (review report authentication and basis reuse residual): exact Ed25519 signature input defined via DSSE PAE; `report_authentication_invalid` added to the closed reason enum with explicit classification precedence; `policy_time` replaced by the defined `evaluation_time`; `key_verdict` structure for historical/current results specified; verifier trust-entry authorization mapping formalized; basis reuse now requires revalidation of current trust; eight further fixtures added.
- Rev 21 (review verifier authorization and key-verdict reproducibility): `report_type` is a signed field checked against `allowed_report_types`; `key_verdict` is a mandatory member of the verifier-report basis body and therefore of the basis digest; historical/current trust and revocation snapshots with required fields, availability and time rules are defined; `correction_unverifiable` wording no longer conflates proven authentication failure with unavailable inputs; the ambiguous fixture is split and five further fixtures are added.
- Rev 22 (review snapshot authenticity F-20): snapshot digest preimages and domain tags defined over bodies excluding their own digest and attestation; snapshot authority entries and Ed25519 attestations over exact PAE inputs defined; authenticated journal-head statement and completeness proof required before an absent revocation counts as evidence; four further fixtures added.
- Rev 23 (review completeness proof F-21): revocation journal entry body and digest, genesis and head chaining defined; journal-head statement body, digest and PAE input defined; `revocation_source_authority` trust mapping added; completeness restricted to fully specified contiguous mode (Merkle range deferred as OQ-52); trust snapshot chain, rollback and equivocation rules added; eight further fixtures added.
- Rev 24 (review F-22 and genesis bootstrap): snapshot `as_of` bound to the journal-head statement `as_of`, with head-statement issuance and key time rules and freshness measured from the shared as-of; trust-snapshot genesis is a pinned local digest with an explicit re-bootstrap procedure; three further fixtures added.
- Rev 25 (review F-22 residual): journal-head statement `as_of` must not exceed its `issued_at`; a future cutoff is not a verified state; fixture 60 added.
- Rev 26 (final closure review): `binding-attestation` has an exact canonical body, digest, PAE signature input, `adapter_attester_authority` resolution and time checks; `signature` basis scope is explicitly `signed_digest` only, with trust configuration revalidated per use (fixture 37 reconciled); four further fixtures added.
- Rev 27 (conformance corpus): `tagw.conformance/1` committed under `docs/rfcs/conformance/` with a standalone runner (Node built-ins only; 37 checks over 5 vectors) covering fingerprint/event identity, canonical record digest, temporal mapping, policy precedence and profile validity. The corpus exposed and corrected an inconsistency in the RFC's §7.5.1 vector: the expected fingerprint had been computed with the policy artifact digest in place of the policy profile digest. Independent execution is still required before F-07 can be closed.
- Rev 28 (JCS review): key ordering is stated as UTF-16 code-unit order per RFC 8785 (not code-point order); explicit pre-validation rejects non-NFC strings, unpaired surrogates and unsafe integers; the runner enforces these; canonical-edition vectors added; the expected-value generator is committed at `docs/rfcs/conformance/tools/generate-expected.py`.
- Rev 29 (corpus hardening): strict JSON text validation (duplicate keys rejected; decimal/exponent number forms rejected before rounding); PAE framing vectors with multibyte UTF-8 lengths; executable binding-attestation vectors (test-only Ed25519 key) covering valid signature, unauthorized adapter, wrong signature, mutated body, key invalid at issuance and current revocation.
- Rev 30 (binding-attestation conformance): `evidence_type` is an explicit field of `binding_attestation_body` (it was previously only implied by `authorized_evidence_types`); the corpus checks the attestation digest separately from the signature and exercises adapter revision and evidence type authorization.
- Rev 31 (key resolution conformance): the corpus resolves the attestation key by `key_id` through the authority entry, checks algorithm agreement, and verifies the signature under the resolved key; unknown/mismatched key IDs and unsupported/mismatched algorithms are negative vectors.
- Rev 32 (authority key representation): `adapter_attester_authority.public_key` is defined as base64 DER SubjectPublicKeyInfo (SPKI); the runner and vectors use that exact field name; the unused top-level key is removed from the vector.
- Rev 33 (corpus coverage): added EvidenceRef provenance-consistency vectors, complete DecisionRecord field/serialization vectors, correction-witness ordering vectors, and trust-snapshot authentication vectors (valid, invalid signature, unauthorized scope, key invalid, rollback, equivocation, not effective, revoked). The corpus now has 13 vectors; independent execution remains outstanding.
- Rev 34 (corpus depth): EvidenceRef validation now requires the `verified` boolean and a typed `declared` object per role; DecisionRecord validation covers nested `request`, `temporal`, `evaluator`, `authorization`, evidence items and rule outcomes; witness overlay is recomputed from prior corrections and dependency cycles are detected; snapshot authentication resolves `attestation.key_id` against the authority, checks algorithms, and derives rollback/equivocation from the snapshot chain rather than supplied booleans.
