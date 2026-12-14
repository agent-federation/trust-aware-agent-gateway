# CP-002.4.0 — Protocol Alignment Specification
## Contribution Evidence Package ↔ Trust-Aware Agent Gateway

**Status:** Proposed  
**Workstream:** CP-002.4 Gateway Pilot  
**Phase:** CP-002.4.0 — Protocol Alignment  
**Target repositories:**
- `agent-federation/.github`
- `agent-federation/trust-aware-agent-gateway`

**Normative baseline:**
- Agent Contributor Task Contract — current ratified version in `agent-federation/.github`
- Contribution Evidence Package — `agent-federation-contribution-evidence` v0.1.0
- Trust-Aware Agent Gateway RFC v1 — Issue #29 / PR #52, subject to ratification and implementation authorization
- UIA and Contract Builder/PAP — versions pinned by the Gateway's authoritative `docs/pins.json`

**Implementation authorization:** None. This document defines protocol alignment only.

---

## 1. Purpose

Define a deterministic, read-only interoperability contract between the Agent Federation Contribution Evidence Package (CEP) and the Trust-Aware Agent Gateway (Gateway).

The specification must answer:

1. How a Gateway identifies and accepts a CEP package.
2. How it validates package structure, document relationships, and integrity claims.
3. How package documents are represented through Gateway `EvidenceRef`.
4. How source assertions and verification claims retain their epistemic boundaries.
5. How validation outcomes and limitations are exposed to Gateway policy evaluation.
6. How the integration avoids changing existing Gateway decision semantics.

The objective is not to make contribution evidence trusted by default. It is to make it consumable without losing provenance, limitations, or the distinction between producer assertions and independent verification.

## 2. Non-goals

This specification does not:

- authorize implementation of a Gateway adapter;
- ratify or modify Gateway RFC v1;
- redefine UIA, Contract Builder, PAP, or their native evidence semantics;
- introduce a shared federation ledger or global trust registry;
- authenticate contributors, tools, repositories, or CI providers;
- treat CEP provenance labels as cryptographic proof;
- establish code correctness, safety, or policy compliance;
- grant permissions or authorize repository modifications;
- approve contributions, merge pull requests, or invoke target agents;
- modify Gateway trust anchors, local policies, or assessor configuration;
- replace the Gateway's existing native evidence sources.

CEP is an additional evidence source. It is not a replacement for native CB/UIA evidence.

## 3. Architectural model

### 3.1 Two different protocol objects

**Contribution Evidence Package** is a multi-document package describing one bounded contribution:

- `task.json`
- `changes.json`
- `tests.json`
- `invariant-checks.json`
- `provenance.json`
- `limitations.json`

The package is validated as a related unit. Its documents contain cross-references and shared identifiers.

**Gateway EvidenceRef** is a transport envelope for an evidence object. It identifies bytes and describes their source and provenance. It does not define the semantic meaning of the referenced object.

Therefore:

- A complete CEP package MUST NOT be represented as one opaque EvidenceRef without preserving its internal document structure.
- Each CEP document MAY be represented by an individual EvidenceRef.
- A package-level reference MAY be used as a locator for package discovery, but MUST NOT replace document-level validation or references.
- EvidenceRef metadata MUST NOT silently upgrade the assurance level of the underlying CEP claims.

### 3.2 Intended data flow

    Contribution Producer
            |
            v
    CEP Package (six documents)
            |
            v
    Package Discovery
            |
            v
    Package Structural Validation
            |
            v
    Cross-document Consistency
            |
            v
    Integrity and Reference Checks
            |
            v
    CEP-to-Gateway Evidence Mapping
            |
            v
    Gateway Evidence Inputs
            |
            v
    Existing Local Policy Evaluation
            |
            v
    Existing DecisionRecord

The CEP consumer MUST be read-only.

It MUST NOT modify the package, task contract, repository, trust policy, trust anchors, or existing DecisionRecord history.

## 4. Package acceptance contract

### 4.1 Package identity

A conforming package MUST identify:

- format: `agent-federation-contribution-evidence`;
- format version: `0.1.0`;
- a single `taskId` shared by all package documents;
- the required document set;
- the exact source task contract snapshot and its declared digest, as specified by CEP v0.1.0.

The Gateway MUST validate the package against the CEP version it explicitly supports.

Unknown major or otherwise unsupported format versions MUST NOT be interpreted optimistically.

### 4.2 Package discovery

The consumer MUST receive an explicit package locator or an explicitly supplied set of package documents.

It MUST NOT discover or download arbitrary packages by following untrusted URLs embedded in evidence.

Permitted input mechanisms are implementation-specific, but the alignment contract requires:

- explicit package origin;
- explicit package document set;
- no implicit network retrieval;
- no arbitrary URL fetching during validation.

If a package document is missing, duplicated, or cannot be read, the package MUST NOT be treated as complete.

### 4.3 Validation stages

The consumer MUST distinguish these stages:

1. **Discovery** — package and documents were located.
2. **Parsing** — documents are valid JSON and parse successfully.
3. **Schema validation** — each document conforms to its supported CEP schema.
4. **Semantic validation** — document-local constraints are satisfied.
5. **Cross-document validation** — identifiers and references are consistent across documents.
6. **Integrity validation** — declared digests and evidence references are checked where the necessary bytes are available.
7. **Mapping** — validated claims are translated into Gateway evidence inputs.

A successful earlier stage MUST NOT imply success at a later stage.

In particular, successful schema validation MUST NOT be described as package integrity verification or contribution verification.

### 4.4 Integrity semantics

The consumer MUST follow the digest rules defined by CEP v0.1.0.

For the embedded task contract snapshot, the digest is calculated over the exact UTF-8 bytes represented by the decoded `taskContract.source` string. The consumer MUST NOT normalize line endings, Unicode, whitespace, or JSON serialization before digest comparison.

A digest match establishes byte equality with the supplied reference bytes. It does not establish who created those bytes or whether their contents are true.

For evidence references:

- `repo:` and `package:` references MAY be resolved only within an explicitly available repository/package context.
- HTTPS references MUST NOT be fetched automatically by the validator.
- An unavailable referenced object MUST be reported as unavailable, not as verified.
- A digest without access to the corresponding bytes MUST NOT be reported as integrity-verified.

## 5. CEP-to-Gateway mapping

### 5.1 Mapping principle

The mapping layer preserves the distinction between:

- the source document;
- the assertion made by that document;
- the validation performed by the CEP consumer;
- any independent verification performed by another component.

The mapping MUST NOT collapse these into a single boolean `verified` value.

### 5.2 Document mapping

| CEP document | Gateway representation | Semantic boundary |
|---|---|---|
| `task.json` | EvidenceRef | Declared task and contract context; not permission or authorization |
| `changes.json` | EvidenceRef | Producer-reported change inventory; not proof of actual repository diff |
| `tests.json` | EvidenceRef | Reported test execution/results; not proof that commands ran |
| `invariant-checks.json` | EvidenceRef | Reported invariant checks; not independent verification |
| `provenance.json` | EvidenceRef | Provenance assertions and assurance labels; not automatic authentication |
| `limitations.json` | EvidenceRef | Declared limitations and unresolved conditions; not an optional informational attachment |

Every mapped document MUST retain:

- CEP format and version;
- document type;
- task ID;
- exact source bytes or a reference to those bytes;
- digest of the exact document bytes, where calculated;
- package-level validation status;
- source and assurance classification;
- applicable limitations.

The Gateway MAY attach additional local metadata, but MUST NOT overwrite producer-supplied values or present local metadata as producer claims.

### 5.3 Package-level validation result

The consumer MUST produce a package-level result distinct from the Gateway's policy decision.

Minimum result vocabulary:

- `valid` — all required package validation stages completed successfully;
- `invalid` — a demonstrable format, schema, semantic, consistency, or integrity violation was found;
- `incomplete` — required documents or required validation inputs are missing;
- `unavailable` — required bytes or dependencies could not be accessed;
- `error` — validation could not complete because of an operational or tooling failure.

These statuses describe package processing only.

They MUST NOT be translated directly into Gateway outcomes `accepted`, `rejected`, or `needs_review`.

### 5.4 Assurance classification

The consumer MUST preserve CEP provenance assurance labels:

- `self-reported`;
- `host-recorded`;
- `authenticated`.

These labels describe the assurance asserted by the package.

The consumer MUST NOT interpret `authenticated` as an independently established fact merely because the package contains that value.

Any independent authentication or verification MUST be recorded separately, including:

- verifier identity or component;
- verification method;
- verification result;
- evidence supporting the verification;
- verification scope and limitations.

If the Gateway has not independently checked an assertion, its basis MUST remain `declared` or the equivalent source-labelled state defined by the ratified Gateway protocol.

### 5.5 Specific claim boundaries

The following distinctions are mandatory:

| CEP claim | What the consumer may establish | What it must not claim |
|---|---|---|
| Task contract digest matches | Exact byte equality with supplied snapshot | Task authorization or author identity |
| Change inventory is valid | Correct package structure and path semantics | Correspondence with actual Git diff |
| Tests report `passed` | The package contains a passed assertion | Commands actually executed or code correctness |
| Invariant check reports `pass` | The producer recorded a pass claim | Independent invariant satisfaction |
| Provenance says `authenticated` | The producer declared authenticated provenance | Authentication by the Gateway |
| Evidence reference has a digest | Digest syntax and, if bytes are available, byte equality | Authenticity or availability of the referenced object |
| Package is valid | Package conforms to supported CEP requirements | Contribution correctness, safety, or trustworthiness |

## 6. Limitations and Gateway evidence statuses

The mapping layer MUST preserve limitations from `limitations.json`.

It MUST also add limitations when validation cannot establish a required property.

Examples:

- missing package document;
- unsupported CEP version;
- unavailable referenced evidence;
- unverified external URL;
- producer-reported test result without independent execution evidence;
- change inventory not compared with an actual repository diff;
- self-reported provenance;
- unsupported or unresolved invariant reference;
- package validation interrupted by an operational error.

### 6.1 Gateway status mapping

The consumer MUST use the Gateway's frozen evidence status vocabulary:

`ok | failed | insufficient | unavailable | error | not_requested | unknown`

The following mapping is normative:

| Consumer observation | Gateway evidence status |
|---|---|
| Required package validation completed successfully | `ok` |
| Demonstrable package violation | `failed` |
| Required evidence missing, unverified, or unresolved | `insufficient` |
| Required bytes or dependency unavailable | `unavailable` |
| Tooling or operational failure | `error` |
| CEP integration explicitly not requested | `not_requested` |
| Status cannot be established | `unknown` |

A tooling failure MUST NOT be converted into `failed`.

Missing or unverified claims MUST NOT be converted into `ok`.

Optional CEP evidence MUST NOT change the Gateway decision outcome. It may add a limitation or an observation, consistent with the existing Gateway policy semantics.

## 7. Decision non-interference

This integration MUST preserve existing Gateway decision semantics.

The CEP consumer is an evidence producer/adapter, not a policy engine.

It MUST NOT:

- change the meaning of `accepted`, `rejected`, or `needs_review`;
- override native CB/UIA evidence;
- convert CEP `valid` into Gateway `accepted`;
- convert CEP `invalid` into a global trust verdict;
- treat producer-reported PASS as independent verification;
- create or modify trust anchors;
- alter local policy profiles;
- grant execution or repository permissions.

The existing `demo.strict` policy remains authoritative for the Gateway decision.

The following rules remain unchanged:

- a demonstrable violation of a required rule can produce `rejected`;
- missing or unverifiable required evidence produces `needs_review`;
- operational errors do not fabricate demonstrable violations;
- optional evidence does not change the decision outcome;
- `accepted` is possible only when every required policy rule is satisfied by appropriate evidence.

A valid CEP package MAY contribute evidence to a required policy predicate only if the local policy explicitly defines that predicate and its required assurance level.

A CEP package MUST NOT satisfy a predicate requiring independent verification solely through producer assertions.

## 8. DecisionRecord requirements

If CEP evidence participates in a Gateway evaluation, the resulting DecisionRecord MUST preserve enough information to reconstruct what was evaluated.

At minimum, the record SHOULD include:

- package format and version;
- task ID;
- package locator or stable package reference;
- references and digests for all six documents;
- package validation result;
- validation stages completed and their outcomes;
- source and assurance labels;
- limitations and unavailable evidence;
- CEP consumer/adapter identity and version;
- mapping version;
- relevant local policy profile and version/hash.

The record MUST distinguish:

1. producer assertions;
2. consumer validation findings;
3. independent verification results;
4. local policy conclusions.

The DecisionRecord remains a local historical policy record. It is not a portable trust assertion, execution authorization, or proof of contribution correctness.

## 9. Failure handling

The consumer MUST fail closed.

| Condition | Required behavior |
|---|---|
| Unsupported format version | Reject package processing; report unsupported version |
| Missing required document | Mark package incomplete |
| Duplicate or inconsistent task IDs | Mark package invalid |
| Schema violation | Mark package invalid |
| Cross-document reference mismatch | Mark package invalid |
| Digest mismatch | Mark package invalid |
| Evidence bytes unavailable | Preserve unavailable status |
| External URL cannot be checked | Preserve limitation; do not claim verification |
| Operational validator failure | Report error; do not fabricate a package violation |
| Unknown assurance label | Reject or mark unsupported according to the supported CEP schema; never upgrade assurance |
| Producer reports tests passed | Preserve as producer assertion unless independently verified |

Failure to validate a package MUST NOT cause the consumer to silently discard the package and proceed as though no relevant limitation existed.

## 10. Conformance requirements

A conforming CEP-to-Gateway mapping implementation MUST satisfy the following groups.

### A. Package structure

- Accept a valid minimal CEP v0.1.0 package.
- Accept a valid full CEP v0.1.0 package.
- Reject missing required documents.
- Reject duplicate or inconsistent document identities.
- Reject unsupported format versions.

### B. Integrity

- Verify task contract snapshot digest using exact bytes.
- Detect document digest mismatch.
- Preserve exact document bytes or an unambiguous reference to them.
- Never normalize bytes before digest comparison.
- Never claim external evidence verification without retrieving and checking the corresponding bytes through an explicitly authorized mechanism.

### C. Epistemic boundaries

- Preserve all provenance assurance labels.
- Do not interpret `authenticated` as automatically verified.
- Do not interpret producer-reported test PASS as independent execution evidence.
- Do not interpret invariant-check PASS as independent invariant satisfaction.
- Do not interpret a valid change inventory as proof of the actual diff.

### D. Failure semantics

- Distinguish invalid, incomplete, unavailable, and operational error.
- Map operational failures to Gateway `error`, not `failed`.
- Map missing/unverified required claims to `insufficient`.
- Preserve limitations and unresolved references.

### E. Decision non-interference

- CEP validation alone cannot produce `accepted`.
- CEP validation alone cannot grant permissions or authorize execution.
- Optional CEP evidence cannot change an existing policy outcome.
- Existing native CB/UIA evidence semantics remain unchanged.
- Local policy remains the sole authority for the Gateway decision.

### F. Auditability

- Preserve package and document references.
- Preserve validation and mapping versions.
- Record limitations and source labels.
- Keep producer assertions distinct from consumer findings and independent verification.

## 11. Required test vectors

The implementation phase MUST include at least these fixtures or equivalent tests:

1. Valid minimal package — structurally and semantically valid.
2. Valid full package — all six documents and cross-references valid.
3. Missing `tests.json` — incomplete package.
4. Conflicting task IDs — invalid package.
5. Task contract digest mismatch — invalid package.
6. Document digest mismatch — invalid package.
7. Unsupported CEP version — unsupported package.
8. Producer-reported test PASS without execution evidence — assertion retained, not independently verified.
9. `authenticated` provenance without Gateway authentication — remains a producer claim.
10. Unavailable HTTPS evidence reference — unavailable/limitation, no automatic fetch.
11. Validator operational failure — `error`, not `failed`.
12. Valid package with unresolved limitations — package validation and limitations represented separately.
13. Optional CEP evidence alongside existing native evidence — no policy outcome change.
14. CEP package with a reported invariant PASS but no independent verification — cannot satisfy a predicate requiring independent verification.
15. Valid CEP package with no applicable local policy predicate — no change to the Gateway outcome.

Tests MUST exercise the actual mapping and policy integration boundaries, not only isolated schema validators.

## 12. Compatibility and versioning

The alignment implementation MUST explicitly identify:

- supported CEP format versions;
- supported Gateway RFC/protocol version;
- mapping specification version;
- upstream UIA and Contract Builder/PAP pins where relevant.

The mapping version MUST be independently versioned from CEP and Gateway protocol versions.

A change to CEP semantics MUST NOT be silently absorbed as a mapping-only change.

A change to Gateway EvidenceRef or DecisionRecord semantics MUST trigger a compatibility review.

The authoritative repository pin and compatibility mechanisms remain the source of truth for cross-repository version selection.

## 13. Implementation sequencing

This specification authorizes no implementation.

Recommended sequence:

**CP-002.4.0 — Protocol Alignment**
- Review and ratify this mapping specification.
- Resolve compatibility questions with Gateway maintainers.
- Confirm Gateway RFC v1 ratification and implementation authorization status.
- Freeze the supported protocol/version pair.

**CP-002.4.1 — Gateway Evidence Consumer**
- Implement a read-only CEP package consumer.
- Validate all six documents and their relationships.
- Produce source-labelled Gateway evidence inputs.
- Preserve limitations and validation failures.
- Add conformance tests.
- Do not modify native evidence semantics or local policy behavior.

**CP-002.4.2 — Independent Assessment Pilot**
- Evaluate the same CEP package under two distinct local policy configurations.
- Demonstrate that identical evidence may yield different local policy outcomes.
- Preserve the distinction between evidence validity and trust decisions.
- Verify that no portable trust verdict is inferred from either result.

## 14. Open questions requiring maintainer resolution

1. **Package transport:** Which explicit package locator/input mechanism should the first Gateway consumer support?
2. **Storage boundary:** Should the consumer receive an already materialized package directory, or should the Gateway define a narrow package-source interface?
3. **EvidenceRef granularity:** Confirm one EvidenceRef per CEP document, with a separate package-level grouping reference.
4. **Policy integration:** Which, if any, CEP-derived predicates should be included in the initial local policy profile?
5. **Independent verification:** Which verification operations belong to the Gateway, and which remain external assessor responsibilities?
6. **RFC dependency:** Confirm that implementation remains blocked until Gateway RFC v1 is ratified and implementation authorization is granted.

These questions MUST be resolved before CP-002.4.1 implementation if they affect the consumer contract or policy behavior.

## 15. Acceptance criteria for CP-002.4.0

CP-002.4.0 is complete when:

- [ ] The CEP-to-Gateway object mapping is explicitly defined.
- [ ] Package-level and document-level references are distinguished.
- [ ] Package validation stages and statuses are defined.
- [ ] Digest and exact-byte semantics are preserved.
- [ ] Provenance and assurance labels retain their epistemic boundaries.
- [ ] Limitations and failures have deterministic Gateway status mappings.
- [ ] Decision non-interference is normative.
- [ ] DecisionRecord traceability requirements are defined.
- [ ] Required conformance test vectors are specified.
- [ ] Compatibility/versioning requirements are explicit.
- [ ] Gateway maintainers have reviewed the alignment against the ratified RFC.
- [ ] No implementation or policy change is introduced by this phase.

**Completion does not imply:** Gateway implementation, package authentication, independent verification, trust establishment, authorization, or merge approval.

---

## Core invariant

**A Contribution Evidence Package may be consumed as structured evidence, but its validity does not establish the truth of its claims, its provenance does not establish authority, and its reported success does not establish independent verification. Gateway trust decisions remain local, policy-dependent, and separate from evidence transport and validation.**
