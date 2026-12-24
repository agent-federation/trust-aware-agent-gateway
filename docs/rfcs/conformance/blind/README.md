# Blind conformance snapshot — `tagw.conformance/1`

This directory is the **blind input** for an independent implementation of the
gateway v1 conformance corpus. It deliberately excludes the author's runner,
the expected-value generator and every expected value.

## What is included

- `inputs/*.json` — the 13 corpus vectors with `expected`, `expectedHex` and
  `expected_digest` removed. All other fields are unchanged.
- `output.schema.json` — the required shape of the implementer's output.
- `compare.py` — owner-side comparison of an implementation's `output.json`
  against the held-out expected values in `../vectors/`.

## What is excluded (and must stay excluded)

- `../run.ts` (the author's runner and its interpretation),
- `../tools/generate-expected.py`,
- `../vectors/*.json` expected values,
- the gateway implementation (`src/`, `tests/`),
- this repository's git history.

The implementer must not fetch `agent-federation/trust-aware-agent-gateway` or
any copy of the above. The experiment is invalid if the implementation sees
them.

## Task for the blind implementer

Implement a verifier from the normative RFC
(`trust-aware-agent-gateway-evolution.md`) and the inputs in this directory.
You may choose the language and runtime. Do not import gateway code.

Produce `output.json` at the repository root:

```json
{
  "corpus_version": "tagw.conformance/1",
  "implementation": { "language": "...", "runtime": "...", "commit": "..." },
  "results": {
    "<flat key>": <value>
  }
}
```

Flat keys and values:

| Vector kind | Key | Value |
|---|---|---|
| `fingerprint-vector` | `<vector id>` | the object with `request_digest`, `inputs_manifest_digest`, `temporal_inputs_digest`, `rule_outcome_digests`, `decision_fingerprint`, `evaluation_event_id` |
| `record-digest-vector` | `<vector id>` | `{ "canonical": "<JCS text>", "digest": "urn:hash:sha256:..." }` |
| `temporal-cases` | `<vector id>.<case id>` | `{ "verdict": "ALLOW|DENY|UNKNOWN", "outcome": "continue|rejected|needs_review" }` |
| `policy-cases` | `<vector id>.<case id>` | `"accepted" | "rejected" | "needs_review"` |
| `profile-validity-cases` | `<vector id>.<case id>` | `{ "valid": true|false }` |
| `canonical-cases` | `<vector id>.<case id>` | `{ "canonical": "..." }` or `{ "error": "<reason>" }` |
| `strict-json-cases` | `<vector id>.<case id>` | `{ "ok": true }` or `{ "error": "<reason>" }` |
| `pae-cases` | `<vector id>.<case id>` | lowercase hex string |
| `binding-attestation-cases` | `<vector id>.<case id>` | `{ "digest": "urn:hash:sha256:...", "status": "verified|unverifiable", "reason": "..."? }` |
| `snapshot-auth-cases` | `<vector id>.<case id>` | `{ "digest": "urn:hash:sha256:...", "status": "<reason>" }` |
| `evidence-ref-cases` | `<vector id>.<case id>` | `{ "errors": [ ... ] }` |
| `decision-record-cases` | `<vector id>.<case id>` | `{ "canonical_sha256": "sha256:...", "validation": { "errors": [ ... ] } }` |
| `correction-witness-cases` | `<vector id>.<case id>` | `{ "ok": true }` or `{ "ok": false, "reason": "..." }` |

Reason-code vocabularies are the ones used by the RFC. Error reasons in
`canonical-cases` and `strict-json-cases` are the normative rejection names
(`not-nfc`, `unpaired-surrogate`, `unsafe-integer`, `duplicate-key`,
`non-integer-number`, ...).

## Owner-side comparison

From this directory:

```bash
python3 compare.py path/to/output.json
```

The expected values are read from `../vectors/`, which must NOT be shipped to
the implementer. `compare.py` reports every missing, mismatched or unexpected
result and exits non-zero on any finding.

## Acceptance

The experiment passes when the blind implementation produces a complete
`output.json` with zero findings, and the record includes: repository URL,
starting commit, implementation commit, language, runtime version, exact
command, full output, and a statement that the implementer had no access to the
gateway repository or the expected values.

A pass is conformance evidence, not ratification: the RFC remains PROPOSED and
implementation authorization remains NONE.
