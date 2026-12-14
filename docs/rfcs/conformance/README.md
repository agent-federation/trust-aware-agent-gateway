# tagw.conformance/1

Versioned conformance corpus for the gateway v1 RFC
(`../trust-aware-agent-gateway-evolution.md`).

## Run

```bash
bun docs/rfcs/conformance/run.ts
```

Expected output ends with `PASS tagw.conformance/1`.

## Layout

| Path | Contents |
|---|---|
| `manifest.json` | corpus version and the list of vectors |
| `run.ts` | standalone runner and the normative primitives (`JCS`, domain-separated SHA-256, DSSE PAE) |
| `vectors/canonical-001.json` | UTF-16 key ordering and pre-validation rejection cases |
| `vectors/fingerprint-001.json` | the checkable fingerprint vector from RFC §7.5.1 |
| `vectors/record-digest-001.json` | canonical serialization and digest of a decision-log record |
| `vectors/temporal-001.json` | temporal verdict and outcome mapping cases |
| `vectors/policy-001.json` | policy outcome cases, including duplicate and optional evidence |
| `vectors/profile-validity-001.json` | valid profile plus mutations that must be rejected |
| `tools/generate-expected.py` | independent generator for digest-vector expected values |

## Independence rules

- `run.ts` imports only Node built-ins. It must never import from `src/` or
  `tests/` of the gateway; a verifier that does tests internal consistency, not
  conformance.
- Expected values are derived from the normative definitions, not copied from
  the reference gateway's output. Digest-vector expectations are regenerable
  with `python3 docs/rfcs/conformance/tools/generate-expected.py`.
- A mismatch is a finding against the corpus, the RFC or the implementation;
  it is not resolved by updating the expectation to whatever the gateway does.
- The corpus is versioned with the contract: a normative behavior change
  requires a corpus version change.

## Coverage and limitations

Covered: strict JSON text validation, canonical primitives and digest vectors,
fingerprint/event identity, temporal verdict-to-outcome mapping, policy outcome
precedence, profile validity constraints, PAE framing with multibyte UTF-8
lengths, executable binding-attestation verification (valid signature,
unauthorized adapter, wrong signature, mutated body, key invalid at issuance,
current revocation), EvidenceRef provenance-consistency validation, complete
DecisionRecord field/serialization checks, correction-witness ordering, and
trust-snapshot authentication with chain/rollback/equivocation cases.

Not yet covered: independent execution of the corpus by a separate
implementation. The four categories above are present at a basic level, not
exhaustively; the RFC still treats the corpus as pending independent
execution.

Building this corpus already exposed one inconsistency in the RFC's own
fingerprint vector: the `policy_profile_digest` used for the expected
`decision_fingerprint` was the policy artifact digest, not the profile digest.
The RFC and the vector have been corrected.
