# Signed evidence bundles (Issue #23)

A runtime target may present its evidence under a detached Ed25519 signature.
This document states exactly what that buys, what it does not, and how the key
set is managed — including the parts that are deliberately absent.

## What a signature establishes

A **valid, authorized** signature establishes one thing:

> these exact bytes were signed by the private key belonging to `keyId`.

It does **not** establish that the evidence is true, that the signer speaks for
the target, that the target is trustworthy, or that the signer's claims are
accurate. A signature moves the question from "who vouched for this?" to "was it
this key?" — it does not answer whether the answer matters.

Concretely, a verified signature **removes the runtime verdict ceiling** that
exists because unsigned runtime evidence cannot reach `accepted`. The normal
`demo.strict` policy still evaluates every required check. A valid signature over
insufficient evidence is still `needs_review`; over a demonstrable violation it is
still `rejected`.

## Two checks, reported separately

Issue #23 requires these to be distinct, because collapsing them produces two
wrong readings:

| Check | Question | Failure reads as |
|---|---|---|
| **Signature verification** | were these bytes signed by this key? | the bundle is not what it claims |
| **Key authorization** | may this key attest for this scope? | we know the key; it is not entitled |
| **Target binding** | is this bundle about *this* target? | the wrong document, not a forgery |

All three are reported on the decision (`signedEvidence.signatureStatus`,
`.authorization`, `.targetBinding`) and all three must hold for the ceiling to
lift. A key that is merely present is not a key that is entitled.

## The bundle

```json
{
  "payload": {
    "purpose": "tagw.evidence-bundle.v1",
    "formatVersion": 1,
    "targetRef": "…", "participantId": "…",
    "identityVersionId": "…", "originVersionId": "…",
    "evidence": { … the evidence document itself … }
  },
  "keyId": "…",
  "algorithm": "ed25519",
  "signature": "…base64url…"
}
```

- The signed preimage is the **RFC 8785 (JCS)** canonicalisation of `payload`
  (`src/canonical.ts`), not `JSON.stringify`. Member order and number
  formatting are fixed by the scheme, and **strings are preserved exactly as
  given** — §3.1 says JCS "MUST preserve Unicode string data as is", so no NFC
  normalisation is applied. Two strings that differ only in normalisation form
  stay different, and so do two property names that differ that way. The
  implementation is checked against the RFC's own test vectors (property order
  from §3.2.3, numbers from Appendix B).
- `purpose` is the **domain separator**: a signature minted for this protocol
  cannot be replayed as a signature for another payload shape.
- The evidence is **embedded**, not referenced. The document the pair
  (`evidenceFixturePath`, embedded evidence) must be identical — the evaluator
  reads the file, and the bundle must contain those same bytes.
- A bundle file is read as **raw bytes** and hashed as such; text is produced by a
  *separate, strict* UTF-8 decode. Decoding first and hashing the string would
  hash a re-encoding, and every invalid byte sequence collapses to U+FFFD — two
  different files, one digest, and the digest would stop identifying the
  document. Invalid UTF-8 is refused rather than repaired.
- Unknown fields, an unknown `formatVersion` or a wrong `purpose` are refused
  rather than ignored: a v2 bundle read by a v1 verifier must not be partially
  interpreted.
- A **duplicated key** is refused (`parseBundleText`, which scans the raw text
  and compares **decoded** property names, so `purpose` and `purpose` are
  recognised as one key). `JSON.parse` keeps the last occurrence silently, so two
  implementations that resolve duplicates differently would disagree about what
  was signed while both reporting success. I-JSON (RFC 7493) forbids duplicates
  for this reason.
- **Lone UTF-16 surrogates are refused** rather than encoded. A JavaScript string
  can hold an unpaired surrogate; `TextEncoder` would substitute U+FFFD, changing
  the signed bytes while both sides report success.

## Trust root: two tiers (Issue #62)

**Tier 1 is code.** `src/trustRoots.ts` pins only the `snapshot_authority`
public key(s) and their deployment environment. A snapshot names a
`signature.keyId`; a keyId that is not pinned there is an unknown authority,
full stop. The snapshot decides which operational keys are trusted, so it must
not be able to name the authority that vouches for it.

**Tier 2 is a signed document.** The operational keys (the `target-evidence` and
`assessor-verdict` scopes) arrive in `fixtures/trust-snapshot.json` (or a path a
deployment configures): a JCS-canonicalised JSON document signed with DSSE v1
PAE framing under the payload type `tagw.trust-config-snapshot.v1`.

```json
{
  "schema": "tagw.trust-config-snapshot.v1",
  "epoch": 1,
  "previous_snapshot_digest": "sha256:genesis",
  "issued_at": "…", "expires_at": "…",
  "keys": [
    { "keyId": "…", "owner": "…", "algorithm": "ed25519", "publicKeyBase64": "…",
      "scopes": ["target-evidence"], "notBefore": "…", "notAfter": "…" }
  ],
  "revoked_key_ids": [],
  "signature": { "keyId": "…", "algorithm": "ed25519", "value": "…" }
}
```

Verification is offline and deterministic against an evaluation instant, and
every step is reported separately: strict boundary validation; authority
authorization (environment-scoped); DSSE PAE Ed25519 signature; chain
continuity (`previous_snapshot_digest` is the accepted head, or the genesis
digest for epoch 1); strictly monotonic `epoch`; freshness (`issued_at <=
evaluation_time <= expires_at`); then key filtering — revoked ids are dropped,
and so is every key outside its half-open `[notBefore, notAfter)` window.

A failure yields **no keys at all** and one structured code:
`ERR_TRUST_SNAPSHOT_MISSING`, `ERR_TRUST_SNAPSHOT_INVALID`,
`ERR_TRUST_SNAPSHOT_STALE` or `ERR_TRUST_SNAPSHOT_ROLLBACK`. There is no
fallback to an older snapshot or to a built-in key set: a verifier that keeps
its last known good configuration after a failed update lets an attacker who can
break verification control the key set forever.

`trust_snapshot_digest` (sha256 of the signed payload) is part of `decisionId`,
so two decisions made under different snapshots cannot share an id. The accepted
head is recorded in the append-only audit ledger, so rollback protection
survives a restart. `KEY_AUTHORIZATION_POLICY_VERSION` is part of `decisionId`
too.

### Key-management limitations

- **Operational keys rotate, revoke and expire without a rebuild.** Publish a
  new signed snapshot (offline: `scripts/generate-snapshot.ts`) and deliver it
  by restart or `POST /api/trust-snapshot`. A revoked or expired key stops
  authorizing immediately, and its signatures fall back to `needs_review`.
- **The authority does not rotate at runtime.** `SNAPSHOT_AUTHORITY_KEYS` is
  static for the build; replacing one is a source change and a release.
- **No multi-signature** for a snapshot (one authority signature), and no
  external PKI or chain of trust: we trust the pinned authority, not the
  authority behind it.
- **The genesis digest is deployment configuration.** Unset means the
  `sha256:genesis` sentinel; a deployment that wants the first snapshot pinned
  exactly sets `GATEWAY_TRUST_SNAPSHOT_GENESIS_DIGEST`.
- **The snapshot is not a trust score.** It says which keys the authority says
  are active; it says nothing about whether their holders are honest, and a
  compromised authority can authorize anything.

**Private keys never live in this repository, and the gateway never signs.** The
gateway only verifies, so a compromised gateway can refuse evidence but cannot
mint it. Signing is an offline operation:

```sh
bun run scripts/generate-key.ts --keyId dev:my-key-2026-12 --out /tmp/key.json
bun run scripts/sign-bundle.ts --key /tmp/key.json --evidence <doc> --out <bundle> \
  --targetRef … --participantId … --identityVersionId … --originVersionId …
```

**The demo key is not a production trust root — and this is now enforced, not
described.** `demo:evidence-key-2026-12` exists so the sample bundle in
`fixtures/evidence/` verifies end to end. Its private half was discarded, and it
is an operational key inside the checked-in genesis snapshot, not a compiled-in
constant.

A key carries an `environment` (`demo` | `production`), and `authorizeKey()`
refuses a key whose environment does not match the deployment's. The deployment
environment is read from `GATEWAY_ENVIRONMENT`, which is **required**: unset or
empty throws, and so does an unknown value. There is no default — an earlier
version defaulted to `demo`, which made the guarantee advisory, since a production
deployment that forgot the variable would have accepted demo trust roots. The
environment participates in the authorization decision, so an unset one must stop
the run rather than pick the least restrictive context.

**The image does not default it.** An earlier revision baked
`GATEWAY_ENVIRONMENT=demo` into the Dockerfile with a comment asking operators to
override it; a comment is not enforcement, and a production host would have
silently run in the demo environment. The image now sets no environment at all:
the demo server refuses to start without one, and a container-level CI check
proves it (build the image, run it without the variable, assert it stops and says
why). Demo launch names it explicitly — `bun run demo`, `bun test`, CI job-wide,
and the demo `docker run` in CI. So in a production
deployment the demo key verifies cryptographically and is still refused
authorization: the signature is valid, the key is not entitled, and the runtime
ceiling stays.

**The limit of this control, stated plainly.** The environment is a deployment
setting, not a cryptographic fact. Nothing ties the running process to an
environment: an operator who sets `GATEWAY_ENVIRONMENT=demo` on a production host
gets demo trust roots, and the gateway cannot tell. What the fail-closed rule does
buy is that the configuration must be *stated*: forgetting it stops the run
instead of silently choosing. Closing the remaining gap needs signed deployment
attestation, which is out of scope here.

### If a key must be retired

1. For an OPERATIONAL key: generate the next snapshot from the current one with
   `scripts/generate-snapshot.ts --from fixtures/trust-snapshot.json --revoke <keyId>`
   and deliver it (restart or `POST /api/trust-snapshot`). No release is needed.
2. For the AUTHORITY: remove it from `SNAPSHOT_AUTHORITY_KEYS`, bump
   `KEY_AUTHORIZATION_POLICY_VERSION`, and ship a release.
3. Either way, bundles signed by the retired key stop being accepted and fall
   back to `needs_review` — fail-closed, not silently ignored.

Retiring an operational key is now an offline signing operation plus a delivery,
not a build; the authority remains a release. A compromised operational key is
therefore withdrawable, while a compromised authority is still contained only by
a new build.

## What the evaluator does with a failure

Every failure — malformed bundle, unknown key, unauthorized key, invalid
signature, Ed25519 unavailable, wrong target, wrong evidence — produces an
`error` check and `needs_review`. Never `failed`, never `rejected`: an
unverifiable claim is not a demonstrated violation, and this project does not
report the gateway's own inability as a finding about the target.

A failed verification is **never downgraded to `attestation: "none"`** and
evaluated anyway. That would turn a broken claim of cryptographic attestation
into a quiet, weaker evaluation.

## Out of scope

Key rotation/revocation beyond the MVP snapshot model (contiguous revocation
journals, clock-correction overlays, historical key-validity replay), 
multi-signature, external PKI, Wellknown
receipts (`POST /receipts/verify` requires network, which the demo path forbids),
and any claim that a signature makes evidence true. UIA's credential semantics
are not used here: the pinned UIA marks cryptographic verification "out of scope
by design" (A-12), so wiring a verifier through it would produce UIA-shaped
output backed by our code — no additional assurance, one more place to be wrong.

## Assessor verdicts (Issue #57)

A second kind of signed statement: an **assessor** vouches for a claim about one
target. It is deliberately not the same object as an evidence bundle, and the two
cannot be swapped — the purpose string is inside the signed bytes.

| | evidence bundle | assessor verdict |
|---|---|---|
| purpose | `tagw.evidence-bundle.v1` | `tagw.assessor-verdict.v1` |
| says | "these bytes are this target's evidence" | "I, this assessor, assert this about that target" |
| key scope | `target-evidence` | `assessor-verdict` |
| lives in | `fixtures/evidence/` | `fixtures/verdicts/` |

Scopes are separate in both directions: an evidence key cannot sign a verdict,
and an assessor key cannot attest evidence.

**Four** distinct outcomes must all hold, and each is reported separately:

| fact | question | where it comes from |
|---|---|---|
| signature | were these bytes signed by this key? | the pinned key |
| key authorization | may the key attest for `assessor-verdict`? | `KEY_SCOPES` + environment |
| **assessor attribution** | **does this key belong to the assessor that claims the verdict?** | **the assessor registry** |
| subject binding | is this verdict about *this* target? | the resolved target |

Attribution is the one a signature cannot provide: assessor A's key could
otherwise sign a verdict *in assessor B's name* and every cryptographic check
would pass. The registry is the only party that knows which key speaks for which
assessor — and an unreadable registry is a refusal, never a pass.

### Why two assessors

With one, a "verified" flag is indistinguishable from a hard-coded pass. Two make
the decision visibly **assessor-dependent**: it reports which assessor vouched and
for which claim. When they disagree, both are reported and the decision says so —
**the gateway does not decide which assessor is authoritative**, because that
would be deriving authority from an assertion.

### What a verified verdict buys

It removes one limitation: *"this assessment is unsigned, so nobody is accountable
for it."* It does **not** make the claim true, does not satisfy a required rule on
its own, and does not produce `accepted`. A verification failure is a
**limitation on the decision**, not a `failed` check and not a finding about the
target.

### Disagreement has three states, not two

| state | meaning |
|---|---|
| **established** | two or more *established* verdicts oppose each other on one claim |
| **declared** | opposing outcomes exist, but at least one verdict is not established |
| **verification failure** | a signature, key, attribution or subject check failed |

A failed verdict is *not* a disagreement, and disagreement is not a finding about
the target. `assessorDisagreement[].winner` is always `"none"`: the field exists so
that "nobody won" is stated rather than inferred from silence.

### Identity

Two inputs that must never collapse into one id:

- an assessor's **key binding** (`keyId`) is part of the registry digest, so
  re-binding an assessor changes the registry identity — and therefore the
  decision id — even when the verdict under evaluation belongs to someone else.
  The binding decides which pinned key speaks for whom; a digest that ignored it
  would let two different trust configurations share one id.
- an **unusable** verdict is bound by the SHA-256 of its raw bytes, not by its
  path and error class. Two different malformed documents at one path can produce
  identical diagnostics and identical error names, and without the byte digest
  they would share a decision id.
- those bytes are hashed **before** they are decoded. A file with invalid UTF-8 or
  a leading BOM is refused by the strict decoder, and decoding first would leave
  no digest at all — the identity would record `null` and two different malformed
  files would collapse. Reading bytes first means the digest describes what is on
  disk, and the parser sees the same snapshot: no second read.

Every verdict the evaluation was asked about — including ones that failed to load
— is bound into `decisionId`: assessor id, key id, verdict and payload digests,
signature status, authorization, attribution, subject binding, established flag,
and the key-authorization policy version. Order of `assessorVerdictPaths` does not
matter; a verdict that fails does not vanish from the identity merely because it
failed.

### Timestamps

`assertedAt` must be a strict ISO 8601 UTC instant with milliseconds
(`YYYY-MM-DDTHH:MM:SS.sssZ`). Impossible calendar dates are refused — a lenient
parser turns `2026-02-30` into March, and a verdict that silently means another
moment binds nothing reproducible. Future timestamps are **allowed**: there is no
trusted-time authority here, so refusing them would only punish clock skew. This
validates form, not trustworthiness of the instant.

### Keys

Both assessor keys (`demo:assessor-a-2026-12`, `demo:assessor-b-2026-12`) are
operational keys delivered by the trust-config snapshot and are **demo keys**:
the snapshot authority is a demo assumption, so rotation and revocation are
possible but do not make them production anchors. The assessor registry names a
`keyId` and **never** a public key: a registry that could supply its own trust
anchor could certify itself, which is the bypass #45 and #23 both forbid.

Signing is offline (`scripts/sign-verdict.ts`); the gateway only verifies.
