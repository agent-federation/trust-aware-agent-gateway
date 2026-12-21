# Participant admission registry (Slice 1, verifier-only)

Implementation of Issue #87, following the design in Issue #86. This is a
**local acceptance registry**, separate from `evaluate_delegation`: it
records who this gateway locally recognizes as a participant under the
`probation` context, and it issues no authority.

The gateway still **never holds a signing key, never issues tokens or
capability credentials, and never invokes a target agent**. Admission output is
the pinned UIA library's `LocalAcceptanceRecord` (UIA-CORE-001 §9.1) and
lifecycle events (§9.3) — no new record type and no second hashing scheme.

## Endpoints (in-process, hosted demo server)

Both endpoints are served by `src/demoServer.ts`; they are not wired into
`evaluate_delegation`, the decision vocabulary or the evidence statuses.

### `GET /federation/challenge`

Returns exactly:

```json
{ "nonce": "<32 random bytes, base64url>", "expiresAt": 1800000120000 }
```

- nonce TTL is 120 s (`NONCE_TTL_MS`);
- a nonce is single-use and consumed atomically before any verification I/O;
- an operational failure releases the reservation so a retry can use the same
  nonce; a completed refusal consumes it;
- nonce state is in-process (not persisted).

### `POST /federation/register`

Content type `application/json`, bounded to 64 KiB. The body presents the
requested fields plus the two UIA records being validated:

```json
{
  "participant_id": "participant:demo.agent",
  "identity_version_id": "idv:demo.agent@1",
  "profileHashRef": "urn:agent-federation:profile:sha256:<64 lowercase hex>",
  "nonce": "<from GET /federation/challenge>",
  "idempotencyKey": "<client retry key>",
  "signature": "<base64url Ed25519 signature over the canonical statement>",
  "participant_record": { "id": "...", "kind": "AGENT", "home_domain": "...", "registered_at": 0 },
  "identity_version_descriptor": {
    "id": "idv:demo.agent@1",
    "participant_id": "participant:demo.agent",
    "version_label": "1.0.0",
    "version_scheme": "SEMVER_2",
    "declared_protocols": ["mcp", "urn:agent-federation:profile:sha256:<...>"],
    "public_credentials": ["... UIA CredentialDescriptor with algorithm_family ed25519 ..."],
    "lineage": [],
    "published_at": 0
  }
}
```

On acceptance the response is the exact nine-field UIA §9.1 record:

```json
{
  "acceptance_id": "acceptance:admission:<uuid>",
  "subject_version_id": "idv:demo.agent@1",
  "accepting_domain": "domain:demo.gateway",
  "context_scope": "probation",
  "grounding_assessments": [],
  "decision": "ACCEPTED",
  "policy_rule_ref": "federation:admission:probation:v0.1",
  "decided_by_principal": "gateway:admission-verifier",
  "decided_at": 1800000000000
}
```

Refusals are machine-readable and use only the static reason vocabulary below:
`{ "error": { "code": "<reason>", "message": "<static text>", "reasons": ["<reason>", ...] } }`.
Transport errors use the same JSON error shape (`invalid_json`,
`request_too_large`). Internal exception text, paths and environment details
are logged server-side and never returned.

`grounding_assessments` is empty in Slice 1: this path produces no assessment
artifacts and does not claim PAP conformance.

Closed refusal reason vocabulary (all client-visible reasons; no internal
exception text is ever returned):

| Reason | Meaning |
|---|---|
| `invalid_request` | body shape/unknown fields/invalid JSON payload |
| `nonce_unknown` / `nonce_expired` / `nonce_replayed` | challenge nonce missing, older than 120 s, or already used |
| `idempotency_conflict` | `idempotencyKey` reused for a different request |
| `participant_record_invalid` / `identity_descriptor_invalid` | UIA structural boundary validation failed |
| `participant_id_mismatch` / `identity_version_id_mismatch` | presented records and request ids disagree |
| `profile_ref_invalid` / `profile_ref_not_declared` | malformed profile hash ref or missing from `declared_protocols` |
| `no_verification_key` / `signature_invalid` | no usable ed25519 credential, or signature does not verify |
| `profile_url_not_home_domain` / `profile_scheme_not_https` / `profile_redirect` | fetch safety refusals |
| `profile_private_address` / `profile_metadata_address` | resolved address is non-public or a metadata endpoint |
| `profile_body_too_large` / `profile_timeout` / `profile_fetch_failed` | response bounds or network failure |
| `profile_hash_mismatch` | fetched bytes do not match `profileHashRef` |
| `acceptance_not_found` / `acceptance_already_terminated` | operator revoke target or lifecycle state |
| `lifecycle_transition_rejected` | UIA lifecycle policy rejected the transition |
| `internal_error` | operational failure; detail is logged server-side only |

### Registration signature

The proof of possession uses the descriptor's ed25519 `public_credentials`
entry (usage `AUTHENTICATION` or `SIGNING`, valid at the decision instant;
`public_key_canonical` as raw 32-byte base64url/base64, 64-hex, or a PEM SPKI
public key). `signature` is the base64url encoding of the 64-byte signature.

The signed statement is the RFC 8785 JCS canonicalisation (`src/canonical.ts`)
of:

```json
{
  "type": "agent-federation:registration:v1",
  "participant_id": "...",
  "identity_version_id": "...",
  "profileHashRef": "...",
  "nonce": "...",
  "idempotencyKey": "...",
  "participant_record": { "...": "validated UIA ParticipantRecord" },
  "identity_version_descriptor": { "...": "validated UIA IdentityVersionDescriptor" },
  "descriptor_hash": "urn:hash:sha256:<...>"
}
```

`descriptor_hash` is computed by the pinned UIA library's §7.1
`descriptorHash` over the validated descriptor; no alternative hashing scheme
is used.

### Verification order

1. nonce exists, is unexpired and still issued (reserved atomically);
2. structural validation of `participant_record` and
   `identity_version_descriptor` through the UIA boundary validators;
3. ids agree (`participant_record.id`, descriptor `participant_id`, descriptor
   `id` vs the request ids);
4. `profileHashRef` is well formed and appears in `declared_protocols`;
5. §7.1 descriptor hash is computed and the canonical statement signature is
   verified against an ed25519 key in `public_credentials`;
6. the profile is fetched from `https://<home_domain>/.well-known/agent-federation/profile.json`
   with the fetch-safety envelope below and its exact bytes are SHA-256
   compared to `profileHashRef`;
7. an immutable `LocalAcceptanceRecord` is written and any non-terminal
   previous acceptance for the same `subject_version_id` gets a `REVOKED`
   lifecycle event with `transition_reason: "superseded_by:<new id>"`.

`idempotencyKey` binds the completed outcome to the exact request: a retry
with the same key and same bytes returns the same record or refusal without
new work; the same key with different bytes is `idempotency_conflict`.
Idempotency state is in-process.

## Profile retrieval and fetch safety

The profile is **opaque** in this slice: its bytes are hash-verified, not
schema-validated (that is `.github#78`). Only one URL is ever allowed:
`https://<home_domain>/.well-known/agent-federation/profile.json`.

| Failure | Reason code |
|---|---|
| URL is not the fixed URL on `home_domain` (wrong host/path/query/userinfo/port) | `profile_url_not_home_domain` |
| scheme is not HTTPS | `profile_scheme_not_https` |
| 3xx redirect (never followed) | `profile_redirect` |
| private, loopback, link-local, reserved or multicast address | `profile_private_address` |
| cloud metadata address (e.g. `169.254.169.254`, `fd00:ec2::254`, metadata hostname) | `profile_metadata_address` |
| response exceeds 64 KiB | `profile_body_too_large` |
| resolved/body exceeds the 5 s total budget | `profile_timeout` |
| DNS/connection/non-200 failure | `profile_fetch_failed` |
| fetched bytes do not hash to `profileHashRef` | `profile_hash_mismatch` |

Every resolved address is checked before connecting; any blocked answer
refuses the fetch (no picking a favourable record). The connection is pinned
to one validated address while TLS still verifies the certificate for the
original hostname (SNI/Host), and no redirect is followed.

## Local acceptance store

The store lives in `data/admission/` by default (overridable in
`DemoServerOptions.admissionStoreDir` / `GATEWAY` embedding options) and is
two append-only JSONL files:

- `acceptances.jsonl` — exact UIA §9.1 `LocalAcceptanceRecord` objects;
- `lifecycle-events.jsonl` — exact UIA §9.3 `LocalAcceptanceLifecycleEvent`
  objects (`ACTIVE | SUSPENDED | REINSTATED | REVOKED | EXPIRED`).

Records are never rewritten or mutated. A record starts effectively `ACTIVE`;
the current state is derived by applying its lifecycle events in write order.
`REVOKED` and `EXPIRED` are terminal. Revocation and supersession append
events validated by the pinned UIA library's `createLocalAcceptanceLifecycleEvent`
and `applyLifecycle` under the gateway's explicit admission transition policy.

An operator's local list/revoke path is the CLI, not an unauthenticated HTTP
route:

```bash
# list exact records with derived lifecycle state
bun scripts/admission.ts list [--store <dir>]

# revoke one acceptance; appends a §9.3 event, never changes the record
bun scripts/admission.ts revoke --id <acceptanceId> --reason "operator withdrew the acceptance" \
  [--evidence <ref,ref>] [--store <dir>] [--uia-root <path>] [--at <epochMs>]
```

## Opaque profile and UIA-shape sources

- UIA-CORE-001 rev 0.3.3 `LocalAcceptanceRecord` (§9.1),
  `LocalAcceptanceLifecycleEvent` (§9.3), `ParticipantRecord` (§3.1),
  `IdentityVersionDescriptor` (§3.2), `CredentialDescriptor` (§4.2) and
  descriptor hash (§7.1) come from the pinned UIA checkout
  (`docs/pins.json`). No fields are invented for those records.
- `profileHashRef` uses the experimental content-reference convention from
  `.github#47/#78`; profile schema validation is intentionally out of scope.

## Visibility

`discover_agents` adds a top-level `local_acceptances` array (read-only
projection of stored §9.1 records plus `lifecycle_state`) and a standing
limitation that these are local recognitions, not authority, grants or
discovery ranking. It never selects targets and never mutates acceptance
state. If the local store cannot be read, `local_acceptances` is `null` with a
limitation rather than silently reporting an empty list.

## Not in this slice

- `member` / `trusted` scopes, interaction receipts, profile schema validation
  (future slices), multi-gateway convergence, and a `did:web` adapter;
- any authority grant, signed token, portable credential, gateway signing key,
  or target-agent invocation;
- durable nonce/idempotency state across restarts (records and events are
  durable; challenge/idempotency state is in-process);
- rate limiting/quota enforcement (split per Issue #86: edge per-IP limit and
  future per-participant gateway quota).

## Checks

`bun run check` runs typecheck, lint and the test suite. New tests:
`tests/admission.test.ts`, `tests/federationFetch.test.ts`, and the extended
response invariant in `tests/repositoryInvariants.test.ts`.
