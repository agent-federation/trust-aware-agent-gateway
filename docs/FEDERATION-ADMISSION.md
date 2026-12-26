# Participant admission registry (Slices 1-4b, verifier-only)

Implementation of Issues #87 (Slice 1), #90 (Slice 2), #92 (Slice 3), #123
(Slice 4a, registration-time visibility) and #124 (Slice 4b, participant
opt-out), following the design decision
recorded in Issue #89 and the admission registry design in Issue #86. Slice 3
adopts UIA-CORE-001 Rev 0.4.0 `profile_ref` and Projection v2 while keeping
the legacy profile URN alias for its deprecation window. Slice 4a adds local
registration-time visibility metadata, and Slice 4b adds participant opt-out; both stay
local metadata without extending the signed statement. The alias end condition is the next major revision of UIA-CORE-001
after Rev 0.4.0 (the window recorded by UIA-CORE-001 and
`agent-federation/.github` `specs/participant-profile.md` §1.1); no calendar
expiry date is fixed.
This is a **local acceptance registry**, separate from `evaluate_delegation`:
it records a local acceptance under the `probation` context and issues no
authority. Issue #161 adds the in-process `/federation/*` per-source request
budget and post-proof verified-participant quota described below (resource
guards only; no authority, token, credential or signing key).

The gateway still **never holds a signing key, never issues tokens or
capability credentials, and never invokes a target agent**. Admission output is
the pinned UIA library's `LocalAcceptanceRecord` (UIA-CORE-001 §9.1) and
lifecycle events (§9.3) — no new record type and no second identity hashing
scheme.

**Profile reference (`profile_ref` / legacy alias).** A descriptor attaches the
Participant Profile with the normative `profile_ref` field (UIA-CORE-001
Rev 0.4.0 §3.2.1):

```json
{
  "media_type": "application/json",
  "canonicalization": "RFC8785-JCS",
  "hash": { "algorithm": "sha256", "value": "<64 lowercase hex>" }
}
```

`profile_ref.hash.value` is the authoritative SHA-256 over the profile
document's RFC 8785 JCS canonical form; `uri` and any other field are rejected.
The profile bytes are still fetched from
`https://<home_domain>/.well-known/agent-federation/profile.json` exactly as
before. During the deprecation window the legacy
`urn:agent-federation:profile:sha256:<hex>` entry in `declared_protocols` stays
accepted and maps to the same digest. The alias is removed in the next major
revision of UIA-CORE-001 after Rev 0.4.0; no calendar expiry date is set.
`profile_ref` and the legacy URN are mutually exclusive: a descriptor carrying
both is rejected by the pinned UIA validator (`identity_descriptor_invalid`),
not resolved by precedence.

**Two registration paths, two bases.** The v1 inline-records path still requires
the operator bearer token and is labelled `identity_basis: "self_asserted"` for
its deprecation window: the caller supplies `ParticipantRecord` and
`IdentityVersionDescriptor` inline and they are validated structurally only.
The v2 resolved path needs **no operator token**: the gateway derives the
participant's `home_domain` from `participant_id`, fetches the UIA records from
the participant's own domain, validates them and the binding rule, and records
`identity_basis: "resolved"` with the resolution URL, publication digest and
resolution time. Neither basis is authority, a grant, or recognition beyond
what was verified.

## Endpoints (in-process, hosted demo server)

Both endpoints are served by `src/demoServer.ts`; they are not wired into
`evaluate_delegation`, the decision vocabulary or the evidence statuses.

### `GET /federation/challenge`

May stay open without an operator token. Returns exactly:

```json
{ "nonce": "<32 random bytes, base64url>", "expiresAt": 1800000120000 }
```

- nonce TTL is 120 s (`NONCE_TTL_MS`);
- a nonce is single-use and consumed atomically before any verification I/O;
- an operational failure releases the reservation so a retry can use the same
  nonce; a completed refusal consumes it;
- retained challenge entries are bounded (`MAX_OUTSTANDING_CHALLENGES`, 4096).
  Expired entries are reclaimed first, then consumed (completed) entries, then
  oldest unused issued entries; if all capacity is genuinely in-flight the
  endpoint refuses issuance with `challenge_capacity_exhausted` (HTTP 503)
  instead of exceeding the bound;
- nonce state is in-process (not persisted).

### `POST /federation/register`

The request shape selects the path: a body containing any of `participant_record`,
`identity_version_descriptor` or `profileHashRef` is the v1 inline path; the
five-field v2 body is the resolved path. Both require content type
`application/json` and a body bounded to 64 KiB.

**v1 inline path (operator gate, `self_asserted`).** It requires
`Authorization: Bearer <token>` where the token comes from the gateway
environment variable `GATEWAY_ADMISSION_OPERATOR_TOKEN` and is compared in
constant time.

- If no token is configured, the v1 refusal is `registration_disabled` (HTTP
  503) with no nonce consumption and no store access.
- A missing or wrong bearer token is `registration_unauthorized` (HTTP 401,
  `WWW-Authenticate: Bearer`) and also does no work.
- This path stays token-only and `self_asserted` during deprecation; it is not
  the federation model.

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
    "declared_protocols": ["mcp"],
    "profile_ref": {
      "media_type": "application/json",
      "canonicalization": "RFC8785-JCS",
      "hash": { "algorithm": "sha256", "value": "<64 lowercase hex>" }
    },
    "public_credentials": ["... UIA CredentialDescriptor with algorithm_family ed25519 ..."],
    "lineage": [],
    "published_at": 0
  }
}
```

The legacy v1 variant omits `profile_ref` and puts
`urn:agent-federation:profile:sha256:<64 lowercase hex>` in
`declared_protocols`; `profileHashRef` remains a required field of the inline
request and signed statement for wire compatibility. Its shape is still
validated (`profile_ref_invalid` when malformed), but when `profile_ref` is
present it is authoritative on both paths and the request-level `profileHashRef`
value does not override it.

**v2 resolved path (no operator token, `resolved`).** Request:

```json
{
  "participant_id": "participant:<home_domain>",
  "identity_version_id": "idv:...",
  "nonce": "<from GET /federation/challenge>",
  "idempotencyKey": "<client retry key>",
  "signature": "<base64url Ed25519 signature over the v2 canonical statement>",
  "visibility": "public | unlisted"
}
```

`visibility` is optional and defaults to `unlisted` when absent. It is
gateway-local metadata about the request, recorded in `visibility.jsonl`
beside the acceptance store (keyed by `acceptance_id`, latest wins, with a
`participant_id` field for the S4b index). It is **not** part of the signed v2
statement: `resolvedRegistrationSigningPayload` covers only `type`,
`participant_id`, `identity_version_id`, `nonce`, `idempotencyKey` and
`descriptor_hash`. A third party therefore cannot verify a visibility claim,
and neither the API nor these docs imply otherwise. Unknown visibility values
are refused with the existing static `invalid_request` refusal shape.

The gateway derives `home_domain` from `participant_id`, resolves the identity
publication from that domain, validates both UIA records and the binding rule,
computes the UIA §7.1/§7.3 descriptor hash, verifies the signature against a
valid `public_credentials` ed25519 key, uses the descriptor's `profile_ref` when
present (otherwise the single legacy profile URN from `declared_protocols`),
fetches and canonicalises the profile, and only then writes the exact §9.1
`LocalAcceptanceRecord`. The response is still the exact nine-field §9.1
record; visibility is never added to it.

On acceptance from either path the response is the exact nine-field UIA §9.1
record (the basis, URL, digest and resolution time are NOT fields of the
record; they belong to the discovery projection):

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
`request_too_large`). Internal exception text, paths, environment details and
tokens are never returned or logged.

`grounding_assessments` is empty on both admission paths: this surface produces
no assessment artifacts and does not claim PAP conformance.

Closed refusal reason vocabulary (all client-visible reasons; no internal
exception text is ever returned):

| Reason | Meaning |
|---|---|
| `invalid_request` | body shape/unknown fields/invalid JSON payload |
| `registration_disabled` | no operator token configured; registration closed and did nothing |
| `registration_unauthorized` | missing or wrong operator bearer token |
| `nonce_unknown` / `nonce_expired` / `nonce_replayed` | challenge nonce missing, older than 120 s, or already used |
| `challenge_capacity_exhausted` | all retained challenge capacity is in-flight; retry after settlement/expiry |
| `admission_quota_exceeded` | the verified `participant_id` exceeded the v2 registration quota; `429` + `Retry-After`, static refusal, reserved nonce consumed, nothing written (Issue #161) |
| `idempotency_conflict` | `idempotencyKey` reused for a different request |
| `participant_record_invalid` / `identity_descriptor_invalid` | UIA structural boundary validation failed (including malformed `profile_ref` or both profile sources present) |
| `participant_id_mismatch` / `identity_version_id_mismatch` | v1 presented records and request ids disagree |
| `profile_ref_invalid` / `profile_ref_not_declared` | malformed profile reference, or a legacy v1 `profileHashRef` missing from `declared_protocols` |
| `identity_url_invalid` | `participant_id` does not derive a valid `participant:<home_domain>` publication URL |
| `identity_fetch_failed` | any publication fetch/classification/transport failure (redirect, private/metadata address, oversized, slow, bad media type, DNS/connection/non-200) collapses to this single caller-facing reason; the precise reason is logged server-side only, so unreachable and unknown domains are indistinguishable (no oracle) |
| `identity_publication_invalid` | publication is not strict v0 JSON (unknown field, bad format, encoding/duplicate/depth violation or malformed envelope) |
| `identity_domain_mismatch` | URL host, `participant_record.home_domain`, `participant_id`, participant record id and descriptor owner do not satisfy the binding rule |
| `identity_version_mismatch` | published descriptor id differs from the requested `identity_version_id` |
| `identity_profile_ref_missing` / `identity_profile_ref_ambiguous` | resolved descriptor has no profile reference (neither `profile_ref` nor a legacy `urn:agent-federation:profile:sha256:` entry) or more than one source |
| `no_verification_key` / `signature_invalid` | no usable ed25519 credential, or signature does not verify |
| `profile_url_not_home_domain` / `profile_scheme_not_https` / `profile_content_type_invalid` / `profile_redirect` | fetch safety refusals |
| `profile_private_address` / `profile_metadata_address` | resolved address is non-public or a metadata endpoint |
| `profile_body_too_large` / `profile_timeout` / `profile_fetch_failed` | response bounds or network failure |
| `profile_invalid_encoding` / `profile_invalid_json` / `profile_too_deep` / `profile_schema_invalid` | strict profile parsing/validation refusal |
| `profile_hash_mismatch` | canonical JCS profile form does not hash to the descriptor's profile reference (`profile_ref.hash.value` or the legacy URN/`profileHashRef`) |
| `admission_store_full` | local acceptance record bound reached; registration refused without mutating prior state |
| `acceptance_not_found` / `acceptance_already_terminated` | operator revoke target or lifecycle state |
| `lifecycle_transition_rejected` | UIA lifecycle policy rejected the transition |
| `internal_error` | operational failure; detail is logged server-side only |

### Request budget and verified-participant quota (Issue #161)

These are in-process resource guards only: they never enter the §9.1 record,
§9.3 lifecycle events, discovery projections, visibility metadata, the policy
or the decision/evidence vocabulary, and they grant no authority or trust
verdict.

**Split with `/join/*` and the edge.** `GET /federation/challenge` and
`POST /federation/register` share one bounded fixed-window **per-source
request budget** (default `30` requests per `60` s per source; same
`src/joinRateLimit.ts` shape: at most 1,024 source buckets, expired/LRU
eviction, `Retry-After`). The `/join/validate` and `/join/init` routes use a
separate limiter instance, so exhausting one family's budget never affects the
other. The source key is the same as `/join/*`: the first `X-Forwarded-For`
address supplied by the trusted reverse proxy, else the connecting peer
address, else one shared `unknown` bucket; trusting `X-Forwarded-For` assumes
a trusted proxy sets/overwrites it, and direct exposure must not trust
arbitrary client-supplied XFF. The edge per-IP limit (Caddy, 120/min) is an
operator/staging action, not implemented here; see `docs/deployment.md`.

The budget is applied after the method check and before body read/parse,
identity or profile fetch, or nonce reservation. Exceeding it returns `429`
with `Retry-After` and static JSON
`{ "error": { "code": "too_many_requests", "message": "Too many admission requests from this source; retry later." } }`.
A refused request (GET challenge or POST register) consumes no nonce, issues no
challenge, performs no fetch and writes no store state. The existing
`challenge_capacity_exhausted` (503) bound for outstanding challenges is
unchanged.

**Verified-participant quota.** On the v2 resolved registration path only, the
gateway checks and charges a bounded fixed-window quota keyed by the verified
`participant_id` only (never `subject_version_id`; identity versions of one
participant share it, different participants do not). Default `10` verified
attempts per `3600` s. Check-and-charge is synchronous and atomic with respect
to concurrent requests: a denied request does not increment the count, so
concurrent requests for one participant cannot exceed the limit.

The charge happens **after proof of possession** (identity binding and ed25519
signature verification succeed) and **before profile-reference resolution,
profile fetch and any commit**. Every verified attempt is charged, including
post-proof refusals (`identity_profile_ref_missing` /
`identity_profile_ref_ambiguous`, profile fetch errors, `profile_schema_invalid`,
`profile_hash_mismatch`), because those consume fetch/hash work. The following
are never charged: malformed bodies, invalid bindings/publications, invalid
signatures, missing verification keys (`no_verification_key`), and forged
requests naming another participant's `participant_id` or `home_domain`; a
forged name therefore cannot burn a victim's bucket and observes only its own
pre-proof refusal, never the victim's quota state. The v1 inline operator path
is explicitly excluded from the per-participant quota (it remains bounded by
the per-source budget and its operator token gate).

Exceeding the participant quota returns `429` with `Retry-After` and the static
admission refusal shape
`{ "error": { "code": "admission_quota_exceeded", "message": "The verified participant has reached its admission quota; retry after the quota window resets.", "reasons": ["admission_quota_exceeded"] } }`.
It performs no profile fetch, appends no acceptance, lifecycle event,
projection, visibility or transaction-intent write, and leaves prior state
intact. The already-reserved nonce is consumed as a completed refusal (like any
other completed refusal), so reusing it returns `nonce_replayed`; a fresh
challenge is required after `Retry-After`. `admission_quota_exceeded` is a new
`ADMISSION_REFUSAL_REASONS` member with HTTP status `429`.

**Idempotency and concurrency.** A retry with the same `idempotencyKey` and
same bytes returns the completed outcome (acceptance or refusal, including
`admission_quota_exceeded` or a post-proof refusal) without a second quota
charge, even after the quota window resets. The same key with different bytes
remains `idempotency_conflict` (409) before any charge.

**Configuration.** Defaults are used only when no configuration is provided;
malformed configuration fails closed (handler/server construction throws)
rather than disabling the bounds. Strict JSON shape:

```json
{
  "version": "admission-quota/v0",
  "perSource": { "windowSeconds": 60, "limit": 30 },
  "perParticipant": { "windowSeconds": 3600, "limit": 10 }
}
```

Unknown fields, a wrong `version`, missing fields, non-integer, non-positive,
non-finite or out-of-range values (`windowSeconds` 1..86400, `limit` 1..100000)
are rejected. The effective config is resolved from: explicit
`DemoServerOptions.admissionQuotaConfig` /
`AdmissionRegistryOptions.admissionQuotaConfig` option, else the JSON file
named by the `GATEWAY_ADMISSION_QUOTA_CONFIG` environment variable (max
16 KiB), else the defaults above. The deployment does not need to set the
variable; it is an operator override.

**In-process / reset limitation.** All budget and quota buckets are in-process
state (bounded tables, same expiry/LRU eviction as `src/joinRateLimit.ts`).
They reset on server restart; durable quota state is deliberately out of scope
and is never a field on a UIA record.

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

Both endpoints first apply the shared `/federation/*` per-source request
budget described above; the numbered steps below start once the request is
within budget.

v1 inline path:

1. operator bearer-token gate (`registration_disabled` / `registration_unauthorized`);
2. nonce exists, is unexpired and still issued (reserved atomically);
3. structural validation of `participant_record` and
   `identity_version_descriptor` through the UIA boundary validators;
4. ids agree (`participant_record.id`, descriptor `participant_id`, descriptor
   `id` vs the request ids);
5. `profile_ref` is used when present (its `hash.value` is authoritative);
   otherwise `profileHashRef` is well formed and appears in
   `declared_protocols`. A descriptor carrying both `profile_ref` and the legacy
   URN is rejected by the UIA validator (`identity_descriptor_invalid`);
6. §7.1/§7.3 descriptor hash is computed (Projection v2 when `profile_ref` is
   present, Projection v1 otherwise) and the canonical statement signature is
   verified against an ed25519 key in `public_credentials`;
7. the profile is fetched from `https://<home_domain>/.well-known/agent-federation/profile.json`
   with the fetch-safety envelope below, strict-parsed/schema-validated and
   hashed over its RFC 8785 JCS canonical form, then compared to the
   authoritative profile reference (`profile_ref.hash.value` or the legacy
   `profileHashRef`);
8. under the in-process commit lock, an immutable `LocalAcceptanceRecord` is
   committed and any non-terminal previous acceptance for the same
   `subject_version_id` gets a `REVOKED` lifecycle event with
   `transition_reason: "superseded_by:<new id>"`.

v2 resolved path:

1. no operator token gate;
2. nonce exists, is unexpired and still issued (reserved atomically);
3. derive `home_domain` from `participant_id` (`identity_url_invalid` if not a
   valid `participant:<home_domain>`);
4. resolve and strictly validate the publication from that domain (positive
   300 s / negative 60 s cache), apply the binding rule
   (`identity_domain_mismatch` / `identity_version_mismatch`);
5. compute the UIA §7.1/§7.3 descriptor hash (Projection v2 when `profile_ref`
   is present, Projection v1 otherwise) and verify the v2 signature against a
   valid ed25519 key in `public_credentials`;
6. after proof of possession, check-and-charge the verified-participant quota
   keyed by `participant_id` (`admission_quota_exceeded` with `429` +
   `Retry-After`, consuming the reserved nonce as a completed refusal and
   writing nothing);
7. resolve the descriptor's profile reference — `profile_ref.hash.value` when
   present, otherwise exactly one legacy URN from `declared_protocols`
   (`identity_profile_ref_missing` / `identity_profile_ref_ambiguous`) — fetch
   the profile with the same envelope and compare the canonical JCS hash
   (`profile_hash_mismatch` on disagreement);
8. under the same commit lock, commit the exact §9.1 record plus a gateway-local
   projection entry (`identity_basis: "resolved"`, publication URL, publication
   digest, resolution time), the append-only visibility metadata line
   (`visibility` defaults to `unlisted`), and supersede any non-terminal
   previous acceptance for the same `subject_version_id` with exactly one
   `REVOKED` event. **Exception — participant opt-out (S4b):** when the
   request is `visibility: "unlisted"` and an ACTIVE acceptance for the same
   `subject_version_id` already exists, no replacement record and no §9.3
   event are written; instead `visibility: unlisted` is appended for that
   acceptance and for every other acknowledged record whose `participant_id`
   matches (covering older identity versions that supersession would leave
   ACTIVE).

`idempotencyKey` binds the completed outcome to the exact request: a retry
with the same key and same bytes returns the same record or refusal without
new work; the same key with different bytes is `idempotency_conflict`.
Idempotency state is in-process.

## Identity publication and resolution (Slice 2, pilot)

A participant publishes its two UIA records at the fixed location on its own
`home_domain`:

```text
GET https://<home_domain>/.well-known/agent-federation/identity.json
```

```json
{
  "format": "agent-federation/identity-publication/v0",
  "participant_record": { "...": "UIA ParticipantRecord §3.1" },
  "identity_version_descriptor": { "...": "UIA IdentityVersionDescriptor §3.2" }
}
```

The fetch reuses the profile fetch-safety envelope in `src/federationFetch.ts`
(HTTPS only, no redirects, resolve-then-pin, every resolved address classified,
64 KiB, 5 s total, `application/json`, strict UTF-8 without BOM) and strict
JSON with duplicate-member rejection, unknown envelope fields rejected and
nesting depth ≤ 8. The UIA boundary validators validate both records; the UIA
§7.1 `descriptorHash` is computed by the pinned library, and the publication
digest is `urn:hash:sha256:<hex>` over the RFC 8785 JCS canonical form of the
validated envelope (the same canonicalisation and SHA-256 primitives as the
profile path; no second hashing or JSON scheme).

The fetch layer keeps distinct internal classifications from the shared
envelope (`profile_redirect`, `profile_private_address`,
`profile_metadata_address`, `profile_body_too_large`, `profile_timeout`,
`profile_content_type_invalid`, transport/non-200 failures), but for the
resolved registration caller and the negative cache **every** identity
publication fetch/classification failure collapses to `identity_fetch_failed`;
the precise reason is written to operator logs only. This keeps an
unauthenticated resolved endpoint from becoming a DNS/network reconnaissance
oracle for which domains exist or how they resolve. A request whose
`participant_id` does not derive a valid publication URL is refused before any
I/O with `identity_url_invalid`.

### Binding rule (pilot)

- the URL host is the participant's `home_domain`;
- `participant_record.home_domain` must equal that host (lowercase);
- `participant_id` must equal `participant:<home_domain>`;
- `participant_record.id` must equal `participant_id`;
- `identity_version_descriptor.participant_id` must equal `participant_record.id`;
- `identity_version_descriptor.id` must equal the requested
  `identity_version_id`.

The first five violations are `identity_domain_mismatch`; the descriptor-id
violation is `identity_version_mismatch`. This is what makes zero-step
registration safe against claiming someone else's id: without control of the
domain you cannot satisfy the binding.

### Registration v2 signature

The signed statement is the RFC 8785 JCS canonicalisation (`src/canonical.ts`)
of:

```json
{
  "type": "agent-federation:registration:v2",
  "participant_id": "...",
  "identity_version_id": "...",
  "nonce": "...",
  "idempotencyKey": "...",
  "descriptor_hash": "urn:hash:sha256:<...>"
}
```

`descriptor_hash` is the UIA §7.1/§7.3 `descriptorHash` over the resolved,
validated descriptor (Projection v2 when `profile_ref` is present, Projection v1
otherwise). The signature is verified against an ed25519 `public_credentials`
key with `AUTHENTICATION` or `SIGNING` usage valid at the decision instant. The
gateway verifies only; it never generates or holds a signing key.

The resolved descriptor's profile reference is `profile_ref` when present
(CORE-001 Rev 0.4.0 §3.2.1: exact `media_type`, `canonicalization` and
`hash.algorithm` values, 64 lowercase hex `hash.value`). Otherwise
`declared_protocols` must contain exactly one legacy
`urn:agent-federation:profile:sha256:<64 lowercase hex>` entry
(`identity_profile_ref_missing` when absent, `identity_profile_ref_ambiguous`
when more than one). `profile_ref` and the legacy URN are mutually exclusive: a
descriptor carrying both is rejected by the UIA validator
(`identity_descriptor_invalid`). The alias remains accepted during the
deprecation window and is removed in the next major revision of UIA-CORE-001
after Rev 0.4.0 (no calendar expiry date is set). The profile is then fetched
from
`https://<home_domain>/.well-known/agent-federation/profile.json` using the
existing fetch envelope and canonical JCS profile path, and the computed SHA-256
must equal `profile_ref.hash.value` (or the legacy URN) (`profile_hash_mismatch`
otherwise).

### Resolution cache and refusal indistinguishability

- positive identity cache: TTL **300 s**, keyed by `participant_id` +
  publication digest; a cache hit still re-checks binding, signature, profile
  and supersession, and the TTL is never extended by a hit;
- negative cache: TTL **60 s**, keyed by domain, storing the collapsed
  `identity_fetch_failed` refusal for transport/classification failures;
- both caches have explicit maximum sizes (1024 entries each by default,
  configurable on `AdmissionRegistryOptions`), sweep every expired entry on
  insert/access regardless of whether its key is revisited, and evict the
  oldest entry deterministically (FIFO) before insertion so the bound is never
  exceeded; TTLs start when the fetch completes, not when it began;
- version mismatches are request-specific and are not negative-cached;
- an unreachable domain and an unknown participant both surface as
  `identity_fetch_failed` (no oracle for which domains exist), and two
  different fetch failure classes produce the same caller-facing response
  while operator logs retain the precise reason.

## Profile retrieval, strict v0 parsing and fetch safety

The profile is the merged Participant Profile v0 (`.github#78`,
`specs/participant-profile.md`). The single allowed URL is:

```text
https://<home_domain>/.well-known/agent-federation/profile.json
```

`home_domain` must be a bare DNS hostname (two or more labels, no scheme,
port, path, userinfo, trailing dot or IP literal). The gateway fetches the
bytes with the fetch-safety envelope, rejects UTF-8 invalid/BOM input and
duplicate JSON members, enforces the v0 schema and declaration boundary (no
identity/keys/credentials/authority/acceptance content), bounds size to
**16,384 bytes** and nesting to **8 containers**, canonicalizes the document
with RFC 8785 JCS (`src/participantProfile.ts` reuses `src/canonical.ts`), and
computes SHA-256 over the canonical UTF-8 bytes for
`profile_ref.hash.value` (or the legacy
`urn:agent-federation:profile:sha256:<lowercase hex>`). A content hash mismatch
is a rejection, never a warning.

| Failure | Reason code |
|---|---|
| URL is not the fixed URL on `home_domain` | `profile_url_not_home_domain` |
| scheme is not HTTPS | `profile_scheme_not_https` |
| response `Content-Type` media type is not `application/json` | `profile_content_type_invalid` |
| 3xx redirect (never followed) | `profile_redirect` |
| private, loopback, link-local, reserved or multicast address | `profile_private_address` |
| cloud metadata address (e.g. `169.254.169.254`, `fd00:ec2::254`, metadata hostname) | `profile_metadata_address` |
| response exceeds 16,384 bytes | `profile_body_too_large` |
| resolved/body exceeds the 5 s total budget | `profile_timeout` |
| DNS/connection/non-200 failure | `profile_fetch_failed` |
| invalid UTF-8 or BOM | `profile_invalid_encoding` |
| malformed JSON, duplicate member or non-JCS-safe value | `profile_invalid_json` |
| nesting depth exceeds 8 containers | `profile_too_deep` |
| v0 schema or declaration-boundary violation | `profile_schema_invalid` |
| canonical form does not hash to `profile_ref.hash.value` / legacy `profileHashRef` | `profile_hash_mismatch` |

Every resolved address is checked before connecting; any blocked answer
refuses the fetch (no picking a favourable record). The connection is pinned
to one validated address while TLS still verifies the certificate for the
original hostname (SNI/Host), and no redirect is followed. The local TLS
integration test binds a loopback server for `participant.test`, connects to
the pinned `127.0.0.1`, and proves hostname verification still rejects a
mismatched hostname.

IPv6 classification follows the IANA IPv6 Special-Purpose Address Registry and
fails closed:

- only global unicast space (`2000::/3`) outside special-purpose allocations
  can be public;
- IPv6 special-purpose and unclassified space is refused: `::/128`, `::1/128`,
  IPv4-mapped `::ffff:0:0/96`, IPv4-compatible `::/96`, `100::/64`,
  `100:0:0:1::/64`, `2001::/23` (including Teredo `2001::/32`, benchmarking
  `2001:2::/48`, ORCHID `2001:10::/28`, ORCHIDv2 `2001:20::/28`, DETs
  `2001:30::/28`), `2001:db8::/32`, `2002::/16` (6to4), `3fff::/20`,
  `5f00::/16`, `2620:4f:8000::/48`, `fec0::/10` deprecated site-local,
  `fc00::/7` unique-local, `fe80::/10` link-local and `ff00::/8` multicast;
- NAT64 `64:ff9b::/96` is classified by its embedded IPv4 destination (private
  or metadata embedded targets are refused); local-use NAT64
  `64:ff9b:1::/48` is not globally reachable and is always refused;
- network-specific NAT64 prefixes outside the IANA blocks look like ordinary
  global unicast and remain a local egress/routing-policy responsibility.

### Known-answer parity fixtures

`fixtures/profile/` carries the merged `.github#78` known answers (`minimal`,
`it-start`, `superagent-agent-federation`), their canonical strings and URNs
(copied from `agent-federation/.github` commit `239e48f`). The parity test
proves the gateway computes the same URN from the pretty-printed published
file bytes (`raw bytes` digest differs; canonical JCS digest matches). Slice 3
adds parity between the two reference forms: the same profile bytes yield the
same SHA-256 through `profile_ref.hash.value` and through the legacy URN
mapping, descriptors without `profile_ref` still validate and hash on Projection
v1, and a descriptor carrying both sources is refused.

## Local acceptance store

The store lives in `data/admission/` by default (overridable in
`DemoServerOptions.admissionStoreDir` / embedding options) and is append-only
JSONL files:

- `acceptances.jsonl` — exact UIA §9.1 `LocalAcceptanceRecord` objects;
- `lifecycle-events.jsonl` — exact UIA §9.3 `LocalAcceptanceLifecycleEvent`
  objects (`ACTIVE | SUSPENDED | REINSTATED | REVOKED | EXPIRED`);
- `transactions.jsonl` — commit-intent log for crash-consistent multi-append
  changes (not an identity record type; it references the exact §9.1 record
  and §9.3 events committed together, plus the optional identity projection);
- `identity-projections.jsonl` — gateway-local discovery projection metadata
  keyed by `acceptance_id` (`identity_basis`, and for resolved acceptances
  `identity_publication_url`, `identity_publication_digest`,
  `identity_resolved_at`). It is not a UIA record type and never adds fields to
  the §9.1 record;
- `visibility.jsonl` — append-only visibility metadata
  (`visibility_id`, `acceptance_id`, `participant_id`, `visibility`) keyed by
  `acceptance_id` (latest wins), with `participant_id` carried for the S4b
  participant index. Registration-time entries come from the request; an
  opt-out appends `unlisted` entries for the matching acceptance and for every
  other acknowledged record with the same `participant_id` (a participant-level
  hide), skipping records already effectively unlisted so repeats append
  nothing. It is local gateway metadata, not a UIA record type, never a field
  on the §9.1 record and never in the signed v2 statement; a third party cannot
  verify it.

**Commit protocol and recovery.** A logical change (for example a supersession
that revokes prior acceptances and records the replacement, or an operator
revocation) first appends one transaction-intent line containing every event
and record of the change, plus any projection or visibility metadata. Only then
are the events appended to `lifecycle-events.jsonl`, the record to
`acceptances.jsonl`, the projection to `identity-projections.jsonl` and the
visibility metadata to `visibility.jsonl`. On load — and before the next
operation after a failed commit — the store replays any incomplete intent
idempotently by record/event/projection/visibility id: missing entries are
appended and conflicting duplicates fail closed. A torn trailing line from a
crash mid-write is discarded and rewritten before replay. Therefore a failure
before the intent leaves the prior acceptance intact and active, while a failure
after the intent completes the supersession on recovery rather than leaving a
prior acceptance revoked without a replacement. Tests inject faults at the
transaction, event, record, projection and visibility append boundaries
(including a partial multi-event supersession) and verify recovery.

Records are never rewritten or mutated. A record starts effectively `ACTIVE`;
the current state is derived by applying its lifecycle events in write order.
`REVOKED` and `EXPIRED` are terminal. Revocation and supersession append
events validated by the pinned UIA library's `createLocalAcceptanceLifecycleEvent`
and `applyLifecycle` under the gateway's explicit admission transition policy.

**Bounds and single-writer constraint.** The registry serializes supersede
check-and-append and revocation in-process (commit lock) so concurrent
requests cannot leave duplicate ACTIVE records. The store directory has a
single-writer constraint: the server process is the writer; the operator CLI
is a local maintenance path and must not run concurrently with the server
against the same directory. `acceptances.jsonl` is additionally capped at
`MAX_ACCEPTANCE_RECORDS` (10,000) records (`admission_store_full`); after a
successful load the file-backed store serves reads from its parsed in-memory
cache rather than re-parsing the full file per request. Lifecycle events are
one per superseded/revoked acceptance; `transactions.jsonl` grows by one
commit-intent line per committed change and may be archived when the store is
rotated offline. Projection and visibility metadata are committed under the
same intent log so recovery stays atomic with the record and lifecycle events.

An operator's local list/revoke path is the CLI, not an unauthenticated HTTP
route:

```bash
# list exact records with derived lifecycle state (includes identity_basis)
bun scripts/admission.ts list [--store <dir>]

# revoke one acceptance; appends a §9.3 event, never changes the record
bun scripts/admission.ts revoke --id <acceptanceId> --reason "operator withdrew the acceptance" \
  [--evidence <ref,ref>] [--store <dir>] [--uia-root <path>] [--at <epochMs>]
```

## Record-shape sources

- UIA-CORE-001 rev 0.4.0 `LocalAcceptanceRecord` (§9.1),
  `LocalAcceptanceLifecycleEvent` (§9.3), `ParticipantRecord` (§3.1),
  `IdentityVersionDescriptor` (§3.2), `ProfileReference` (§3.2.1),
  `CredentialDescriptor` (§4.2), descriptor hash and Projection v1/v2 (§7.1/§7.3)
  come from the pinned UIA checkout (`docs/pins.json`). No fields are invented
  for those records.
- Profile validation and canonical hashing follow the merged
  `agent-federation/.github#78` Participant Profile v0 specification; the
  `profile_ref` attachment and the legacy URN alias follow UIA-CORE-001
  Rev 0.4.0 and `agent-federation/.github` `specs/participant-profile.md` §1.1
  (`.github#80`, squash `27ed536`); the alias ends at the next major revision of
  UIA-CORE-001 after Rev 0.4.0, with no calendar expiry date fixed.
- `src/identityPublication.ts`'s `isProfileReference` is a defensive mirror of
  the pinned UIA validator's CORE-001 Rev 0.4.0 §3.2.1 boundary for unvalidated
  callers; the pinned UIA validator remains authoritative and both must be
  reviewed together when the UIA pin moves.

## Visibility

Registration-time visibility (Issue #123, S4a): the v2 resolved path accepts an
optional `visibility: "public" | "unlisted"` field (default `unlisted`). It is
stored as append-only local metadata in `visibility.jsonl` and is **not** part
of the signed v2 statement, so it is not verifiable by third parties. The
membership endpoints (`GET /federation/participants` and the declarations view
derived from it) list only `visibility: public` records once visibility
metadata exists; records admitted before the field existed keep the
basis-derived visibility S1 documents (`resolved` and non-terminal listed,
`self_asserted` not listed) unless hidden by opt-out. A limitation on every
directory response states both facts. `unlisted` is local consent metadata,
not a deletion or revocation: the record remains in the acceptance store and
its §9.1 form and lifecycle events are untouched.

Participant opt-out (Issue #124, S4b): a participant re-registers on the v2
resolved path with `visibility: "unlisted"` (the default). When an ACTIVE
acceptance for the same `subject_version_id` already exists, the gateway
appends `visibility: unlisted` for that acceptance instead of creating a new
record or emitting a §9.3 event, and appends a participant-level hide — one
`visibility: unlisted` entry per every other acknowledged record whose
`participant_id` matches — so acceptances admitted under older identity
versions that supersession leaves `ACTIVE` are hidden too. The hide is
immediate for the next directory read. Repeating the opt-out with fresh
nonce/idempotency key appends nothing once every matching record is already
effectively unlisted. The signed v2 statement is unchanged, and the operator
`revoke` path remains the destructive option.

`discover_agents` adds a top-level `local_acceptances` object (read-only,
bounded projection) with:

- `total` — total stored acceptance records;
- `limit` — maximum entries returned (`DISCOVERY_ACCEPTANCE_LIMIT`, 50);
- `acceptances` — the latest `limit` records (newest first), each the exact
  §9.1 record plus `lifecycle_state` and `identity_basis`. Self-asserted v1
  entries carry `identity_basis: "self_asserted"`; resolved v2 entries carry
  `identity_basis: "resolved"` plus `identity_publication_url`,
  `identity_publication_digest` and `identity_resolved_at`. The record itself
  is never extended.

A standing limitation states these are local recognition records, not authority,
grants or discovery ranking (ranking is not trust): self-declared inline records
admitted through the operator registration gate carry `self_asserted`, while
domain-bound publications resolved from the participant's `home_domain` carry
`resolved` with the publication URL, digest and resolution time. The tool never
selects targets and never mutates acceptance state. If the local store cannot
be read, `local_acceptances` is `null` with a limitation rather than silently
reporting an empty list.

## Not in this slice

- `did:web` binding (uia#96), portable attestations, `member` / `trusted`
  scopes, interaction receipts, and multi-gateway convergence;
- any authority grant, signed token, portable credential, gateway signing key,
  or target-agent invocation;
- durable nonce/idempotency/cache state across restarts (records, events,
  projection and visibility metadata are durable; challenge, idempotency and
  identity caches are in-process);
- signed visibility (a protocol change), and revocation/deletion through
  visibility metadata;
- durable budget/quota state across restarts (the Issue #161 per-source
  admission budget and verified-participant quota are in-process and reset on
  restart), and the edge per-IP limit (~120/min Caddy), which is an
  operator/staging deployment action rather than repo code.

## Checks

`bun run check` runs typecheck, lint and the test suite. Tests:
`tests/admission.test.ts` (operator gate, challenge cap, canonical profile and
content failure matrix, concurrency lock, cap bound, fault-injected store
recovery, resolved v2 registration, impersonation/binding, caching, projection
and visibility persistence, registration-time visibility default/public/
invalid/latest-wins and listing filter, S4b same-version and prior-version
opt-out with idempotent repeats and unchanged §9.1/§9.3 invariants, no-token
HTTP path, and `profile_ref` registration/parity/both-sources rejection on both
inline and resolved paths),
`tests/identityPublication.test.ts` (publication strict parsing, binding rule,
`profile_ref`/legacy URN profile-reference extraction and Projection v1/v2
hash selection),
`tests/federationFetch.test.ts` (SSRF/IPv6/content-type matrix, identity
publication 64 KiB path and local loopback TLS pinning),
`tests/participantProfile.test.ts` (known-answer parity and strict
JSON/schema limits), `tests/admissionQuota.test.ts` (strict config
defaults/overrides/fail-closed env+option, bounded limiter LRU/window reset,
`/federation/*` per-source budget over HTTP and separation from `/join/*`),
and the extended response/signing-key invariants in
`tests/repositoryInvariants.test.ts`. `tests/admission.test.ts` also covers the
verified-participant quota: keying by `participant_id`, post-proof charge
semantics, forged names not charged/no oracle, v1 exclusion, idempotency,
nonce consumption, concurrency and HTTP refusal shapes.
