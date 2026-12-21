# Participant admission registry (Slice 1, verifier-only)

Implementation of Issue #87, following the design in Issue #86 and the owner
scope amendment recorded on #87/#88 (identity binding is tracked separately as
#89). This is a **local acceptance registry**, separate from
`evaluate_delegation`: it records a local, operator-gated acceptance under the
`probation` context and issues no authority.

The gateway still **never holds a signing key, never issues tokens or
capability credentials, and never invokes a target agent**. Admission output is
the pinned UIA library's `LocalAcceptanceRecord` (UIA-CORE-001 §9.1) and
lifecycle events (§9.3) — no new record type and no second identity hashing
scheme.

**Slice 1 basis: self-asserted.** The presented `ParticipantRecord` and
`IdentityVersionDescriptor` are supplied by the caller and validated
structurally only. No identity resolver exists in this slice (#89 will define
publication/resolution); `POST /federation/register` is therefore closed behind
an operator bearer token, and every `discover_agents` acceptance entry carries
`identity_basis: "self_asserted"`. An entry is not a verified identity and is
not presented as recognition of the claimed `participant_id`.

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

**Operator gate.** The endpoint requires `Authorization: Bearer <token>` where
the token comes from the gateway environment variable
`GATEWAY_ADMISSION_OPERATOR_TOKEN` and is compared in constant time.

- If no token is configured, the response is `registration_disabled` (HTTP
  503) and the route does nothing: no body parse, no nonce consumption, no
  store access.
- A missing or wrong bearer token is `registration_unauthorized` (HTTP 401,
  `WWW-Authenticate: Bearer`) and also does no work.
- This is a temporary pilot valve while identity binding is unresolved, not the
  federation model; the target remains zero-step domain-bound onboarding.

With the gate passed, content type `application/json`, body bounded to 64 KiB:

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
`request_too_large`). Internal exception text, paths, environment details and
tokens are never returned or logged.

`grounding_assessments` is empty in Slice 1: this path produces no assessment
artifacts and does not claim PAP conformance.

Closed refusal reason vocabulary (all client-visible reasons; no internal
exception text is ever returned):

| Reason | Meaning |
|---|---|
| `invalid_request` | body shape/unknown fields/invalid JSON payload |
| `registration_disabled` | no operator token configured; registration closed and did nothing |
| `registration_unauthorized` | missing or wrong operator bearer token |
| `nonce_unknown` / `nonce_expired` / `nonce_replayed` | challenge nonce missing, older than 120 s, or already used |
| `challenge_capacity_exhausted` | all retained challenge capacity is in-flight; retry after settlement/expiry |
| `idempotency_conflict` | `idempotencyKey` reused for a different request |
| `participant_record_invalid` / `identity_descriptor_invalid` | UIA structural boundary validation failed |
| `participant_id_mismatch` / `identity_version_id_mismatch` | presented records and request ids disagree |
| `profile_ref_invalid` / `profile_ref_not_declared` | malformed profile hash ref or missing from `declared_protocols` |
| `no_verification_key` / `signature_invalid` | no usable ed25519 credential, or signature does not verify |
| `profile_url_not_home_domain` / `profile_scheme_not_https` / `profile_content_type_invalid` / `profile_redirect` | fetch safety refusals |
| `profile_private_address` / `profile_metadata_address` | resolved address is non-public or a metadata endpoint |
| `profile_body_too_large` / `profile_timeout` / `profile_fetch_failed` | response bounds or network failure |
| `profile_invalid_encoding` / `profile_invalid_json` / `profile_too_deep` / `profile_schema_invalid` | strict profile parsing/validation refusal |
| `profile_hash_mismatch` | canonical JCS profile form does not hash to `profileHashRef` |
| `admission_store_full` | local acceptance record bound reached; registration refused without mutating prior state |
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

1. operator bearer-token gate (`registration_disabled` / `registration_unauthorized`);
2. nonce exists, is unexpired and still issued (reserved atomically);
3. structural validation of `participant_record` and
   `identity_version_descriptor` through the UIA boundary validators;
4. ids agree (`participant_record.id`, descriptor `participant_id`, descriptor
   `id` vs the request ids);
5. `profileHashRef` is well formed and appears in `declared_protocols`;
6. §7.1 descriptor hash is computed and the canonical statement signature is
   verified against an ed25519 key in `public_credentials`;
7. the profile is fetched from `https://<home_domain>/.well-known/agent-federation/profile.json`
   with the fetch-safety envelope below, strict-parsed/schema-validated and
   hashed over its RFC 8785 JCS canonical form, then compared to
   `profileHashRef`;
8. under the in-process commit lock, an immutable `LocalAcceptanceRecord` is
   committed and any non-terminal previous acceptance for the same
   `subject_version_id` gets a `REVOKED` lifecycle event with
   `transition_reason: "superseded_by:<new id>"`.

`idempotencyKey` binds the completed outcome to the exact request: a retry
with the same key and same bytes returns the same record or refusal without
new work; the same key with different bytes is `idempotency_conflict`.
Idempotency state is in-process.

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
`urn:agent-federation:profile:sha256:<lowercase hex>`. A content hash mismatch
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
| canonical form does not hash to `profileHashRef` | `profile_hash_mismatch` |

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
file bytes (`raw bytes` digest differs; canonical JCS digest matches).

## Local acceptance store

The store lives in `data/admission/` by default (overridable in
`DemoServerOptions.admissionStoreDir` / embedding options) and is three
append-only JSONL files:

- `acceptances.jsonl` — exact UIA §9.1 `LocalAcceptanceRecord` objects;
- `lifecycle-events.jsonl` — exact UIA §9.3 `LocalAcceptanceLifecycleEvent`
  objects (`ACTIVE | SUSPENDED | REINSTATED | REVOKED | EXPIRED`);
- `transactions.jsonl` — commit-intent log for crash-consistent multi-append
  changes (not an identity record type; it references the exact §9.1 record
  and §9.3 events committed together).

**Commit protocol and recovery.** A logical change (for example a supersession
that revokes prior acceptances and records the replacement, or an operator
revocation) first appends one transaction-intent line containing every event
and record of the change. Only then are the events appended to
`lifecycle-events.jsonl` and the record to `acceptances.jsonl`. On load — and
before the next operation after a failed commit — the store replays any
incomplete intent idempotently by record/event id: missing entries are appended
and conflicting duplicates fail closed. A torn trailing line from a crash
mid-write is discarded and rewritten before replay. Therefore a failure before
the intent leaves the prior acceptance intact and active, while a failure
after the intent completes the supersession on recovery rather than leaving a
prior acceptance revoked without a replacement. Tests inject faults at the
transaction, event and record append boundaries (including a partial
multi-event supersession) and verify recovery.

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
rotated offline.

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

- UIA-CORE-001 rev 0.3.3 `LocalAcceptanceRecord` (§9.1),
  `LocalAcceptanceLifecycleEvent` (§9.3), `ParticipantRecord` (§3.1),
  `IdentityVersionDescriptor` (§3.2), `CredentialDescriptor` (§4.2) and
  descriptor hash (§7.1) come from the pinned UIA checkout
  (`docs/pins.json`). No fields are invented for those records.
- `profileHashRef` and profile validation follow the merged
  `agent-federation/.github#78` Participant Profile v0 specification.

## Visibility

`discover_agents` adds a top-level `local_acceptances` object (read-only,
bounded projection) with:

- `total` — total stored acceptance records;
- `limit` — maximum entries returned (`DISCOVERY_ACCEPTANCE_LIMIT`, 50);
- `acceptances` — the latest `limit` records (newest first), each the exact
  §9.1 record plus `lifecycle_state` and `identity_basis: "self_asserted"`.

A standing limitation states these are self-declared records admitted through
the operator registration gate: not a verified identity, not recognition of
the claimed `participant_id`, not authority, grants or discovery ranking. The
tool never selects targets and never mutates acceptance state. If the local
store cannot be read, `local_acceptances` is `null` with a limitation rather
than silently reporting an empty list.

## Not in this slice

- Identity publication/resolution and byte comparison against records
  published at `home_domain` (Slice 2, Issue #89), `did:web` binding,
  `member` / `trusted` scopes, interaction receipts, and multi-gateway
  convergence;
- any authority grant, signed token, portable credential, gateway signing key,
  or target-agent invocation;
- durable nonce/idempotency state across restarts (records and events are
  durable; challenge/idempotency state is in-process);
- rate limiting/quota enforcement (split per Issue #86: edge per-IP limit and
  future per-participant gateway quota).

## Checks

`bun run check` runs typecheck, lint and the test suite. New tests:
`tests/admission.test.ts` (operator gate, challenge cap, canonical profile and
content failure matrix, concurrency lock, cap bound, fault-injected store
recovery), `tests/federationFetch.test.ts` (SSRF/IPv6/content-type matrix and
local loopback TLS pinning), `tests/participantProfile.test.ts` (known-answer
parity and strict JSON/schema limits), and the extended response invariant in
`tests/repositoryInvariants.test.ts`.
