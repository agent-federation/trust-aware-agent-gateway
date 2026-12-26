# Gateway join entry point — design

Status: **design for #98** (S1 implemented in #103, S2 implemented in #108;
hosted recipe `GET /join` in #146, dry-run validator `POST /join/validate`
in #147, and hosted builder `POST /join/init` in #148), parent decision recorded
in #93. This document authorizes no implementation by itself; each slice lands
against its own reviewed PR. It does not create a new repository.

## Decision

`gateway.zae.life` is the first participant-facing join entry point. The
participant-side generator lives in this repository, beside the admission
registry, the ed25519 key helper and the pinned UIA dependency.

The gateway remains a **verifier-only** participant: it never issues authority,
never holds a participant signing key and never signs an admission statement on
the participant's behalf.

## Goal

An outside participant starts with:

- a home domain it controls, e.g. `agent.example.com`;
- an ed25519 key pair, or a request to generate one;
- a Participant Profile it wants to declare.

It finishes with:

1. `https://<home_domain>/.well-known/agent-federation/identity.json`;
2. `https://<home_domain>/.well-known/agent-federation/profile.json`;
3. one v2 registration attempt: `GET /federation/challenge` followed by
   `POST /federation/register`.

The participant hosts the first two files. During registration the gateway only
fetches and validates them. A later, separate surface may re-fetch them on
demand to show a declaration next to an accepted participant; that path is
designed in [MEMBER-DISCOVERY.md](MEMBER-DISCOVERY.md) and is not part of the
join flow.

## Command surface

The first implementation is a CLI. It is also the library shape the later HTTP
API will reuse; the HTTP API is not in this slice.

```bash
# Offline: create identity.json, profile.json and a local key (or use --key).
bunx @agent-federation/gateway join init \
  --domain agent.example.com \
  --out .well-known/agent-federation \
  [--key ./participant-ed25519.pem] \
  [--profile ./profile.json]

# Online: challenge, sign the v2 canonical statement, register, report the record.
bunx @agent-federation/gateway join register \
  --domain agent.example.com \
  --dir .well-known/agent-federation \
  --key ./participant-ed25519.pem \
  --gateway https://gateway.zae.life \
  [--idempotency-key <client-retry-key>] \
  [--record-out ./acceptance.json]
```

`join init` is offline and must not contact the gateway. `join register` may
contact only `<gateway>/federation/challenge` and
`<gateway>/federation/register`; it never writes to the participant's domain.

## Inputs and outputs

### `identity.json`

The `agent-federation/identity-publication/v0` envelope carrying:

- a UIA `ParticipantRecord` (`id`, `kind`, `home_domain`, `registered_at`);
- a UIA `IdentityVersionDescriptor` (`id`, `participant_id`, `version_label`,
  `version_scheme`, `declared_protocols`, `profile_ref`, `public_credentials`,
  `lineage`, `published_at`).

The file is strict JSON, UTF-8, at most 64 KiB. It is produced from the pinned
UIA types/validators, not from a local copy of their schemas.

### `profile.json`

The Participant Profile v0 document from
`agent-federation/.github/specs/participant-profile.md`, at most 16 384 bytes,
canonicalized as RFC 8785 JCS. Its SHA-256 is the value in
`IdentityVersionDescriptor.profile_ref.hash.value` (with the legacy URN alias
only during the documented UIA deprecation window).

The profile schema is read from the control-plane pin, not forked here. A future
control-plane schema revision is a pin bump in `docs/pins.json`, not a second
schema in this repository.

### Registration statement

`join register` computes the UIA §7.1/§7.3 `descriptor_hash` through the pinned
UIA library, then signs the JCS canonical v2 statement defined by
`docs/FEDERATION-ADMISSION.md` §Registration signature. The gateway verifies the
signature against the descriptor's own ed25519 credential; the participant's
private key never leaves the caller's process.

## Reused components

| Concern | Reuse |
|---|---|
| Canonicalization | `src/canonical.ts` (RFC 8785 JCS) |
| UIA records, descriptor hash, validators | pinned UIA dependency in `docs/pins.json` |
| Profile schema and profile rules | control-plane pin; `specs/participant-profile.md` |
| Challenge/register protocol and refusal vocabulary | `src/admission.ts`, `docs/FEDERATION-ADMISSION.md` |
| Key generation/format | `scripts/generate-key.ts` and UIA `CredentialDescriptor` |
| Existing admission authority | none — this is a local acceptance, not an authority |

## Security boundary

- The gateway never generates, stores or logs a participant private key.
- The participant's signature is proof of possession over the descriptor; it is
  not a request for authority.
- `join init` performs no network I/O. `join register` uses only the two
  documented federation endpoints.
- No operator token is used on the v2 resolved path.
- No trust score, ranking or "verified participant" claim is introduced.
- The displayed result is the pinned UIA `LocalAcceptanceRecord`; the CLI prints
  the exact record and the refusal vocabulary already defined by the gateway.
- Errors use the existing static reasons (`identity_fetch_failed`,
  `profile_hash_mismatch`, `signature_invalid`, …); no internal path, token or
  exception text is echoed.

## Slices

1. **S1 — offline generator.** Add `join init`, UIA-backed identity/profile
   construction, profile hash and a golden-file test. No gateway call.
   Implemented in #103 (see below).
2. **S2 — register command.** Add challenge/register orchestration, nonce and
   idempotency handling, local signing and refusal mapping. Fake the two HTTP
   endpoints in tests. Implemented in #108 (see below).
3. **S3 — HTTP/API surface.** Expose the same library behind the gateway API
   (and later a UI); not part of S1/S2. Discovery UI is #99.

Each slice keeps the CLI thin; the library functions are the unit of test.

## Acceptance for S1/S2

- [ ] A participant with a domain, a profile and an ed25519 key goes from zero
      to a v2 registration attempt following one page.
- [ ] `identity.json` and `profile.json` validate against the pinned UIA/profile
      schemas; the profile hash equals `profile_ref.hash.value`.
- [ ] The signed statement and `descriptor_hash` match the gateway's verifier
      (parity test against the pinned UIA library, not a reimplementation).
- [ ] A malformed domain/key/profile and a gateway refusal produce the
      documented static reason, not a stack trace.
- [ ] No new repository, no operator token, no gateway signing key and no
      authority claim.

## S1 implementation (Issue #103)

The offline generator is implemented by the thin CLI `scripts/join.ts` and the
library module `src/joinInit.ts`. The design's `bunx @agent-federation/gateway`
packaging is not added in this private repository; run the checked-in CLI:

```bash
bun scripts/join.ts init \
  --domain agent.example.com \
  --out .well-known/agent-federation \
  --profile ./profile.json \
  --generate-key ./participant-ed25519.pem
```

- `--profile` is required; no placeholder profile is invented.
- `--key <file>` reads an existing key instead of generating one. The canonical
  private-key form is a PKCS#8 PEM file; an SPKI PEM public key, raw
  base64url/base64/64-hex public key, or the JSON key file written by
  `scripts/generate-key.ts` is also accepted. Bare raw 32-byte values are
  interpreted as public keys, because the encoding cannot distinguish a public
  key from a private seed.
- `--generate-key <file>` creates a fresh ed25519 key pair and writes its
  PKCS#8 PEM private key to that explicit path with mode 0600. It refuses to
  overwrite an existing file. `--key` never writes the key.
- Any key path (existing `--key` or generated `--generate-key`) that resolves
  to a real path inside the public `--out` directory is refused, as is any
  input file that resolves to the `identity.json` or `profile.json` output
  path. Real paths are resolved before comparison so a symlink cannot bypass
  either check; collisions are refused before any file is written or
  overwritten.
- S1 always emits `idv:<home_domain>@1` as the identity version id. Running
  `join init` again for the same domain with a different profile or key
  therefore reuses that id: do not overwrite a published identity version with
  different content. Caller-selected version ids / rotation are deferred to a
  follow-up; S2 keeps the fixed id as well.
- Both outputs are written as RFC 8785 JCS bytes: `identity.json` (strict
  `agent-federation/identity-publication/v0`) and `profile.json`. The generated
  UIA records validate through the pinned UIA validators, the publication
  passes the gateway's own strict parser/binding rule, and the profile file's
  SHA-256 equals `profile_ref.hash.value`. The descriptor hash is the pinned
  UIA §7.1/§7.3 Projection v2 hash. Defaults are documented in the module:
  `kind = AGENT`, descriptor id `idv:<home_domain>@1`, version label `1.0.0` /
  scheme `SEMVER_2`, `declared_protocols: []`, `lineage: []`, and one
  `AUTHENTICATION` ed25519 credential issued by `domain:<home_domain>` with
  `not_before = now - 60s`. `profile_ref` is the normative UIA Rev 0.4.0 field;
  no legacy profile URN is emitted.
- The CLI prints the domain, participant/version ids, descriptor hash, canonical
  profile SHA-256 and URN, output paths and the public key; it never prints the
  private key. Refusals use the existing static admission reason codes with
  fixed messages (no paths, key material or exception text). The command makes
  no network I/O, requires no operator token, holds no gateway signing key and
  claims no authority. `join register` is implemented separately in S2.

## S2 implementation (Issue #108)

The online path is implemented by the library module `src/joinRegister.ts`
(`prepareJoinRegistration`, `signJoinRegistrationStatement`, `registerJoin`,
plus the gateway URL and refusal helpers) and the thin `scripts/join.ts register`
CLI. It reuses S1's local parsing/validation and the gateway's own verifier
semantics; it does not add a second descriptor hash, JCS implementation,
profile schema, HTTP server or operator token.

```bash
bun scripts/join.ts register \
  --domain agent.example.com \
  --dir .well-known/agent-federation \
  --key ./participant-ed25519.pem \
  --gateway https://gateway.zae.life \
  [--idempotency-key <client-retry-key>] \
  [--record-out ./acceptance.json]
```

- `--gateway` is required and must be a bare `http` or `https` origin (no
  credentials, path, query or fragment). The client forms only
  `<gateway>/federation/challenge` and `<gateway>/federation/register`; redirects
  are never followed, responses are bounded to 64 KiB and requests to 5 s.
- Local inputs are `identity.json` and `profile.json` under `--dir`, and the
  ed25519 private key at `--key`. Identity parsing, binding, descriptor hash,
  profile canonical hash and key/credential parity are checked before any
  network I/O using the pinned UIA library and the same parsers as S1/the
  gateway verifier. A public key alone or a key not matching a valid descriptor
  credential is `no_verification_key`; a local profile hash disagreement is
  `profile_hash_mismatch`; malformed identity/publication inputs use the existing
  static vocabulary.
- Registration is the documented resolved v2 flow: `GET /federation/challenge`,
  validate the nonce and expiry, build the canonical statement through
  `resolvedRegistrationSigningPayload` with the UIA §7.1/§7.3 `descriptor_hash`,
  sign it with the participant key, and `POST /federation/register` with exactly
  `{participant_id, identity_version_id, nonce, idempotencyKey, signature}`.
  No `Authorization` header/operator token is sent and no v1 inline fields are
  included.
- `--idempotency-key` is optional; otherwise a fresh 32-byte base64url key is
  generated for each invocation (bounded to 128 characters). Transport failures,
  timeouts and 5xx responses without a valid gateway refusal retry the **same**
  request body (same nonce, idempotency key and signature) up to a bounded limit
  (default 2 attempts, clamped to 1–3); challenge GETs are bounded the same way,
  including a fresh challenge after a locally expired challenge. A structured
  gateway refusal is returned immediately, never retried, and is mapped to an
  existing static admission reason; gateway-supplied message text is never
  echoed. Malformed challenge or register responses, unknown gateway error codes
  and unavailable/redirected gateways produce fixed `invalid_request` /
  `internal_error` refusals.
- The success response is validated as the exact UIA §9.1
  `LocalAcceptanceRecord` (nine fields, `decision: "ACCEPTED"` and the requested
  `subject_version_id`) through `uia.createLocalAcceptanceRecord`. The CLI
  prints it as `record` in the success JSON and writes it only when
  `--record-out <file>` is passed (refusing an output path that resolves to an
  input file before network I/O). Refusals are `{error:{code,message}}` with
  fixed static text, no stack trace, path, key material, signature or nonce.
- The private key is read locally only to sign; it is never printed, logged or
  sent. `--record-out` contains only the public acceptance record. S1's fixed
  `idv:<home_domain>@1` identity version id limitation remains documented;
  rotation/version selection is not part of S2.

## Hosted validation (Issue #147)

`POST /join/validate` is the read-only dry-run of an assembled document set
implemented in `src/joinValidate.ts`, with its route in `src/demoServer.ts`.
`?format=lines` returns the findings as tagged agent lines instead of JSON
(`docs/AGENT-LINES.md`).
It reuses the gateway's own parsers and verifier rather than a parallel checker:

- `parseIdentityPublication` (strict envelope, pinned UIA
  `validateParticipantRecord`/`validateIdentityVersionDescriptor`, descriptor
  hash input), `checkIdentityBinding`, `extractIdentityProfileRef`;
- `canonicalProfileFromBytes` (strict UTF-8/no BOM/duplicate-free JSON, depth,
  Participant Profile v0 schema, RFC 8785 JCS SHA-256);
- `parseResolvedRegistrationRequest`, `resolvedRegistrationSigningPayload` and
  `verifyRegistrationSignature` from `src/admission.ts`, with the descriptor
  hash recomputed server-side (never read from the caller).

Request shape (`application/json`, at most 64 KiB):

```json
{
  "mode": "lint | registration",
  "domain": "agent.example.com",
  "identity_json": "<exact identity.json text>",
  "profile_json": "<exact profile.json text>",
  "public_key": "<optional public key text>",
  "statement": {
    "participant_id": "participant:agent.example.com",
    "identity_version_id": "idv:agent.example.com@1",
    "nonce": "<challenge nonce>",
    "idempotencyKey": "<client key>",
    "signature": "<base64url ed25519 signature>"
  }
}
```

`public_key` is optional in either mode (it is matched against an active
ed25519 AUTHENTICATION/SIGNING credential in the descriptor when supplied, and
reported as skipped when omitted); private key material never matches.
`statement` is required only in `registration` mode and accepts the same shape
rules as `parseResolvedRegistrationRequest`, including optional `visibility`
(`public | unlisted`, local metadata only, never signed).

Response (`200` for a completed validation whether or not it is valid;
transport/shape failures stay `400` / `413` / `415` / `429`):

```json
{
  "mode": "lint",
  "valid": false,
  "findings": [
    {
      "check": "profile_hash",
      "code": "profile_hash_mismatch",
      "path": "identity_version_descriptor.profile_ref.hash.value",
      "message": "The profile hash does not match profile_ref."
    }
  ],
  "skipped": ["signature"]
}
```

- `valid: true` only when every applicable check passes. `findings` is in a
  fixed check order and every applicable check runs (no fail-fast). `skipped`
  names checks that did not apply: `public_key` when omitted, `signature` in
  `lint` mode. A valid `lint` set with `public_key` reports
  `skipped: ["signature"]`.
- Closed `check` vocabulary: `identity_json`, `participant_record`,
  `identity_descriptor`, `publication_url`, `binding`, `profile_ref`,
  `profile_json`, `profile_hash`, `descriptor_hash`, `public_key`, `statement`,
  `signature`. Closed `code` vocabulary (all existing admission refusal
  reasons): `invalid_request`, `identity_publication_invalid`,
  `participant_record_invalid`, `identity_descriptor_invalid`,
  `identity_url_invalid`, `identity_domain_mismatch`,
  `identity_version_mismatch`, `identity_profile_ref_missing`,
  `identity_profile_ref_ambiguous`, `profile_ref_invalid`,
  `profile_body_too_large`, `profile_invalid_encoding`, `profile_invalid_json`,
  `profile_too_deep`, `profile_schema_invalid`, `profile_hash_mismatch`,
  `no_verification_key`, `signature_invalid`. Messages are fixed static text;
  no exception text, filesystem path, input echo or key material is returned.
- `profile_ref` honours the legacy `urn:agent-federation:profile:sha256:<hex>`
  window; the descriptor validator rejects carrying both `profile_ref` and the
  legacy URN (the extractor also refuses both as ambiguous).
- `registration` mode verifies the ed25519 signature over the JCS canonical v2
  payload (`type`, `participant_id`, `identity_version_id`, `nonce`,
  `idempotencyKey`, recomputed `descriptor_hash`) using the descriptor's active
  credential at server `now`. It does **not** check nonce issuance, expiry or
  replay and does not check idempotency history: `valid: true` means the
  assembled bytes and signature are consistent, not that registration will be
  accepted.
- Read-only hard boundary: no fetch of `identity.json`/`profile.json` or any
  participant URL, no admission-store read or write, no challenge, no
  registration, no document generation, no writes. `Cache-Control: no-store`
  on every response, request bodies are never logged, and no private key is
  accepted. A store that throws if touched is used in tests to pin this.
- `src/joinRateLimit.ts` provides the bounded per-source fixed-window limiter:
  default `30` requests per `60` seconds per source, at most `1024` retained
  source buckets with expired/least-recently-used eviction (bucket order is
  refreshed on every access, including denied requests). The source key
  prefers the first `X-Forwarded-For` address set by the trusted reverse proxy
  (Caddy in the hosted deployment), falls back to the connecting peer address
  from Bun's `requestIP`, and shares one `unknown` bucket when neither is
  available. Exceeding the budget is `429` with a `Retry-After` header and
  static JSON, before body work. The same limiter instance is shared with
  `POST /join/init` (implemented in #148). The `/federation/*` admission
  per-source budget and verified-participant quota (Issue #161) use separate
  limiter instances, so exhausting one family's budget never affects the
  other; see `docs/FEDERATION-ADMISSION.md`.
- Trust boundary for the limiter: it is a resource guard, not identity or
  authority. Preferring `X-Forwarded-For` assumes a trusted reverse proxy sets
  or overwrites that header; a direct-exposure deployment must not trust
  arbitrary client-supplied XFF (strip it or key by the peer address instead).

## Hosted init (Issue #148)

`POST /join/init` builds the participant's two publication files from **public
inputs only** through the same library the offline CLI uses. Its request/route
logic lives in `src/joinInitEndpoint.ts`, with the shared strict POST body
boundary in `src/joinRequestBody.ts`; the builder itself is still
`buildJoinInit` in `src/joinInit.ts` and the pinned UIA/profile modules.

Request (`application/json`, at most 64 KiB):

```json
{
  "domain": "agent.example.com",
  "public_key": "<43-char unpadded base64url raw ed25519 public key>",
  "profile": { "profile_version": "0.1.0", "role": "worker", "...": "..." }
}
```

- Exactly these three fields are accepted; unknown fields, wrong types or a
  non-object `profile` are `400 invalid_request`. The shared body parser also
  rejects invalid UTF-8, a BOM, duplicate JSON members, lone surrogates and
  malformed outer JSON (`400 invalid_json`) without echoing the body. `profile`
  is the explicit Participant Profile v0 object; no placeholder profile or
  schema default is invented, and it is capped at 16,384 bytes.
- `public_key` accepts the canonical raw 32-byte key as a 43-character
  unpadded base64url string, an SPKI PEM public key
  (`-----BEGIN PUBLIC KEY-----`) or a public JWK OKP
  (`{"kty":"OKP","crv":"Ed25519","x":"..."}`). **No multibase** is accepted.
  The route parses this public key strictly before touching the profile and
  passes only the canonical public value to `buildJoinInit`; the CLI's
  private-key-capable parser is not on the route.
- **No private key, ever.** Private-key material — a PKCS#8 PEM private key,
  the `scripts/generate-key.ts` JSON with `privateRaw`, or a private JWK with
  `d` — is refused with the existing static `no_verification_key` refusal
  (`422`, fixed text). The gateway never generates, stores, logs, echoes or
  returns a private key, and no response field can carry `privateKeyPem` or
  `privateRaw`; only public information is emitted.

Success (`200 application/json; charset=utf-8`, `Cache-Control: no-store`):

```json
{
  "ok": true,
  "domain": "agent.example.com",
  "participant_id": "participant:agent.example.com",
  "identity_version_id": "idv:agent.example.com@1",
  "identity_json": "<exact UTF-8 text of identityBytes>",
  "profile_json": "<exact UTF-8 text of canonicalProfileBytes>",
  "profile_sha256": "<64 lowercase hex>",
  "profile_ref": {
    "media_type": "application/json",
    "canonicalization": "RFC8785-JCS",
    "hash": { "algorithm": "sha256", "value": "<same hex>" }
  },
  "descriptor_hash": "<UIA §7.1/§7.3 descriptor hash>"
}
```

- `identity_json` and `profile_json` are the exact canonical UTF-8 texts of the
  generated `identityBytes` and `canonicalProfileBytes`; the route never
  re-serializes, pretty-prints or reformats them. The client writes them
  byte-for-byte as `identity.json` and `profile.json`. The same texts pass
  `POST /join/validate` (`lint` mode) and the admission parsers; the descriptor
  hash comes from the pinned UIA function, never a second implementation.
- Server time sets `createdAt`, `registered_at`, `published_at` and
  `not_before` (the same 60 s grace used by the CLI), so repeated calls need
  not be byte-identical. The fixed `idv:<home_domain>@1` id still applies:
  calling init again with a different profile or key reuses that version id —
  do not overwrite an already-published identity version.
- Semantic refusals use the existing static join-init vocabulary and messages
  (`identity_url_invalid` `400`; `profile_*`, `identity_publication_invalid`
  and `no_verification_key` `422`; `internal_error` `500`). No path, exception
  text, request body or key material is echoed.
- Hard boundary: no fetch of the participant's URLs, no admission-store read or
  write, no challenge/registration, no publication and no session or mandatory
  extra call. Every response is `no-store`; request bodies are never logged.
  `405` (non-POST), `415` (non-JSON content type), `413` (over 64 KiB) and the
  shared slice 2 limiter's `429` + `Retry-After` static JSON apply before body
  work. This route reuses the same `src/joinRateLimit.ts` instance as
  `POST /join/validate`; no new limiter exists.

## Open questions

1. Resolved in S1 (#103): `join init` requires an explicit `--profile` file and
   never generates a placeholder profile.
2. Resolved in S1 (#103): the canonical input is a PKCS#8 PEM private key; SPKI
   PEM and raw base64url/base64/64-hex public keys are accepted, and the
   canonical emitted `public_key_canonical` is raw 32-byte base64url.
3. Resolved in S2 (#108): `join register` prints the acceptance record and
   writes it only if a caller passes `--record-out`.
