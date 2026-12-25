# Gateway join entry point — design

Status: **design for #98**, parent decision recorded in #93. This document
authorizes no implementation by itself; each slice lands against its own
reviewed PR. It does not create a new repository.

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

The participant hosts the first two files. The gateway only fetches and
validates them during registration.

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
  --key ./participant-ed25519.pem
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
   endpoints in tests.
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
  different content. Caller-selected version ids / rotation are deferred to S2
  or a follow-up.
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
  claims no authority. `join register` remains S2.

## Open questions

1. Resolved in S1 (#103): `join init` requires an explicit `--profile` file and
   never generates a placeholder profile.
2. Resolved in S1 (#103): the canonical input is a PKCS#8 PEM private key; SPKI
   PEM and raw base64url/base64/64-hex public keys are accepted, and the
   canonical emitted `public_key_canonical` is raw 32-byte base64url.
3. Whether `join register` should write the acceptance record to a local file;
   it prints it in S2 and writes it only if a caller passes `--record-out`.
