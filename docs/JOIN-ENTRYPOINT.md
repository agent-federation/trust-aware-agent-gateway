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

## Open questions

1. Whether `join init` should require an explicit `--profile` file or generate a
   minimal placeholder; the design prefers explicit, to avoid inventing a
   participant's declarations.
2. The participant key input format: PEM SPKI plus raw base64url are already
   supported by UIA; the CLI should accept both and document one canonical
   example.
3. Whether `join register` should write the acceptance record to a local file;
   it prints it in S2 and writes it only if a caller passes `--record-out`.
