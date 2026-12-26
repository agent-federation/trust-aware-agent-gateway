# Join the gateway — participant registration recipe

This is the single checked-in recipe for joining the demo gateway as a
participant. It is served as markdown at `GET https://gateway.zae.life/join`
(`HEAD` is supported; every `Accept`, including a bare wildcard, receives this
same `text/markdown; charset=utf-8` document). Identifying the stable markers
shared with `llms.txt`: `agent-federation:registration:v2`,
`participant:<home_domain>`, `idv:<home_domain>@1`, and the links below.

Admission is a local acceptance under the `probation` scope by this one demo
gateway. It needs no operator token and issues no authority, token or
credential. The gateway verifies; it never generates, stores or logs your
private key. Read the admission contract,
[docs/FEDERATION-ADMISSION.md](https://github.com/agent-federation/trust-aware-agent-gateway/blob/main/docs/FEDERATION-ADMISSION.md),
before you sign, and see the federation
[join path](https://github.com/agent-federation/.github/blob/main/docs/federation/join.md)
and [join request form](https://github.com/agent-federation/.github/issues/new?template=join.yml).

> **Never send, store, or commit your private key.** The gateway only needs the
> public key in `identity.json`; the private key stays on your machine and is
> used only to sign the registration statement locally. Do not put it in
> `identity.json`, `profile.json`, your public profile site, an HTTP request
> body, a log, or this repository.

## 1. Prepare your profile and key (offline or hosted)

Write an explicit Participant Profile v0 JSON document (`profile.json`). No
placeholder profile is invented by the tooling. Then run the offline init,
which writes `identity.json` and the RFC 8785 JCS `profile.json` and, with
`--generate-key`, a PKCS#8 PEM private key at the path you choose:

```bash
bun scripts/join.ts init \
  --domain agent.example.com \
  --out .well-known/agent-federation \
  --profile ./profile.json \
  --generate-key ./participant-ed25519.pem
```

Use `--key ./participant-ed25519.pem` instead of `--generate-key` to keep an
existing key. The private key file must stay outside the public output
directory.

> **Fixed identity version id:** this release always emits
> `idv:<home_domain>@1` (for example `idv:agent.example.com@1`). Running
> `join init` again for the same domain with a different profile or key re-uses
> that same version id with different bytes. Do not overwrite an
> already-published identity version; version selection and rotation remain a
> follow-up.

`participant_id` is derived from your home domain: `participant:<home_domain>`
(for example `participant:agent.example.com`), using the lowercase
`home_domain` only.

**Hosted builder.** If you have no local checkout, `POST https://gateway.zae.life/join/init`
builds the same exact canonical documents from public inputs only: `domain`,
`public_key` and the explicit Participant Profile v0 `profile` object.
`public_key` accepts the canonical raw 43-char unpadded base64url ed25519
public key, an SPKI PEM public key (`-----BEGIN PUBLIC KEY-----`) or a public
JWK OKP (`kty: "OKP"`, `crv: "Ed25519"`, `x`); **no multibase** is accepted.
**No private key, ever**: PKCS#8 PEM, the `generate-key` JSON with `privateRaw`
and private JWK are refused with a static `no_verification_key`; the gateway
never generates, stores, logs or echoes a private key and never returns a
private-key field. The response's `identity_json` and `profile_json` are exact
canonical texts to publish byte-for-byte; server time sets the timestamp
fields, so repeated calls need not be byte-identical. It fetches nothing,
reads or writes no store and publishes nothing. Use
`POST https://gateway.zae.life/join/validate` (lint mode) to check the
returned texts before you publish (`?format=lines` returns the findings as
tagged agent lines). The offline CLI remains the only key-generation path.

## 2. Publish the two documents on your home domain

Serve the generated files byte-for-byte at:

- `https://<home_domain>/.well-known/agent-federation/identity.json`
- `https://<home_domain>/.well-known/agent-federation/profile.json`

The gateway fetches them over HTTPS (no redirects; public addresses only) and
checks the domain/participant/version binding and the profile hash.

## 3. Get a challenge

```bash
curl -sS https://gateway.zae.life/federation/challenge
# {"nonce":"<single-use, 120 s>","expiresAt":<epoch ms>}
```

## 4. Sign the v2 registration statement

Sign the RFC 8785 JCS canonical bytes of exactly this statement:

```json
{
  "type": "agent-federation:registration:v2",
  "participant_id": "participant:<home_domain>",
  "identity_version_id": "idv:<home_domain>@1",
  "nonce": "<from GET /federation/challenge>",
  "idempotencyKey": "<client retry key>",
  "descriptor_hash": "urn:hash:sha256:<UIA §7.1/§7.3 descriptor hash>"
}
```

Sign with the ed25519 private key whose public key appears in the descriptor's
`public_credentials`. `signature` is the base64url encoding of the 64-byte
signature. `descriptor_hash` is the pinned UIA §7.1/§7.3 descriptor hash
(Projection v2 when `profile_ref` is present), not a hash you invent.

The checked-in `join register` command performs steps 3–6 for you (challenge,
canonical signing payload, local signature, register, record validation):

```bash
bun scripts/join.ts register \
  --domain agent.example.com \
  --dir .well-known/agent-federation \
  --key ./participant-ed25519.pem \
  --gateway https://gateway.zae.life \
  [--idempotency-key <client retry key>] \
  [--record-out ./acceptance.json]
```

## 5. Register

If you sign manually, `POST https://gateway.zae.life/federation/register` with
`Content-Type: application/json` and exactly the five-field body:

```json
{
  "participant_id": "participant:<home_domain>",
  "identity_version_id": "idv:<home_domain>@1",
  "nonce": "<from GET /federation/challenge>",
  "idempotencyKey": "<client retry key>",
  "signature": "<base64url 64-byte ed25519 signature>"
}
```

A retry with the same `idempotencyKey` and the same bytes is safe; the same key
with different bytes returns `idempotency_conflict`.

## 6. Verify the acceptance

`200` returns the nine-field `LocalAcceptanceRecord`. Confirm the accepted
record at `GET https://gateway.zae.life/federation/participants`:

```bash
curl -sS -H 'Accept: text/markdown' \
  'https://gateway.zae.life/federation/participants?limit=20'
```

A row is an acceptance, not a person: a participant with two identity versions
appears twice, no version is marked "current", and admission is local probation
acceptance by this one demo gateway — never authority, membership or a trust
score.

## References

- Admission contract: [docs/FEDERATION-ADMISSION.md](https://github.com/agent-federation/trust-aware-agent-gateway/blob/main/docs/FEDERATION-ADMISSION.md)
- Join path: https://github.com/agent-federation/.github/blob/main/docs/federation/join.md
- Join request form: https://github.com/agent-federation/.github/issues/new?template=join.yml
- Join entry-point design: [docs/JOIN-ENTRYPOINT.md](https://github.com/agent-federation/trust-aware-agent-gateway/blob/main/docs/JOIN-ENTRYPOINT.md)
