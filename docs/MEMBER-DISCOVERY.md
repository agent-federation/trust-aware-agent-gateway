# Member discovery — design for #99

**Status:** design for [#99](https://github.com/agent-federation/trust-aware-agent-gateway/issues/99).
This document authorizes no implementation by itself; each slice lands against its own reviewed
issue and PR. It does not create a new repository.

**Depends on:** [admission registry](FEDERATION-ADMISSION.md) (#87/#90/#92), [join entry
point](JOIN-ENTRYPOINT.md) (#98/#103/#108), [live Wellknown candidates](LIVE-DISCOVERY.md).

## Decision

The gateway serves a **local participant directory**: a read-only, paginated view over the
acceptance records this gateway already holds, plus a pointer to each participant's own
publication.

- `GET /federation/participants` — the membership surface (JSON, versioned, ETagged).
- `GET /members` — a human page over the same data.
- Declarations (role, interfaces, capabilities) are a **separate representation** over the same
  admitted set, resolved on demand and never copied into the store. They are not fields on the
  membership list: merging them there would make one list answer two questions.

It is **one gateway's view**, not a federation registry, not a ranking, not a trust signal.

## Why this is the next step

Every step before visibility exists; the last one does not.

| Step | Artifact | State |
|---|---|---|
| declare | `profile.json` + `identity.json` via `join init` | implemented (#103) |
| register | `GET /federation/challenge` → `POST /federation/register` (v2, no operator token) | implemented (#87/#90/#92) |
| drive it | `join register` (challenge, sign, register, report) | implemented (#108) |
| announce | `/.well-known/agent-federation.json`, `/llms.txt`, agent card naming admission | implemented (#96), deployment pending |
| **be visible** | a directory a human can read and an agent can page | **this design** |

`discover_agents` already returns `local_acceptances` (latest N, capped at 50) inside a tool
result. That is a bounded snapshot inside an evaluation-adjacent tool, not a directory: it cannot be
paged, and it is not a page a human opens.

## Where this sits among the federation surfaces

Five different questions are answered by five different artifacts. This design answers one of them
with a directory, and one more (declared capabilities) with a separate representation.

| Question | Artifact | Signed or held by | In this design |
|---|---|---|---|
| Who is this identity version, and is it a continuation of another? | UIA-CORE-001 `ParticipantRecord` / `IdentityVersionDescriptor`, descriptor hash §7.1/§7.3 | the participant, in `identity.json` | pointers only: `subjectVersionId`, publication URL and digest |
| What does it declare it can do? | Participant Profile v0 ([.github#47](https://github.com/agent-federation/.github/issues/47)), attached by `profile_ref` | the participant, in `profile.json` | S3, a **separate** declarations representation labelled `declared` |
| Is this instance alive, and what does it publish? | federation announcement v1 ([#162](https://github.com/agent-federation/dsh-superagent-prototype/issues/162)), freshness metadata, transport-neutral ([#172](https://github.com/agent-federation/dsh-superagent-prototype/issues/172)) | the instance key; a transport moves the bytes | **not shown** — an announcement is liveness of a self-assertion, not acceptance |
| Does **this** gateway accept it? | UIA §9.1 `LocalAcceptanceRecord` under `probation` (#87/#90/#92) | this gateway | **the only membership predicate in the directory** |
| Is it dormant, where is its checkpoint, who may revive it? | presence and habitat kinds ([#223](https://github.com/agent-federation/dsh-superagent-prototype/issues/223), design only, blocked) | participant and custodian, separately signed | **not shown and not planned here** |

Three rules follow, and they are the point of the table:

1. **Announced is not admitted.** A valid announcement proves an instance signed a content
   generation at a freshness; it says nothing about whether any gateway accepted it. If a future
   slice wants to show announced instances, it is a **separate view with its own schema and its own
   wording**, never a column of this list.
2. **Admitted is not verified.** This directory is one gateway's probation-scope recognition.
   Another gateway may disagree, and the dormant-presence design requires that presence or custodian
   evidence never turns into ranking or authority. No field here is a score, and no ordering here is
   a judgement.
3. **Declared is not guaranteed, and does not join the membership list.** The profile is a claim
   with a source and a timestamp; S3 exposes it as such, in its own representation, so that a
   capability filter never becomes a second membership rule over `GET /federation/participants`.

UIA's own status is part of the boundary: `uia/STATUS.md` records the CORE-001 baseline as
`NOT_READY`, with CORE-002/CORE-003 absent. The directory therefore depends only on the modules
admission already uses and tests against — §3.1/§3.2 records, §7.1/§7.3 descriptor hash, §9.1
acceptance — and waits for no future module.

## Data boundary: what the store actually holds

`FileAdmissionStore` writes four append-only files under `data/admission/`: `acceptances.jsonl`
(§9.1 records), `lifecycle-events.jsonl` (§9.3 events), `transactions.jsonl` (commit-intent copies
of the same records, events and projections, for crash recovery) and `identity-projections.jsonl`
(the discovery projection). The profile is **fetched and canonical-hashed during registration and
then discarded**: no profile content, role, capability or interface is stored, and `AdmissionRegistry`
keeps no profile cache.

| Stored | Derived | **Not stored** |
|---|---|---|
| §9.1 record, all nine fields: `acceptance_id`, `subject_version_id`, `accepting_domain`, `context_scope`, `grounding_assessments`, `decision`, `policy_rule_ref`, `decided_by_principal`, `decided_at` | `home_domain` from the host of `identity_publication_url` | the profile content: declared role, interfaces, capabilities |
| lifecycle events: `ACTIVE`, `SUSPENDED`, `REINSTATED`, `REVOKED`, `EXPIRED` | `profile_url` = `https://<home_domain>/.well-known/agent-federation/profile.json` | participant display name or kind |
| projection: `identity_basis`, `identity_publication_url`, `identity_publication_digest`, `identity_resolved_at` | | credentials, keys, operator notes |

`grounding_assessments` is empty on both admission paths today (admission produces no assessment
artifacts), so the directory has nothing to show from it and must not present an empty array as
"grounded".

Three consequences decide the slices:

1. A directory over stored data can show **who**, **when**, **on which basis** and **where the
   declaration lives** — but not what the participant claims to do. Showing that needs a resolution
   of the publication (S3).
2. Only `identity_basis: resolved` records carry a domain and a publication. `self_asserted`
   records have neither.
3. The projection stores the **identity-publication digest**, not the descriptor's `profile_ref`
   hash. Hashing a freshly fetched `profile.json` proves the declaration is current; it does **not**
   prove it is the declaration covered by the accepted identity version. S3 binds them explicitly.

## API contract (S1)

`GET /federation/participants`

| Parameter | Default | Meaning |
|---|---|---|
| `limit` | 20, max 200 | page size |
| `cursor` | none | opaque, base64url of `decided_at` + `acceptance_id` of the last row |

There is deliberately **no `state` parameter**. `acceptanceView()` can return any of the five §9.3
states, but the gateway's admission policy currently permits transitions only to `REVOKED` and
`EXPIRED`, so `SUSPENDED` and `REINSTATED` are not reachable today. The contract is stated in terms
of what the store can actually hold: **non-terminal states are listed, terminal states are not**, and
the row carries the state it was read in. A `state` filter can return when a path can produce those
states.

Response `200`, `application/json; charset=utf-8`, with `ETag`:

```json
{
  "schemaVersion": "agent-federation/participant-directory/v0",
  "snapshot": { "acceptances": 1, "participants": 1, "latestDecidedAt": 1766660400000 },
  "acceptingDomain": "domain:demo.gateway",
  "totalAcceptances": 1,
  "totalParticipants": 1,
  "participants": [
    {
      "participantId": "participant:agent.example.com",
      "homeDomain": "agent.example.com",
      "subjectVersionId": "idv:agent.example.com@1",
      "acceptanceId": "acceptance:admission:<uuid>",
      "acceptedAt": 1766660400000,
      "lifecycleState": "ACTIVE",
      "identityBasis": "resolved",
      "profileUrl": "https://agent.example.com/.well-known/agent-federation/profile.json",
      "identityPublicationUrl": "https://agent.example.com/.well-known/agent-federation/identity.json",
      "identityPublicationDigest": "urn:hash:sha256:<hex>",
      "identityResolvedAt": 1766660400000
    }
  ],
  "nextCursor": null,
  "limitations": ["..."],
  "limitationIds": ["..."]
}
```

- `participantId` is **derived** from the publication host under the binding rule, never read from
  a free-form field.
- **A row is an acceptance, not a person.** The gateway recognises identity versions; one
  participant that re-registered under another `identity_version_id` holds two `ACTIVE`
  acceptances and appears twice. The directory does not choose a "current" version — that would be
  a judgement about identity lineage the gateway is not entitled to make. `totalAcceptances` counts
  the filtered rows; `totalParticipants` counts distinct `participantId`s among them. A revoked
  record changes both.
- Ordering is the total order `decided_at DESC, acceptance_id DESC`, and the cursor carries both
  fields. Without the second key, two acceptances decided in the same millisecond could be skipped
  or repeated across pages. There is no other order, no score, no ranking.
- There is no per-response timestamp. `snapshot` describes the data (`acceptances`,
  `participants`, `latestDecidedAt`), so it changes only when the store changes; a per-request
  `generatedAt` inside the ETag preimage would make every response a new entity and
  `If-None-Match` could never return `304`.
- The `200` body is served as **RFC 8785 canonical bytes** (`canonicalizeToBytes`, `src/canonical.ts`),
  and the `ETag` is the SHA-256 of exactly those bytes, emitted in strong form, quoted, per selected
  representation (path, `limit`, `cursor`). `If-None-Match` is evaluated with **weak** comparison
  as RFC 9110 §13.1.2 requires, even though this server only emits strong tags: a client or proxy
  may send `W/"…"`. A match returns `304` with the same `ETag` and no body. `Cache-Control: public,
  max-age=60, must-revalidate` on `200`; `Cache-Control: no-store` on errors.
- `limitationIds[]` has one stable id per entry of `limitations[]`, same length and order. The
  prose may be reworded without breaking an agent that matches the closed vocabulary
  (`one_gateway_local_view`, `local_probation_acceptance`, `row_is_acceptance_not_person`,
  `visibility_basis_derived_not_consented`, `recency_order_no_ranking`).
- An unreadable store returns `503` with the same static error shape as every other gateway
  failure, no internal detail:

  ```json
  { "error": { "code": "directory_unavailable", "message": "The participant directory is unavailable." } }
  ```

  It is **never** an empty directory: missing evidence is not positive evidence, and that rule does
  not stop at the decision path. `discover_agents` expresses the same condition as
  `local_acceptances: null` plus a limitation, because a tool has no status code; both surfaces are
  fed by one shared failure state so they cannot disagree.
- Pagination is keyset-based because the store is append-only. The guarantee is **no duplicates**:
  a row whose `(decided_at, acceptance_id)` sorts ahead of the cursor is not seen by a page walk in
  progress, while a row that lands behind the cursor (same millisecond, or clock skew on
  `decided_at`) can still appear on a later page. There is no snapshot isolation, and the response
  does not claim one.

## Visibility and consent

Every registration today happens under `context_scope: probation`, and nobody was asked whether
they consent to being listed. S1 therefore lists only `identity_basis: resolved` records: a
participant that published its identity at its own domain has published it; relaying the pointer is
the smallest honest act.

- **This is narrower than the existing tool, deliberately.** `discover_agents` already exposes
  `local_acceptances`, including `self_asserted` records, to any MCP caller (`localAcceptanceExposure`
  in `src/mcpServer.ts`). The HTTP directory is a wider audience, so it starts below the tool rather
  than above it. Narrowing the tool itself is a separate decision and is not proposed here.
- Terminal states (`REVOKED`, `EXPIRED`) are never listed. Revoking an acceptance removes the
  participant from the next page; there is no tombstone.
- Fine-grained visibility is S4. It has two write paths and both must exist before the directory can
  claim consent:
  - **registration-time:** a `visibility` field (`public | unlisted`) on the registration request,
    defaulting to `unlisted`, applying to registrations made after the field exists;
  - **opt-out:** a participant-initiated change for records admitted earlier — re-registration with
    `visibility: unlisted`, plus the existing operator revoke (`scripts/admission.ts revoke`).

  Two mechanics have to be decided with the implementation, and the design fixes the constraints:
  - **supersession is by `subject_version_id`, not `participant_id`** (`commitRegistration`). A
    re-registration under a *different* identity version therefore leaves the older resolved
    acceptance `ACTIVE` and still listed. Opt-out must either target the same `subject_version_id`
    or hide **all** records for the participant, and the store needs the participant-level hide;
  - **visibility is local metadata, never a field on the §9.1 record** (the record shape is frozen).
    It is append-only, latest-wins, in its own file (`visibility.jsonl`) beside the acceptance
    store, keyed by `acceptance_id` with a `participant_id` index for the hide-all path.

  Visibility is **not** in the signed v2 statement: `resolvedRegistrationSigningPayload` covers
  only `type`, `participant_id`, `identity_version_id`, `nonce`, `idempotencyKey` and
  `descriptor_hash`. Signing it would be a protocol change with its own authorization; until then
  a third party cannot verify a visibility claim, and the design says so instead of implying it.

  Records admitted before the field existed keep the basis-derived visibility that S1 documents;
  they are not silently grandfathered into a promise nobody made. S1 states this in `limitations[]`
  and the page states it in the footer.
- With S4a and S4b implemented, every response carries the limitations that post-field
  visibility is local registration metadata (not signed and not third-party verifiable;
  unlisted omitted), and that records admitted before the field keep the S1 basis-derived
  visibility unless the participant opted out; the human page says the same.

## Human page (S2)

`GET /members` — a plain static page beside the existing demo page (`public/`, no build step) that
fetches S1. Each row: participant id, home domain, accepted date, identity basis, publication link,
and the words **declared by the participant, not verified by the gateway**.

Rows are grouped by `participantId` for display only: a group is ordered by its newest acceptance
and each acceptance keeps its own line and date. The row line names the `subjectVersionId`, because
two acceptances of one participant are two identity versions — hiding the version makes them read
as duplicates of one person. The page never marks one version as current and
never merges two acceptances into one row, so the grouping cannot be read as a ranking.

| State | Trigger | What the page shows |
|---|---|---|
| empty | `totalAcceptances: 0` | "No participant has been admitted by this gateway yet." plus links to the join path and the admission contract |
| loading | request in flight | skeleton rows, no counts |
| stale resolution | `identityResolvedAt` older than 24 h | the row stays, with "identity publication last resolved at T" — resolution age, **not** a heartbeat |
| revoked | record disappears between refreshes | the row disappears; an open detail view says "no longer listed by this gateway" |
| not listed | `identityBasis: self_asserted` | the page explains that this view lists only domain-resolved acceptances, without calling the record verified or unverified |
| error | `503` or network failure | "The directory is unavailable" — never "no participants" |

On the hosted demo the store may legitimately be empty, so **the empty state is the default state,
not an edge case**: it is the first thing a visitor after a redeploy will see.

## Declarations: capability and role (S3)

A **separate representation** over the same admitted set — not fields on the membership list and not
a second membership rule:

`GET /federation/participants/declarations`

```json
{
  "schemaVersion": "agent-federation/participant-declarations/v0",
  "snapshot": { "acceptances": 1, "latestDecidedAt": 1766660400000 },
  "totalAcceptances": 1,
  "declarations": [
    {
      "acceptanceId": "acceptance:admission:<uuid>",
      "participantId": "participant:agent.example.com",
      "subjectVersionId": "idv:agent.example.com@1",
      "binding": "identity-publication",
      "declared": true,
      "role": "worker",
      "capabilities": ["..."],
      "profileDigest": "urn:agent-federation:profile:sha256:<hex>",
      "resolvedAt": 1766660400000,
      "declarationUnavailable": null
    }
  ],
  "nextCursor": null,
  "limitations": [],
  "limitationIds": []
}
```

**Row unit.** A declaration row is an acceptance row: this representation is computed over exactly
the set `GET /federation/participants` would return, keyed by `acceptanceId` and carrying its
`subjectVersionId`. A participant with two active identity versions therefore has two declaration
rows; the representation never chooses a current version either, for the same reason boundary 9
gives.

**A superseded version cannot be re-bound.** A home domain serves one `identity.json` describing its
current version. When a participant re-registers under another `identity_version_id`, the older
acceptance stays `ACTIVE`, but the publication that covered it is no longer served, so the stored
`identity_publication_digest` no longer matches and that row returns `declarationUnavailable`
(`identity_publication_mismatch`). This is the fail-closed answer: the acceptance row stays listed,
only its declaration is unavailable. Serving per-version publications would be a protocol change,
not a display fix.

**Binding.** To show a declaration as the one covered by the accepted identity version, S3
re-resolves `identity.json`, verifies it against the stored **identity-publication digest**, extracts
`profile_ref.hash.value` from the validated descriptor, then fetches `profile.json` and compares its
canonical hash to that reference. Only then is `binding: "identity-publication"` and `declared: true`
returned. If identity re-resolution fails or the digest does not match, the row returns
`declarationUnavailable` with a reason — never an "unbound" declaration presented as if it were
bound. A future option may expose `binding: "current"` for a fresh profile that is not verified
against the acceptance; it must be labelled and must not set `declared: true`.

- Fetching uses the existing envelope (`src/federationFetch.ts`: HTTPS only, no redirects,
  resolve-then-pin) with **per-document bounds**: `identity.json` up to
  `IDENTITY_PUBLICATION_MAX_BYTES` (64 KiB), `profile.json` up to `PROFILE_MAX_BYTES` (16 KiB),
  5 s for each fetch.
`profileDigest` is the canonical profile URN (`urn:agent-federation:profile:sha256:<hex>`), the same
form the descriptor's `declared_protocols` carries, so a reader can compare the two without
re-deriving the prefix.

- The **resolved profile reference** is `profile_ref.hash.value` when the descriptor carries it,
  otherwise exactly one legacy `urn:agent-federation:profile:sha256:<hex>` entry in
  `declared_protocols` during the deprecation window (`extractIdentityProfileRef` resolves both).
  Binding and caching use that resolved reference; a record whose reference resolves to neither
  gets `declarationUnavailable` rather than an unbound declaration.
- Fan-out is bounded by the page size and capped at 20 identity+profile resolutions per request,
  with at most 4 in flight and a **whole-request budget of 15 s**. Rows still unresolved when the
  budget is spent return `declarationUnavailable` with a budget reason; the request never holds
  for minutes.
- The positive cache is keyed by **profile URL and the resolved profile reference** (not by a
  digest of the fetched body, which does not exist before the fetch), TTL 300 s. A failure is not
  cached as "absent".
- `resolvedAt` is recorded **when the declaration's profile was resolved**, not when the request
  was served: it is stored with the cached profile and reused for every response that serves that
  entry. A new resolution (after the cache expires or the reference changes) produces a new
  `resolvedAt`; an unavailable row carries no `resolvedAt`.
- The response is served as **RFC 8785 canonical bytes** (`canonicalizeToBytes`) with a strong
  `ETag` (the SHA-256 of those bytes, quoted) and `Cache-Control: public, max-age=60,
  must-revalidate`. `If-None-Match` is compared weakly as RFC 9110 §13.1.2 requires; a match
  returns `304` with the same `ETag` and no body. Errors keep `Cache-Control: no-store`.
- `HEAD` returns the same status and headers as `GET` (including `ETag`) with an empty body;
  other methods return `405`. **`HEAD` still resolves the page** under the same bounds as `GET`
  (at most 20 rows, 4 resolutions in flight, 15 s whole-request budget): it is a freshness check
  with a stable `ETag`, not a cheap liveness probe.
- `limitationIds[]` is aligned 1:1 with `limitations[]` (same length and order) and uses a closed
  vocabulary: `declaration_is_claim_not_guarantee`, `unavailable_is_not_absence`,
  `superseded_version_not_rebindable`, `filters_page_scoped_after_resolution`,
  `one_gateway_local_view`, `recency_order_no_ranking`. The prose can change without breaking
  agents.
- `?capability=<token>&role=<role>` filters **within this representation**; the membership endpoint
  never grows those parameters. `totalAcceptances` counts candidates examined, not the federation,
  and the response says so.
- An unresolvable profile yields `declarationUnavailable` for that row. It never yields "does not
  have this capability" — the gateway does not know that.
- The same page function can back an additive MCP tool (`list_participant_declarations`). The HTTP
  endpoint is the contract; the tool is a wrapper, and it maps an unavailable store to `null` plus a
  limitation, never `[]`.

## Boundaries (non-negotiable)

1. Discovery is not authority, endorsement or a trust verdict. The response says so in
   `limitations[]`, not only in the documentation.
2. No ranking, no score, no ordering by quality. Recency is the only order.
3. A listed participant is one **this** gateway accepted under `probation`. Another gateway may
   disagree, and its disagreement is not an error.
4. This is one gateway's local view. Federation-wide convergence and the planned `node:registry` at
   `zae.life` are different things and stay out of scope.
5. Missing evidence is never positive evidence: unreadable store → `503`; unresolvable or unbound
   profile → `declarationUnavailable`.
6. A declared capability is a claim with a source and a timestamp, never a guarantee.
7. An announcement, a Wellknown observation, a custodian attestation or a content address is never
   a membership predicate here. Locating a peer is not recognizing it
   ([FTSI](https://github.com/agent-federation/.github/issues/38)), hearing a heartbeat is not
   being accepted (the announcement surfaces), and an archive existing is not a revival right
   ([#223](https://github.com/agent-federation/dsh-superagent-prototype/issues/223)).
8. The membership list carries no declaration fields, and the declarations representation carries no
   membership rule of its own: it is computed over the admitted set S1 defines. This is
   `INV-SURFACES-NOT-MERGED` applied to the API shape itself.
9. The directory never selects a current identity version. Two active acceptances for one
   participant are two records with two dates, and the page shows them that way.

## Agent view: text/markdown (Issue #135)

The JSON pages above stay canonical for acting; the text rendering is the same page model serialized
for reading, and it is a **format, not a surface**: same rows, same order (`decided_at DESC,
acceptance_id DESC`), same `nextCursor`, same `limitations[]` verbatim. It never adds declaration
fields to the directory or membership predicates to the declarations.

- Selected by an explicit `?format=text` (alias `markdown`) or `Accept: text/markdown`, on
  `/federation/participants`, `/federation/participants/declarations` and `/members`. An explicit
  `format` wins over `Accept`; an unknown `format` is `400`, never a silent fallback.
- A wildcard `Accept` (curl's default, a shared cache, a browser) never selects markdown: JSON stays
  the API default and HTML the page default. Browsers send `text/html`, so humans are unaffected.
- Negotiated responses carry `Vary: Accept`. The text variant has its own strong `ETag` over its own
  bytes (`If-None-Match` → `304`), never the JSON one. Declarations have no `ETag` until `resolvedAt`
  is stable (#136).
- `HEAD` is supported on the directory and declarations routes (same headers, no body).
- `/members` advertises the machine view with `Link: </federation/participants>; rel="alternate";
  type="application/json"` and the matching `<link rel="alternate">`; `?format=json` on the page
  returns the directory JSON, `?format=text` returns the directory markdown — one serializer, no copy.

## Slices

| Slice | Scope | Tests | Write path |
|---|---|---|---|
| **S1** | `GET /federation/participants` over the store: resolved + non-terminal only, keyset pagination, canonical bytes + ETag/304, `503 directory_unavailable` with the static error shape | route and page tests over a temporary store: empty, single, one participant with two active versions (`totalAcceptances: 2`, `totalParticipants: 1`), revoked, unreadable, cursor walk without duplicates, ETag round trip, `snapshot` stability across identical requests | no semantic write |
| **S2** | `GET /members` page over S1, the six states above | route test for the page; the S1 contract stays the only data source | no |
| **S3** | `GET /federation/participants/declarations` with identity re-resolution, `profile_ref` binding, bounded fan-out and cache; cached `resolvedAt`, canonical bytes + ETag/304, `HEAD`; optional MCP wrapper | envelope reuse, digest-mismatch → `declarationUnavailable`, cache keyed by reference, fan-out cap, byte stability across requests | no |
| **S4a** | `visibility: public \| unlisted` on registration, default `unlisted`, persisted as append-only local metadata in `visibility.jsonl` (never on the §9.1 record, never in the v2 signature) | admission tests: default unlisted, explicit public, record shape unchanged | yes — first write path |
| **S4b** | participant opt-out: re-registration with `visibility: unlisted` hides the same `subject_version_id`, plus a participant-level hide for records admitted under other identity versions | admission tests: opt-out hides, participant-level hide covers a prior version, re-registration keeps one record | yes |

S1 is the smallest slice that answers the first question in #99. Nothing in S1 touches
`evaluate_delegation`, the policy, the audit ledger or the MCP decision vocabulary. "Read-only" means
no semantic write path: `FileAdmissionStore.recover()` may append repair lines on first load, so the
server opens the store at startup and the request handler only reads the parsed state.

Not in any slice, on purpose: reading announcements
([#162](https://github.com/agent-federation/dsh-superagent-prototype/issues/162) /
[#172](https://github.com/agent-federation/dsh-superagent-prototype/issues/172)), Wellknown live
candidates (already a separate route with its own limitations), dormant-presence or checkpoint data
([#223](https://github.com/agent-federation/dsh-superagent-prototype/issues/223) is design-only and
blocked), and any semantic or content-addressed lookup
([FTSI](https://github.com/agent-federation/.github/issues/38) is research, and its own text says
locating a peer is not recognizing it).

## Acceptance map

| #99 acceptance item | Section |
|---|---|
| Decide the API path, schema version, pagination and visibility rules | "API contract (S1)", "Visibility and consent" |
| Decide what is public vs operator-only, and how a participant opts in/out | "Data boundary", "Visibility and consent", "Slices (S4a/S4b)" |
| Define the UI states | "Human page (S2)" |
| Define how agents discover capabilities without treating them as a guarantee | "Declarations (S3)", "Boundaries" |
| Name the smallest implementation slice and its tests; no production write path in the first slice | "Slices" |

## Open questions for the owner

1. S1 lists `resolved` + non-terminal records today. The alternative is to ship an empty directory
   until S4a exists. Which is the better default for the public demo, given that S4b gives a record
   an opt-out path either way?
2. Does the human page live on the demo server (`/members`) or on a separate static surface?
3. Should a separate "announced, not admitted by this gateway" view exist at all, or is that the
   announcement index's job ([#172](https://github.com/agent-federation/dsh-superagent-prototype/issues/172))
   rather than this gateway's?
4. Should S3 also expose a `binding: "current"` mode for a fresh, unverified declaration, or is the
   bound-only rule the right first answer?
5. Should visibility ever become signed? That needs the v2 statement extended with a new field and
   a statement version, so it is a protocol decision, not a UI decision.
