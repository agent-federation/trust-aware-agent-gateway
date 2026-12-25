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

- `GET /federation/participants` — the machine surface (JSON, versioned, ETagged).
- `GET /members` — a human page over the same data.
- Capability and role display is a later slice, resolved from the participant's own `profile.json`
  on request and never copied into the store.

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

`discover_agents` already returns `local_acceptances` (latest N) inside a tool result. That is a
bounded snapshot inside an evaluation-adjacent tool, not a directory: it cannot be paged, it is
capped at 50, and it is not a page a human opens.

## Where this sits among the federation surfaces

Five different questions are answered by five different artifacts. This directory answers exactly
one of them, and the table is the reason the design does not grow a sixth.

| Question | Artifact | Signed or held by | In this design |
|---|---|---|---|
| Who is this identity version, and is it a continuation of another? | UIA-CORE-001 `ParticipantRecord` / `IdentityVersionDescriptor`, descriptor hash §7.1/§7.3 | the participant, in `identity.json` | pointers only: `subjectVersionId`, publication URL and digest |
| What does it declare it can do? | Participant Profile v0 ([.github#47](https://github.com/agent-federation/.github/issues/47)), attached by `profile_ref` | the participant, in `profile.json` | S3, resolved on demand and labelled `declared` |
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
3. **Declared is not guaranteed.** The profile is a claim with a source and a timestamp; S3 exposes
   it as a claim, with the digest it was resolved from.

UIA's own status is part of the boundary: `uia/STATUS.md` records the CORE-001 baseline as
`NOT_READY`, with CORE-002/CORE-003 absent. The directory therefore depends only on the modules
admission already uses and tests against — §3.1/§3.2 records, §7.1/§7.3 descriptor hash, §9.1
acceptance — and waits for no future module.

## Data boundary: what the store actually holds

| Stored | Derived | **Not stored** |
|---|---|---|
| acceptance record: `acceptance_id`, `subject_version_id`, `accepting_domain`, `context_scope`, `decision`, `policy_rule_ref`, `decided_by_principal`, `decided_at` | `home_domain` from the host of `identity_publication_url` | the profile content: declared role, interfaces, capabilities |
| lifecycle events: `ACTIVE`, `SUSPENDED`, `REINSTATED`, `REVOKED`, `EXPIRED` | `profile_url` = `https://<home_domain>/.well-known/agent-federation/profile.json` | participant display name or kind |
| projection: `identity_basis`, `identity_publication_url`, `identity_publication_digest`, `identity_resolved_at` | | credentials, keys, operator notes |

Two consequences decide the slices:

1. A directory over stored data can show **who**, **when**, **on which basis** and **where the
   declaration lives** — but not what the participant claims to do. Showing that needs a
   resolution of the publication (S3).
2. Only `identity_basis: resolved` records carry a domain and a publication. `self_asserted`
   records have neither: they were injected through the operator token, so they are never listed
   publicly.

## API contract (S1)

`GET /federation/participants`

| Parameter | Default | Meaning |
|---|---|---|
| `limit` | 20, max 200 | page size |
| `cursor` | none | opaque, base64url of `decided_at` + `acceptance_id` of the last row |
| `state` | `active` | `active` or `suspended`; `revoked` and `expired` are never listed |

Response `200`, `application/json`, with `ETag`:

```json
{
  "schemaVersion": "agent-federation/participant-directory/v0",
  "generatedAt": "2026-12-25T15:00:00.000Z",
  "acceptingDomain": "domain:demo.gateway",
  "total": 1,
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
  "limitations": ["..."]
}
```

- `participantId` is **derived** from the publication host under the binding rule, never read from
  a free-form field.
- `total` counts participants matching the filters, not raw records: a revoked record must not
  change a public count.
- Ordering is recency (`decided_at` descending). There is no other order, no score, no ranking.
- `ETag` is the SHA-256 over the RFC 8785 canonical body (`src/canonical.ts`); `If-None-Match`
  returns `304`. `Cache-Control: public, max-age=60, must-revalidate`.
- An unreadable store returns `503 {"error":{"code":"directory_unavailable"}}`. It is **never**
  rendered as an empty directory: missing evidence is not positive evidence, and that rule does not
  stop at the decision path.
- Pagination is keyset-based because the store is append-only. A new acceptance appears at the
  head; a page walk already in progress does not see it, and never sees a duplicate.

## Visibility and consent

Every registration today happens under `context_scope: probation`, and nobody was asked whether
they consent to being listed. S1 therefore lists only `identity_basis: resolved` records: a
participant that published its identity at its own domain has published it; relaying the pointer is
the smallest honest act.

- `self_asserted` records stay operator-only (`scripts/admission.ts list`).
- Revoking an acceptance removes the participant from the next page. There is no tombstone.
- Fine-grained opt-in and opt-out is S4: a `visibility` field (`public | unlisted`) on the
  registration request, defaulting to `unlisted`, with no retroactive exposure of records that were
  admitted before the field existed.
- Until S4 lands, every response carries the limitation that visibility is basis-derived, not
  consented, and the human page says the same in its footer.

## Human page (S2)

`GET /members` — a plain static page beside the existing demo page (`public/`, no build step) that
fetches S1. Each row: participant id, home domain, accepted date, identity basis, publication link,
and the words **declared by the participant, not verified by the gateway**.

| State | Trigger | What the page shows |
|---|---|---|
| empty | `total: 0` | "No participant has been admitted by this gateway yet." plus links to the join path and the admission contract |
| loading | request in flight | skeleton rows, no counts |
| stale resolution | `identityResolvedAt` older than 24 h | the row stays, with "identity publication last resolved at T" — resolution age, **not** a heartbeat |
| revoked | record disappears between refreshes | the row disappears; an open detail view says "no longer listed by this gateway" |
| unverified | `identityBasis: self_asserted` | never listed; the page explains that operator-injected records are not shown |
| error | `503` or network failure | "The directory is unavailable" — never "no participants" |

On the hosted demo the store may legitimately be empty, so **the empty state is the default state,
not an edge case**: it is the first thing a visitor after a redeploy will see.

## Capability and role (S3)

`GET /federation/participants?capability=<token>&role=<role>` resolves each candidate's
`profile.json` on demand with the existing fetch envelope (`src/federationFetch.ts`: HTTPS only, no
redirects, resolve-then-pin, 5 s budget, 16 KiB cap).

- Fan-out is bounded by the page size and capped at 20 resolutions per request.
- Positive cache 300 s keyed by profile URL and digest; a failure is not cached as "absent".
- Each row carries `declared: true`, `profileDigest`, `resolvedAt` and the token that matched.
- An unresolvable profile yields `declarationUnavailable` for that row. It never yields "does not
  have this capability" — the gateway does not know that.
- Filtering happens after resolution, so `total` counts candidates examined, not the federation,
  and the response says so.
- The same page function can back an additive MCP tool (`list_federation_participants`). The HTTP
  endpoint is the contract; the tool is a wrapper over it.

## Boundaries (non-negotiable)

1. Discovery is not authority, endorsement or a trust verdict. The response says so in
   `limitations[]`, not only in the documentation.
2. No ranking, no score, no ordering by quality. Recency is the only order.
3. A listed participant is one **this** gateway accepted under `probation`. Another gateway may
   disagree, and its disagreement is not an error.
4. This is one gateway's local view. Federation-wide convergence and the planned `node:registry` at
   `zae.life` are different things and stay out of scope.
5. Missing evidence is never positive evidence: unreadable store → `503`; unresolvable profile →
   `declarationUnavailable`.
6. A declared capability is a claim with a source and a timestamp, never a guarantee.
7. An announcement, a Wellknown observation, a custodian attestation or a content address is never
   a membership predicate here. Locating a peer is not recognizing it
   ([FTSI](https://github.com/agent-federation/.github/issues/38)), hearing a heartbeat is not
   being accepted (the announcement surfaces), and an archive existing is not a revival right
   ([#223](https://github.com/agent-federation/dsh-superagent-prototype/issues/223)).

## Slices

| Slice | Scope | Tests | Write path |
|---|---|---|---|
| **S1** | `GET /federation/participants` over the store: resolved + active only, keyset pagination, ETag/304, `503 directory_unavailable` | route and page tests over a temporary store: empty, single, revoked, suspended, unreadable, cursor walk without duplicates, ETag round trip | no |
| **S2** | `GET /members` page over S1, the six states above | route test for the page, plus the S1 contract remains the only data source | no |
| **S3** | `?capability=` / `?role=` with on-demand profile resolution, bounded and cached; optional MCP tool | fetch-envelope reuse, cache bounds, `declarationUnavailable`, fan-out cap | no |
| **S4** | `visibility: public \| unlisted` on registration, default `unlisted`; the directory filters on it | admission tests: default unlisted, explicit public, records admitted before the field unchanged | yes — the first write path |

S1 is the smallest slice that answers the first question in #99. Nothing in S1 touches
`evaluate_delegation`, the policy, the audit ledger or the MCP decision vocabulary.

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
| Decide what is public vs operator-only, and how a participant opts in/out | "Data boundary", "Visibility and consent" |
| Define the UI states | "Human page (S2)" |
| Define how agents discover capabilities without treating them as a guarantee | "Capability and role (S3)", "Boundaries" |
| Name the smallest implementation slice and its tests; no production write path in the first slice | "Slices" |

## Open questions for the owner

1. S1 lists `resolved` + `active` today. The alternative is to ship an empty directory until S4
   makes listing explicit. Which is the better default for the public demo?
2. Does the human page live on the demo server (`/members`) or on a separate static surface?
3. Should `suspended` participants appear in the public API at all, or only in a count?
4. Should a separate "announced, not admitted by this gateway" view exist at all, or is that the
   announcement index's job ([#172](https://github.com/agent-federation/dsh-superagent-prototype/issues/172))
   rather than this gateway's?
