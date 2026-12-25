# Live Wellknown candidates, and MCP over HTTP

Two demo-surface features. Neither is on the evaluation path: `evaluate_delegation`
reads its evidence from pinned adapters and fixtures, and nothing here can change a
decision.

## The core demo stays network-free

The three delegation scenarios run on the fixture bundle. That is deliberate: a
judge on bad wifi must see exactly the decisions a judge on good wifi sees.
Nothing in this document changes that — live discovery is a **separate route behind
a separate switch**, and the scenarios do not read it.

## Live candidates

`GET /api/live-candidates?q=<query>&limit=<n>` returns ranked, evidence-labelled
candidates from the **public Wellknown index** (`https://wellknown.network`).

| Field | Meaning |
|---|---|
| `declared` | what the publisher says about the agent: protocols, categories, publisher |
| `observed` | what the index actually saw: `status` (`live`/…), `reason` |
| `limitations` | what the list does **not** mean, shipped with the data |
| `outcome` | `candidates` \| `unavailable` \| `error` \| `disabled` |

**Ranking is not trust.** The index orders by relevance and observed liveness; it
does not vouch for anyone. `observed.status: live` means the index last saw the
agent respond, not that it will respond now. Discovery never selects a target:
`evaluate_delegation` takes an explicit `targetRef` and does not read this list.

A network failure is a **state**, not an error and never a finding about an agent:
the route answers `unavailable` with the reason, there is no cache and no invented
data.

### Enabling it

Off by default. Two switches, on purpose:

```sh
GATEWAY_WELLKNOWN_LIVE=1        # serves /api/live-candidates
GATEWAY_WELLKNOWN_LIVE_ACK=1    # required by the hosted demo's startup check
```

The second exists so "the core demo is network-free" stays a decision someone
made. Before this feature the demo **refused to start** with the live flag set;
now enabling it next to deterministic scenarios is a deliberate act rather than a
config default. `GATEWAY_WELLKNOWN_LIVE=1` alone still refuses to start in the
hosted demo, with a message naming the acknowledgement.

## MCP over streamable HTTP

`POST /mcp` exposes the same two tools the stdio server does —
`evaluate_delegation` and `discover_agents` — to any MCP client:

```sh
npx @modelcontextprotocol/inspector --url https://gateway.zae.life/mcp
```

- **Stateless.** No session id, so nothing accumulates per client and a hosting
  slot cannot be exhausted by opening sessions. Each request gets its own server
  instance.
- **JSON responses**, not SSE: a stateless server whose tools answer in one shot
  gains nothing from holding a stream open behind a reverse proxy.
- **`GET`/`DELETE` are refused** with 405 — they belong to a stateful session,
  and there is none here.
- Same tools, same decisions, same evidence as the page. The endpoint does not
  certify anyone; it returns a decision and the checks behind it.

## What is deliberately absent

This section scopes the **live Wellknown feature**: no agent registry of our own, no
ranking beyond what the public index provides, no caching of the index, no "trusted
agents" list. A green dot next to a name is the easiest thing in this project to
misread, so the payload carries its own limitations and the page renders them next to
the data rather than in a README nobody opens.

A separate local participant directory (the gateway's own acceptances, with a bounded
300 s cache for on-demand declarations) is designed in
[MEMBER-DISCOVERY.md](MEMBER-DISCOVERY.md). It is not a federation registry and it
does not read the Wellknown index.
