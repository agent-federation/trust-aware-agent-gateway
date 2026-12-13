# Adversarial review (Issue #78)

An attempt to break the gateway's own guarantees **from the outside**, run after
the hackathon submission.

## How to read this

This document reports an **attempt**, not a vulnerability hunt. A guarantee that
held is a result; an attack that found nothing is not a failure. The worst outcome
of an exercise like this is a reported non-issue that wastes review attention, so
every entry below says exactly what was tried and what happened.

Two attack surfaces were used: the **unit** surface (calling the exported
function directly, which is what an attacker with the code in hand can do) and the
**deployed** surface (`https://gateway.zae.life`, what a remote attacker sees).

## What held

### The decision cannot be bought

| Attack | Result |
|---|---|
| empty check list | `needs_review` |
| only some required checks | `needs_review` |
| invalid status (`"OK"`, `undefined`, `null`) | `needs_review` |
| check names in the wrong case (`CONTRACT`) | `needs_review` |
| duplicate `contract`: a `failed` one hidden behind an `ok` one | `rejected` — the bad one is not shuffled away, and a violation still dominates |
| one check forged through `__proto__` | `needs_review` |
| `Object.prototype` polluted before the call | `needs_review` |
| **100** `discovery_observation` checks, no provenance | `needs_review` |
| optional discovery `ok` beside a `failed` required rule | `rejected` — optional evidence neither lifts nor blocks the truth of a violation |

The last two matter most: optional evidence is the most natural place to hide an
escalation, and stacking it a hundred times changes nothing.

### Unfair rejection is not reachable from outside

An unknown target produced `needs_review` with a `resolutionErrors` entry, not
`rejected`. An unknown policy profile likewise. A path-looking task ref
(`../../etc/passwd`) produced `needs_review`. The gateway does not turn "I could
not establish this" into an accusation.

### The trust configuration cannot be forged

The signed snapshot (`fixtures/trust-snapshot.json`, Issue #62) was attacked by:

- **adding an attacker key** — refused: the snapshot is re-validated whole and the
  signature no longer verifies;
- **replacing the signature** — refused: `the snapshot signature does not verify
  against the pinned authority`;
- **local revocation edit** (adding the evidence key to `revoked_key_ids`) —
  refused for the same reason. Revocation is inside the signed bytes, so an
  attacker cannot un-revoke a key any more easily than they can revoke one.

`POST /api/trust-snapshot` with junk returned `400 ERR_TRUST_SNAPSHOT_INVALID`
listing **eight** specific problems — a malformed snapshot is refused with
reasons, not with a generic failure.

### Input handling

| Attack | Result |
|---|---|
| 20 KB body | `413 request_too_large` (bound is 16384) |
| unknown field, 200-level nesting | `400 invalid_request`, naming the field |
| newline injection in `taskRef` | `needs_review`; the JSONL ledger stayed intact |
| path traversal in `taskRef` | `needs_review` |

After every one of these the production ledger chain verified: **0 breaks**.

### Concurrency

Twelve simultaneous `POST /api/evaluate` requests against a documented limit of
four: exactly **4 accepted, 8 `429`**. The limit is enforced precisely, and the
ledger chain verified afterwards (106 entries, 0 breaks, `chain VERIFIED`).

## What did NOT hold — and what it is worth

Calling `evaluatePolicy` directly with a hand-built ceiling object:

| Input | Behaviour |
|---|---|
| `ceiling: {}` | decision becomes **`undefined`** — not one of the three verdicts |
| `ceiling: { maxDecision: "accepted" }` | **`accepted`** even with one required check present |
| `ceiling: null` | **throws** `null is not an object` |

**Severity: not exploitable from outside.** Every call site in the orchestrator
constructs the ceiling with `maxDecision: "needs_review"` — the type
`VerdictCeiling` narrows the field to that single literal — and there is exactly
one call to `evaluatePolicy`. No HTTP route, MCP tool, registry file or environment
variable reaches this parameter.

**Why it is still worth fixing.** `evaluatePolicy` is **exported**, is imported
directly by tests, and its own doc comment says the ceiling "can only lower the
verdict, never raise it". That sentence is true only because of who happens to
call it today. The invariant is enforced by a type annotation at one call site
rather than by the function that owns it — a thin guarantee in the module the
whole product's honesty rests on.

Reported as its own issue rather than fixed here: the fix is small but it touches
the decision function, and the frozen-policy rule says that is a deliberate change
with its own review.

## What is genuinely unknown from here

Stated so nobody reads this list as coverage:

- **Whether the pinned upstream checkouts (Contract Builder, UIA) are correct.**
  They are dependencies at fixed SHAs. Everything above assumes they do what they
  say; a defect inside them is reported upstream.
- **Host and proxy security.** Docker, the network and Caddy are out of scope.
- **Cryptography.** Ed25519 and SHA-256 are used, not audited. What was attacked
  is how the gateway USES them.
- **Whether the guarantees hold under a compromised host.** An attacker with root
  on the machine can rewrite fixtures and keys; this exercise assumes they cannot.
- **Long-run behaviour.** Everything here was run against a live deployment for
  minutes, not weeks.
- **Denial of service by volume** beyond the documented bounds. The concurrency
  test confirms the limit works; it does not claim the service survives unlimited
  load.

## Method, so it can be repeated

Every probe above was run as a command against the deployed service or against
the exported function. Nothing here is a code-reading opinion: each row is an
input and an observed output, reproducible by running it again.

The unit probes are assembled inline rather than committed, because they need to
construct inputs that the type system forbids — which is also why the ceiling
finding cannot be reached through the product's own code paths.