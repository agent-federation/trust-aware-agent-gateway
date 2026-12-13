# Policy as contract (Issue #26)

The gateway's claim is *verify the input before you decide*. Until Issue #26 that
stopped at its own rulebook: `demo.strict` judged every delegation and nothing
judged `demo.strict`.

Now the policy is also a **declared document** (`fixtures/policies/demo-strict/`)
inside a Contract Builder project, and the gateway refuses to apply a policy whose
declaration disagrees with what `src/policy.ts` actually does.

## Two halves, and why they are separate

| Where | What it can see | What it checks |
|---|---|---|
| Contract Builder (`fixtures/policies/demo-strict/profile/validator.ts`) | the document only | the document is well-formed and **internally coherent** |
| Gateway (`src/policyContract.ts`) | the document **and** the code | the document describes **what is enforced** |

The split is forced, not chosen: the CB engine gives a profile a view and source
text, with no channel for code constants. A validator that "knew" the expected
values would have to read them from the document itself — the declaration would
agree with itself and prove nothing. That is the trap this issue's own warning
names (*"without redefining CB semantics"*).

So each half is honest about what it can see, and the gateway combines them.

## What the CB half checks

- **dominance is total over the declared vocabulary** — a policy that names a
  status and does not classify it has no answer for evidence of that status;
- **the three dominance classes are disjoint** — a status that is both `failed`
  and unestablishable makes the order ambiguous, and ambiguity is how a policy
  starts answering differently on two runs;
- **required and optional evidence are disjoint** — optional evidence "never
  affects the decision", so it cannot also be required;
- **a ceiling may only lower** — `may_raise` and `may_reject` must both be false.

## What the gateway half checks

Profile, revision, required rules, status vocabulary, dominance relation, and the
optional-evidence set are compared, field by field, against the code's own
constants (`REQUIRED_CHECKS`, `POLICY_REVISION`, `EVIDENCE_STATUSES`, and the
unestablishable predicate the decision function itself uses).

`not_requested` is in the unestablishable set for a specific reason worth
recording: `src/policy.ts` handles it in its own branch that also marks the rule
unestablishable, because a required check that was never requested must not read
as satisfied. `isUnestablishableStatus` covers only the four statuses UIA can
return, so the declaration names that fifth clause explicitly.

## What a disagreement does

It lowers the verdict to `needs_review` through the policy's **ceiling** channel —
and never to `rejected`.

Two details that are easy to get wrong, both found by testing:

- **not a pushed check.** The decision function ignores a duplicate required check
  by design (two answers to one question). A `provenance` check pushed after the
  pipeline would be dropped silently; the first version of this feature did
  exactly that and still returned `accepted`. The ceiling is the existing channel
  for "something outside the evidence lowers the verdict", and it is what a broken
  declaration is.
- **never `rejected`.** A broken declaration is the gateway's own problem, not a
  finding about the target. This is the same rule as #45's ceiling and #57's
  verdict failures: inability to establish is not evidence against the target.

## In the decision

```json
"policyContract": {
  "status": "verified",
  "digest": "sha256:7745c586…",
  "revision": "v0.1"
}
```

`status` is one of `verified`, `mismatched` (with `differences`) or `unreadable`
(with the reason). Digests and outcome are both bound into `decisionId`: a
decision names the policy text it was computed under, and "verified against this
text" is a different state of knowledge than "disagreed with it".

## What this is not

- **Not a second implementation.** The decision stays in `src/policy.ts`. Trying
  to express the algorithm in a validator would create two implementations and no
  guarantee they agree.
- **Not a change to `demo.strict`.** The policy is still frozen v0.1; this makes
  it auditable, not different. Every demo scenario is byte-identical with and
  without the feature.
- **Not auto-fix, not a policy editor, not a new tool.** It rides on
  `evaluate_delegation`.

## Known limitations

- The policy document parser is deliberately small and hand-rolled for a
  fixed-shape file: the CB build does the real validation, this reads the fields
  the cross-check needs, and anything it does not understand is an error rather
  than a default.
- The cross-check compares the declaration to code constants; it cannot detect a
  change in the *behaviour* of `evaluatePolicy` that leaves every constant
  identical. Catching that needs the decision function's own tests, which exist.
- Two profiles are declared because two are registered. A third profile added
  without a declaration will fail the check — correctly, and loudly.
