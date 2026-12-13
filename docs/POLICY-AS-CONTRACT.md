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

## Strictness (audit round 1 on PR #61)

The first version of this check could be satisfied by a document that did not
describe the enforced policy. Four ways, all reproduced before fixing:

| Hole | Why it passed |
|---|---|
| **string-joined set comparison** | `sorted(a).join(",") !== sorted(b).join(",")` loses element boundaries, so one rule named `contract,identity,provenance` compared equal to three real rules |
| **`ceiling.allowed` read but not compared** | the field was parsed and digested, but a declaration saying `allowed: false` verified against a gateway that applies ceilings |
| **duplicate profile IDs allowed** | `find(...)` took the first match, so a second declaration of the same profile was never examined — by the parser or by the CB validator, which only looked at `policies[0]` |
| **parser was not fail-closed** | unknown and repeated keys were collected into `scalars` and ignored, so a misspelt field still produced `verified` |

What the code does now:

- sets are compared element by element (`sameSet`), and identifiers are checked
  against `^[A-Za-z0-9_.:-]+$` so a separator cannot appear inside one;
- `EnforcedPolicy` carries `ceiling`, and all three ceiling fields are compared;
- a profile ID declared twice is an error, in the gateway **and** in the CB
  validator (which now checks every profile, not just the first);
- the parser rejects unknown keys, repeated keys and non-identifier values, and
  reports them all at once. A rejected document is `unreadable` — an outcome that
  caps the verdict — never a crash and never a silent default.

**Round 2** found the same class of hole one level down: the nested `ceiling` and
`dominance` blocks had their own lax branch that `continue`d on anything
key-shaped. `may_rejct: true` vanished, and `may_raise: 'false'` was coerced to
`false` because any non-`"true"` string was read as false. Nested blocks are now
held to the same standard as the top level:

- only known keys (`allowed`, `may_raise`, `may_reject` / `violated`,
  `unestablishable`, `satisfied`), everything else is reported;
- no repeated keys, at any depth;
- booleans must be exactly `true` or `false` — a quoted or YAML-ish value is
  rejected rather than coerced, because a coerced value is a value nobody wrote;
- `dominance.unestablishable` must be a list, not a scalar.

**Round 3** found the same defect a third time — this time in the line classifier:
a line its regexes did not match was `continue`d, so `future2: yes` or a bare
sentence vanished.

Three rounds of the same bug made the pattern undeniable: the parser's grammar
was scattered across `continue` branches, and every branch could forget. The
parser was rewritten around a single `classifyLine` that returns one of a fixed
set of shapes — noise, boundary, scalar, block, item, **unrecognised** — and an
`unrecognised` line inside a policy entry is a problem by construction. There is
no branch left that can skip, because there is no branch.

**Round 4** was not a parser bug but a DISAGREEMENT between the two validators:
the schema declared `uniqueItems: true` for all four lists, the runtime parser
pushed without checking, and `sameSet` compared through a `Set` — which collapsed
the duplicate. A document the build rejects could therefore be `verified` at
runtime.

Walking the schema constraint by constraint afterwards found two more
disagreements:

- `dominance.violated: ""` — the schema reads an empty string (`minLength: 1`,
  invalid); a reader that does not unquote saw the two-character literal `""` and
  accepted it. Values are now unquoted, so both validators read the same bytes.
  Booleans are exempt: `'false'` is the STRING "false" to YAML, not the boolean.
- dead checks: two guards written here (an empty list item, an empty dominance
  value) turned out to be unreachable, because the identifier fence and the
  grammar already reject those inputs. They were removed with a note. A guard
  that cannot fire reads as coverage and is worse than none.

The lesson for the whole module: **two validators that disagree about what a
valid document is are worse than one.** Any schema change has to be mirrored here
deliberately — and a test asserts the parity for the constraints that exist today.

The lesson: fixing "unknown keys are ignored" at one level does not fix it at the
next one. A parser whose strictness is per-branch will have a branch that forgot;
the only durable fix is a grammar with no soft path at all.

The two validators still do different jobs, and the strictness above is applied
on both sides where each can see the problem: CB catches internal incoherence in
every profile; the gateway catches disagreement with the code.

## The parser is Contract Builder's parser (Issue #63)

Four audit rounds on #61 found six defects in the hand-written YAML-subset parser
in this module. Every one was a disagreement with the CB schema about what a
valid document is, and every one was fixed by adding a check next to the others —
which is the wrong remedy for a class.

The gateways now parse the document with **`yaml` 2.x, the same library the pinned
Contract Builder uses**, and validate it against **the schema file in the CB
profile's own directory** (`fixtures/policies/demo-strict/profile/schemas/`). A
disagreement between the two validators is no longer something to catch; it is
something that cannot happen.

A small translator (`src/jsonSchema.ts`, 184 lines) turns the schema into a zod
schema at load time. It supports exactly the keywords this schema uses, and a
keyword it does not know is a **hard error at load** — the same rule the schema
applies to unknown fields. A general JSON-Schema library was rejected on purpose:
it would be another interpretation of the schema, and reducing interpretations is
the whole point.

YAML features that are refused: aliases (`maxAliasCount: 0`), repeated keys
(`uniqueKeys`), and multi-document streams.

**The four rounds' regression tests did not change.** That is the evidence that
the rewrite preserved behaviour — not a new set of assertions written to match the
new implementation.

## Known limitations

- The document is now read by the same tools as the build, so the two validators
  agree by construction. The remaining asymmetry is modest: the gateway reads the
  schema with a translator that supports only the keywords in use, and refuses
  anything else at load. Adding a keyword to the schema without teaching the
  translator will fail loudly — deliberately.
- The cross-check compares the declaration to code constants; it cannot detect a
  change in the *behaviour* of `evaluatePolicy` that leaves every constant
  identical. Catching that needs the decision function's own tests, which exist.
- Two profiles are declared because two are registered. A third profile added
  without a declaration will fail the check — correctly, and loudly.
