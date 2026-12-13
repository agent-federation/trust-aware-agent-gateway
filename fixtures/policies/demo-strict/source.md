# demo.strict policy

The declared form of the gateway's frozen delegation policy.

`src/policy.ts` is the only implementation of the decision. This project exists
so that the declaration can be **checked against** that implementation: the
profile validator compares the required rules, the status vocabulary, the
dominance relation and the ceiling constraints, and fails the build on any
disagreement.

Why: the gateway's claim is "verify the input before you decide". Until this
project existed, the policy judging every delegation was the one artifact in the
pipeline nobody checked.
