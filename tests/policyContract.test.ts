// Policy-as-contract (Issue #26): the gateway checks its own policy.
//
// The invariant these tests protect is the one the feature exists for: a policy
// DECLARATION that disagrees with the policy ENFORCEMENT must be caught, and
// catching it must never turn into a finding about the target.
//
// Two halves, tested separately because they can only see different things:
//   - the CB side validates the document's internal coherence (integration);
//   - this module cross-checks the document against the code (pure).
// A test that ran only the CB build would pass on a declaration that is
// internally perfect and factually wrong.

import { afterEach, describe, expect, test } from "bun:test";
import { readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { defaultCbRepoRoot } from "../src/adapters/cbAdapter.js";
import { defaultUiaRoot } from "../src/adapters/uiaAdapter.js";
import { evaluateDelegation } from "../src/orchestrator.js";
import { POLICY_PROFILE, POLICY_REVISION, REQUIRED_CHECKS } from "../src/policy.js";
import {
  checkPolicyContract,
  compareDeclaredToEnforced,
  declaredPolicyDigest,
  type EnforcedPolicy,
  POLICY_DOCUMENT,
  POLICY_DOCUMENT_SCHEMA_PATH,
  POLICY_FIXTURE,
  POLICY_SCHEMA_PATH,
  type PolicyDocumentSource,
  parseDeclaredPolicySource,
} from "../src/policyContract.js";
import { EVIDENCE_STATUSES, isUnestablishableStatus } from "../src/types.js";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const CB_ROOT = process.env.GATEWAY_CB_ROOT ?? defaultCbRepoRoot(REPO_ROOT);
const UIA_ROOT = process.env.GATEWAY_UIA_ROOT ?? defaultUiaRoot(REPO_ROOT);
const INTEGRATION = CB_ROOT !== null && UIA_ROOT !== null;
const integrationTest = INTEGRATION ? test : test.skip;

const POLICY_PATH = path.join(REPO_ROOT, POLICY_FIXTURE, POLICY_DOCUMENT);
const declaredText = (): string => readFileSync(POLICY_PATH, "utf8");

/**
 * The REAL schema files, read once.
 *
 * The tests deliberately do not stub the schema: Issue #63 exists so the gateway
 * validates against the same file Contract Builder does, and a test that supplied
 * its own schema would prove nothing about that.
 */
const SCHEMAS = [
  readFileSync(path.join(REPO_ROOT, POLICY_DOCUMENT_SCHEMA_PATH), "utf8"),
  readFileSync(path.join(REPO_ROOT, POLICY_SCHEMA_PATH), "utf8"),
];
const sourceWith = (document: string): PolicyDocumentSource => ({ document, schemas: SCHEMAS });

/**
 * Parses a document text, exactly as the four audit rounds' tests did.
 *
 * Kept as a thin wrapper so the regression tests written for #61 did NOT have to
 * change when the parser was replaced — the evidence that the rewrite preserved
 * behaviour is that those tests still pass unmodified, not that they were
 * rewritten to match the new implementation.
 */
const parseDeclaredPolicy = (text: string, profile?: string) =>
  parseDeclaredPolicySource(sourceWith(text), profile);

const temporaryPaths: string[] = [];
afterEach(() => {
  while (temporaryPaths.length > 0) {
    const target = temporaryPaths.pop();
    // Only ever a file this test created; the real policy document is restored
    // in `finally` by the test that edits it.
    if (target !== undefined) rmSync(target, { force: true });
  }
});

/** The policy the code actually enforces, built from the code's own constants. */
function enforcedPolicy(overrides: Partial<EnforcedPolicy> = {}): EnforcedPolicy {
  return {
    profile: POLICY_PROFILE,
    revision: POLICY_REVISION,
    requiredRules: REQUIRED_CHECKS,
    statusVocabulary: EVIDENCE_STATUSES,
    dominance: {
      violated: "failed",
      unestablishable: EVIDENCE_STATUSES.filter(
        (status) => status !== "ok" && status !== "failed" && isUnestablishableStatus(status),
      ).concat("not_requested"),
      satisfied: "ok",
    },
    optionalEvidence: ["discovery_observation"],
    ceiling: { allowed: true, mayRaise: false, mayReject: false },
    ...overrides,
  };
}

function request() {
  return {
    taskRef: "task:demo.analysis",
    targetRef: "target:demo.analysis-agent",
    invocations: [
      { id: "INVOKE-001", payload_kind: "dataset-ref", relations: { target_task: "TASK-ANALYSIS" } },
    ],
    policyProfile: "demo.strict",
  };
}

function config() {
  return {
    now: 1_700_000_000_000,
    ...(CB_ROOT === null ? {} : { cbRepoRoot: CB_ROOT }),
    ...(UIA_ROOT === null ? {} : { uiaRoot: UIA_ROOT }),
  };
}

// ---- the declaration matches the enforcement -----------------------------

describe("#26: the checked-in policy describes what the gateway enforces", () => {
  test("it parses into the declared shape", () => {
    const declared = parseDeclaredPolicy(declaredText());
    expect(declared.profile).toBe(POLICY_PROFILE);
    expect(declared.revision).toBe(POLICY_REVISION);
    expect([...declared.requiredRules].sort()).toEqual([...REQUIRED_CHECKS].sort());
    // The dominance relation must cover the whole status vocabulary: a status
    // the policy names but does not classify is evidence with no answer.
    const covered = new Set([
      declared.dominance.violated,
      declared.dominance.satisfied,
      ...declared.dominance.unestablishable,
    ]);
    for (const status of declared.statusVocabulary) {
      expect(covered.has(status), status).toBe(true);
    }
  });

  test("the cross-check verifies it against the code", () => {
    const outcome = checkPolicyContract(REPO_ROOT, enforcedPolicy());
    expect(outcome.kind).toBe("verified");
    if (outcome.kind === "verified") {
      expect(outcome.digest).toMatch(/^sha256:[0-9a-f]{64}$/);
      expect(outcome.revision).toBe(POLICY_REVISION);
    }
  });

  test("BOTH registered profiles are declared and verified", () => {
    // A document declaring only `demo.strict` would leave every
    // `demo.strict.local_acceptance` evaluation unverified — and, because the
    // cross-check fail-closes, cap all of them at needs_review. That is exactly
    // what four existing tests caught when this was first written.
    for (const profile of ["demo.strict", "demo.strict.local_acceptance"]) {
      const declared = parseDeclaredPolicy(declaredText(), profile);
      expect(declared.profile, profile).toBe(profile);
      const outcome = checkPolicyContract(REPO_ROOT, enforcedPolicy({ profile }));
      expect(outcome.kind, profile).toBe("verified");
    }
  });

  test("asking for a profile the document omits is an error, not a fallback", () => {
    // Falling back to the first entry would silently verify the WRONG policy.
    expect(() => parseDeclaredPolicy(declaredText(), "demo.strict.nonexistent")).toThrow(
      /does not declare profile/,
    );
  });

  test("the digest is stable across reads", () => {
    const first = parseDeclaredPolicy(declaredText());
    const second = parseDeclaredPolicy(declaredText());
    expect(declaredPolicyDigest(first)).toBe(declaredPolicyDigest(second));
  });
});

// ---- drift between declaration and code is CAUGHT ------------------------

describe("#26: a declaration that drifts from the code is refused", () => {
  test("an extra required rule in the CODE is caught", () => {
    // The direction that will actually happen: someone adds a rule to the
    // decision function and forgets the policy document.
    const outcome = checkPolicyContract(
      REPO_ROOT,
      enforcedPolicy({ requiredRules: [...REQUIRED_CHECKS, "cost"] }),
    );
    expect(outcome.kind).toBe("mismatched");
    if (outcome.kind === "mismatched") {
      expect(outcome.differences.join(" ")).toContain("required_rules");
      expect(outcome.differences.join(" ")).toContain("cost");
    }
  });

  test("a removed required rule is caught", () => {
    const outcome = checkPolicyContract(REPO_ROOT, enforcedPolicy({ requiredRules: ["contract"] }));
    expect(outcome.kind).toBe("mismatched");
  });

  test("a revision bump in the code is caught", () => {
    const outcome = checkPolicyContract(REPO_ROOT, enforcedPolicy({ revision: "v9.9" }));
    expect(outcome.kind).toBe("mismatched");
    if (outcome.kind === "mismatched") {
      expect(outcome.differences.join(" ")).toContain("revision");
    }
  });

  test("a changed dominance relation is caught", () => {
    const enforced = enforcedPolicy();
    const outcome = checkPolicyContract(
      REPO_ROOT,
      enforcedPolicy({ dominance: { ...enforced.dominance, violated: "error" } }),
    );
    expect(outcome.kind).toBe("mismatched");
    if (outcome.kind === "mismatched") {
      expect(outcome.differences.join(" ")).toContain("dominance.violated");
    }
  });

  test("a changed status vocabulary is caught", () => {
    const outcome = checkPolicyContract(REPO_ROOT, enforcedPolicy({ statusVocabulary: ["ok", "failed"] }));
    expect(outcome.kind).toBe("mismatched");
  });

  test("a changed optional-evidence set is caught", () => {
    const outcome = checkPolicyContract(REPO_ROOT, enforcedPolicy({ optionalEvidence: [] }));
    expect(outcome.kind).toBe("mismatched");
    if (outcome.kind === "mismatched") {
      expect(outcome.differences.join(" ")).toContain("optional_evidence");
    }
  });

  test("a declaration that lets a ceiling reject is refused", () => {
    // Not a drift from this code — a policy the gateway refuses to implement.
    const text = declaredText().replace("      may_reject: false", "      may_reject: true");
    const declared = parseDeclaredPolicy(text);
    const differences = compareDeclaredToEnforced(declared, enforcedPolicy());
    expect(differences.join(" ")).toContain("ceiling");
  });

  test("an unreadable declaration is reported, not thrown", () => {
    const outcome = checkPolicyContract(REPO_ROOT, enforcedPolicy(), {
      read: () => {
        throw new Error("simulated read failure");
      },
    });
    expect(outcome.kind).toBe("unreadable");
  });

  test("a document with a missing section is unreadable, never defaulted", () => {
    // A parser that skipped an unfamiliar field would let a declaration pass by
    // being incomplete. Missing is an error.
    const text = declaredText().replace(/^ {4}required_rules:\n(?: {6}- \w+\n)+/m, "");
    expect(() => parseDeclaredPolicy(text)).toThrow(/required_rules/);
  });
});

// ---- the decision says which policy it was computed under ----------------

describe("#26: the decision binds the policy it was computed under", () => {
  integrationTest(
    "a verified policy is reported and changes nothing else",
    async () => {
      const result = await evaluateDelegation(request(), config());
      expect(result.decision).toBe("accepted");
      expect(result.policyContract?.status).toBe("verified");
      expect(result.policyContract?.revision).toBe(POLICY_REVISION);
      expect(result.policyContract?.digest).toMatch(/^sha256:/);
    },
    120_000,
  );

  integrationTest(
    "the policy digest is part of the decision id",
    async () => {
      // The audit lesson applied: a test that only asserts "the id did not
      // change" passes with the feature REMOVED — it was in this file in the
      // first draft. This one must fail without the digest, so it asserts the
      // id moves when the declared policy moves.
      const original = declaredText();
      try {
        const before = await evaluateDelegation(request(), config());
        expect(before.policyContract?.status).toBe("verified");

        // A comment is not part of the canonical declaration: the id binds the
        // POLICY, not the file bytes.
        writeFileSync(POLICY_PATH, `${original}\n# a comment added by a test\n`);
        const commented = await evaluateDelegation(request(), config());
        expect(commented.decisionId).toBe(before.decisionId);

        // A declared field that disagrees with the code changes BOTH the digest
        // and the cross-check outcome, so the id must move.
        writeFileSync(POLICY_PATH, original.replace("    revision: v0.1", "    revision: v0.1-alt"));
        const drifted = await evaluateDelegation(request(), config());
        expect(drifted.policyContract?.status).toBe("mismatched");
        expect(drifted.decisionId).not.toBe(before.decisionId);

        // Restoring the document restores the id: the binding is deterministic.
        writeFileSync(POLICY_PATH, original);
        const restored = await evaluateDelegation(request(), config());
        expect(restored.decisionId).toBe(before.decisionId);
      } finally {
        writeFileSync(POLICY_PATH, original);
      }
    },
    120_000,
  );

  integrationTest(
    "a declaration that disagrees with the code caps the verdict, never rejects",
    async () => {
      const original = declaredText();
      try {
        // Break the declaration: claim a rule nobody enforces. The CB build fails
        // (internally fine, factually wrong is caught by the cross-check).
        writeFileSync(
          POLICY_PATH,
          original.replace("      - provenance\n", "      - provenance\n      - cost\n"),
        );
        const result = await evaluateDelegation(request(), config());

        expect(result.decision).toBe("needs_review");
        // Never `rejected`: a broken declaration is the gateway's own problem.
        expect(result.decision).not.toBe("rejected");
        expect(result.policyContract?.status).toBe("mismatched");
        expect(result.policyContract?.differences?.join(" ")).toContain("required_rules");
        // The cap arrives through the policy's CEILING channel, not as a pushed
        // `provenance` check: the policy ignores a duplicate required check by
        // design, so a pushed one would be dropped silently.
        expect(result.reasons.join(" ")).toContain("does not describe its enforced policy");
        expect(result.limitations.join(" ")).toContain("could reach was needs_review");
      } finally {
        writeFileSync(POLICY_PATH, original);
      }
    },
    120_000,
  );

  integrationTest("the real policy document is untouched by these tests", async () => {
    // The same rule the assessor-registry test had to learn: a test may not own
    // a file the product depends on.
    const declared = parseDeclaredPolicy(declaredText());
    expect(declared.revision).toBe(POLICY_REVISION);
    expect([...declared.requiredRules].sort()).toEqual([...REQUIRED_CHECKS].sort());
  });
});

// ---- the digest, isolated from the ceiling ------------------------------

describe("#26: the policy digest binds the decision independently of the outcome", () => {
  integrationTest(
    "reordering ONLY the required rules changes the decision id",
    async () => {
      // End-to-end isolation of the DIGEST inside `decisionId`:
      //  - the cross-check sorts before comparing, so the outcome stays `verified`;
      //  - the ceiling therefore does not change;
      //  - no reason or limitation changes;
      // so the ONLY thing that can move the id is the declaration digest.
      // With the digest removed from the id material, this test fails.
      const original = declaredText();
      try {
        const before = await evaluateDelegation(request(), config());
        expect(before.policyContract?.status).toBe("verified");

        writeFileSync(
          POLICY_PATH,
          original.replace(
            "      - contract\n      - identity\n      - provenance",
            "      - identity\n      - contract\n      - provenance",
          ),
        );
        const reordered = await evaluateDelegation(request(), config());

        // Same policy, same check outcome, same decision — different document.
        expect(reordered.policyContract?.status).toBe("verified");
        expect(reordered.decision).toBe(before.decision);
        expect(reordered.checks).toEqual(before.checks);
        expect(reordered.policyContract?.digest).not.toBe(before.policyContract?.digest);
        // The id follows the document it was computed under.
        expect(reordered.decisionId).not.toBe(before.decisionId);
      } finally {
        writeFileSync(POLICY_PATH, original);
      }
    },
    120_000,
  );

  test("two declarations that BOTH verify still produce different identities", () => {
    // The first version of this test compared a verified decision against a
    // MISMATCHED one and asserted the ids differ. That passes with the digest
    // removed, because the mismatched case also changes the ceiling, the reason
    // and the limitation — the digest was never what made them differ. Isolating
    // it needs two documents that the cross-check judges identically, so only
    // the declaration itself can move the identity.
    const text = readFileSync(path.join(REPO_ROOT, POLICY_FIXTURE, POLICY_DOCUMENT), "utf8");
    const declared = parseDeclaredPolicy(text);
    const reordered = parseDeclaredPolicy(
      text.replace(
        "      - contract\n      - identity\n      - provenance",
        "      - identity\n      - contract\n      - provenance",
      ),
    );

    // Both describe the same policy: the cross-check sorts before comparing.
    expect(compareDeclaredToEnforced(reordered, enforcedPolicy())).toEqual([]);
    expect(compareDeclaredToEnforced(declared, enforcedPolicy())).toEqual([]);

    // ...and the digest still distinguishes the documents, because it covers the
    // declaration as written. This is the binding the ceiling cannot provide.
    expect(declaredPolicyDigest(reordered)).not.toBe(declaredPolicyDigest(declared));
  });

  test("the digest ignores formatting that carries no meaning", () => {
    const text = readFileSync(path.join(REPO_ROOT, POLICY_FIXTURE, POLICY_DOCUMENT), "utf8");
    const withComments = text.replace("policies:", "# a leading comment\n# another one\n\npolicies:");
    expect(declaredPolicyDigest(parseDeclaredPolicy(withComments))).toBe(
      declaredPolicyDigest(parseDeclaredPolicy(text)),
    );
  });
});

// ---- audit round 1 on #61: the cross-check must not be collapsible ------

describe("#26 audit: declarations that would have passed for the wrong reason", () => {
  const declared = (overrides: Record<string, unknown> = {}) => ({
    profile: "demo.strict",
    revision: POLICY_REVISION,
    requiredRules: [...REQUIRED_CHECKS],
    statusVocabulary: [...EVIDENCE_STATUSES],
    dominance: enforcedPolicy().dominance,
    optionalEvidence: ["discovery_observation"],
    ceiling: { allowed: true, mayRaise: false, mayReject: false },
    ...overrides,
  });

  test("P1: one rule whose NAME contains commas is not three rules", () => {
    // The audit's reproduction. With `sorted(a).join(",") !== sorted(b).join(",")`
    // these compare equal, because joining loses the element boundaries — and the
    // schema allows any non-empty string in `required_rules`.
    const outcome = compareDeclaredToEnforced(
      declared({ requiredRules: ["contract,identity,provenance"] }) as never,
      enforcedPolicy(),
    );
    expect(outcome.length).toBeGreaterThan(0);
    expect(outcome.join(" ")).toContain("required_rules");
  });

  test("P1: the same collapse is refused for every compared list", () => {
    // optional_evidence and dominance.unestablishable go through the same code
    // path, so all of them must be checked, not just the one the audit named.
    expect(
      compareDeclaredToEnforced(
        declared({ optionalEvidence: ["discovery_observation,other"] }) as never,
        enforcedPolicy(),
      ).join(" "),
    ).toContain("optional_evidence");
    expect(
      compareDeclaredToEnforced(
        declared({
          dominance: {
            violated: "failed",
            unestablishable: ["insufficient,unavailable,error,unknown,not_requested"],
            satisfied: "ok",
          },
        }) as never,
        enforcedPolicy(),
      ).join(" "),
    ).toContain("dominance.unestablishable");
  });

  test("P2: ceiling.allowed is compared, not merely read", () => {
    // It was parsed and digested but never compared, so a declaration forbidding
    // ceilings verified against a gateway that applies one.
    const outcome = compareDeclaredToEnforced(
      declared({ ceiling: { allowed: false, mayRaise: false, mayReject: false } }) as never,
      enforcedPolicy(),
    );
    expect(outcome.join(" ")).toContain("ceiling.allowed");
  });

  test("P3: a duplicated profile ID is refused, not first-wins", () => {
    const text = declaredText();
    const firstEntry = text.slice(text.indexOf("  - profile: demo.strict"));
    expect(() => parseDeclaredPolicy(`${text}\n${firstEntry}`, "demo.strict")).toThrow(/more than once/);
  });

  test("the parser rejects unknown fields instead of ignoring them", () => {
    const text = declaredText().replace("    revision: v0.1", "    revision: v0.1\n    unknwon_typo: yes");
    // The message names the offending field — a refusal that does not say WHAT is
    // wrong is useless to whoever has to fix the document.
    expect(() => parseDeclaredPolicy(text, "demo.strict")).toThrow(/unknwon_typo/);
  });

  test("the parser rejects a repeated key", () => {
    // YAML itself now refuses this (`uniqueKeys`): a document that defines a key
    // twice would silently keep the last value, and "which did the author mean?"
    // must have one answer.
    const text = declaredText().replace("    revision: v0.1", "    revision: v0.1\n    revision: v0.2");
    expect(() => parseDeclaredPolicy(text, "demo.strict")).toThrow(/keys must be unique/i);
  });

  test("the parser rejects an identifier carrying separators", () => {
    const text = declaredText().replace("      - contract\n", "      - contract,identity\n");
    expect(() => parseDeclaredPolicy(text, "demo.strict")).toThrow(/not plain identifiers/);
  });

  test("a declaration that only claims to be unreadable is still reported as such", () => {
    // The strictness must not turn a bad document into a crash inside the
    // pipeline: it becomes an `unreadable` outcome, which caps the verdict.
    // `read` supplies ONE repository-relative file; the schema files come from
    // the real directory, so this really does test the real validator path with a
    // broken document.
    const brokenDocument = declaredText().replace("    revision: v0.1", "    revision: v0.1\n    typo: x");
    const outcome = checkPolicyContract(REPO_ROOT, enforcedPolicy(), {
      read: (relative) =>
        relative.endsWith(POLICY_DOCUMENT) && relative.includes("policies")
          ? brokenDocument
          : readFileSync(path.join(REPO_ROOT, relative), "utf8"),
    });
    expect(outcome.kind).toBe("unreadable");
    if (outcome.kind === "unreadable") expect(outcome.reason).toContain("typo");
  });

  integrationTest(
    "an unknown field in the real document caps the verdict",
    async () => {
      const original = declaredText();
      try {
        writeFileSync(POLICY_PATH, original.replace("    revision: v0.1", "    revision: v0.1\n    typo: x"));
        const result = await evaluateDelegation(request(), config());
        expect(result.policyContract?.status).toBe("unreadable");
        expect(result.decision).toBe("needs_review");
      } finally {
        writeFileSync(POLICY_PATH, original);
      }
    },
    120_000,
  );
});

// ---- audit round 2 on #61: nested blocks are held to the same standard -----

describe("#26 audit 2: a malformed ceiling is unreadable, never silently trimmed", () => {
  const withCeilingLine = (line: string): string =>
    declaredText().replace("      may_reject: false", `      may_reject: false\n${line}`);

  /**
   * Replaces the VALUE of an existing ceiling key.
   *
   * Appending a line with the same key would test duplicate detection instead of
   * value validation — which is how the first version of these tests failed.
   */
  const withCeilingValue = (key: string, value: string): string =>
    declaredText().replace(new RegExp(`^ {6}${key}: .*$`, "m"), `      ${key}: ${value}`);

  // Round 1 fixed the TOP-LEVEL parser only. The nested `ceiling` branch kept
  // `continue`-ing on anything key-shaped, so a typo vanished and a
  // `may_raise: 'false'` string silently became `false` — and the declaration
  // still verified. Each case below was accepted before this fix.
  const malformed: [string, string, RegExp][] = [
    ["a misspelt ceiling key", "      may_rejct: true", /may_rejct/],
    ["an invented ceiling key", "      anything: 1", /anything/],
    ["a repeated ceiling key", "      allowed: false", /keys must be unique/i],
  ];

  for (const [label, line, pattern] of malformed) {
    test(`${label} is rejected`, () => {
      expect(() => parseDeclaredPolicy(withCeilingLine(line), "demo.strict")).toThrow(pattern);
    });
  }

  // Value validation, not duplicate detection: the key stays, its value does not
  // say `true` or `false`.
  for (const [label, value] of [
    ["a quoted boolean", "'false'"],
    ["a YAML-ish boolean", "yes"],
    ["a numeric value", "0"],
    ["no value at all", ""],
  ] as const) {
    test(`${label} is rejected`, () => {
      // The schema says it: `type: boolean`. The message changed with the
      // rewrite; the refusal did not.
      expect(() => parseDeclaredPolicy(withCeilingValue("may_raise", value), "demo.strict")).toThrow(
        /expected boolean/,
      );
    });
  }

  test("the same strictness applies to dominance", () => {
    expect(() =>
      parseDeclaredPolicy(
        declaredText().replace("      satisfied: ok", "      satisfied: ok\n      extra: 1"),
        "demo.strict",
      ),
    ).toThrow(/extra/);
    expect(() =>
      parseDeclaredPolicy(
        declaredText().replace("      satisfied: ok", "      satisfied: ok\n      satisfied: ok"),
        "demo.strict",
      ),
    ).toThrow(/keys must be unique/i);
  });

  test("a well-formed ceiling still parses, with real booleans", () => {
    const declared = parseDeclaredPolicy(declaredText(), "demo.strict");
    expect(declared.ceiling).toEqual({ allowed: true, mayRaise: false, mayReject: false });
  });

  integrationTest(
    "a typo in the real document caps the decision at needs_review",
    async () => {
      const original = declaredText();
      try {
        writeFileSync(
          POLICY_PATH,
          original.replace("      may_reject: false", "      may_reject: false\n      may_rejct: true"),
        );
        const result = await evaluateDelegation(request(), config());
        expect(result.policyContract?.status).toBe("unreadable");
        expect(result.policyContract?.differences?.join(" ")).toContain("may_rejct");
        // Capped, never rejected: a broken declaration says nothing about the target.
        expect(result.decision).toBe("needs_review");
        expect(result.decision).not.toBe("rejected");
      } finally {
        writeFileSync(POLICY_PATH, original);
      }
    },
    120_000,
  );

  integrationTest(
    "a quoted boolean in the real document caps the decision too",
    async () => {
      const original = declaredText();
      try {
        writeFileSync(POLICY_PATH, original.replace("      may_reject: false", "      may_reject: 'false'"));
        const result = await evaluateDelegation(request(), config());
        expect(result.policyContract?.status).toBe("unreadable");
        expect(result.decision).toBe("needs_review");
      } finally {
        writeFileSync(POLICY_PATH, original);
      }
    },
    120_000,
  );
});

// ---- audit round 3 on #61: a line the grammar does not know is fatal ------

describe("#26 audit 3: no line inside a policy entry is silently skipped", () => {
  /**
   * The third round of the same defect. Rounds 1 and 2 fixed the top level and
   * then the nested blocks; this one was the line classifier itself — anything
   * its regexes did not match was `continue`d. The parser is now built around a
   * single `classifyLine`, so there is no branch left that can skip.
   */
  const withExtraLine = (line: string): string =>
    declaredText().replace("    revision: v0.1", `    revision: v0.1\n${line}`);

  const rejected: [string, string][] = [
    ["a key containing a digit", "    future2: yes"],
    ["a key containing a hyphen", "    future-field: yes"],
    ["a key containing capitals", "    FutureField: yes"],
    ["a bare sentence", "    just some words"],
    ["a stray list item", "    - orphan"],
    ["an over-indented scalar", "      deeper: 1"],
  ];

  for (const [label, line] of rejected) {
    test(`${label} makes the document unreadable`, () => {
      expect(() => parseDeclaredPolicy(withExtraLine(line), "demo.strict")).toThrow(
        /not understandable|does not satisfy its schema|not valid YAML/,
      );
    });
  }

  test("a comment and a blank line are still noise, not errors", () => {
    // Strictness must not turn ordinary formatting into a failure.
    const withNoise = declaredText().replace(
      "    revision: v0.1",
      "    revision: v0.1\n\n    # a comment\n      # an indented comment",
    );
    expect(() => parseDeclaredPolicy(withNoise, "demo.strict")).not.toThrow();
  });

  integrationTest(
    "a line the grammar does not know caps the decision",
    async () => {
      const original = declaredText();
      try {
        writeFileSync(
          POLICY_PATH,
          original.replace("    revision: v0.1", "    revision: v0.1\n    future2: yes"),
        );
        const result = await evaluateDelegation(request(), config());
        expect(result.policyContract?.status).toBe("unreadable");
        expect(result.policyContract?.differences?.[0]).toContain("future2");
        expect(result.decision).toBe("needs_review");
        expect(result.decision).not.toBe("rejected");
      } finally {
        writeFileSync(POLICY_PATH, original);
      }
    },
    120_000,
  );
});

// ---- audit round 4 on #61: runtime and schema must agree on validity ------

describe("#26 audit 4: a repeated list element is invalid in BOTH validators", () => {
  /**
   * The CB schema declares `uniqueItems: true` for all four lists, but the
   * runtime parser pushed without checking and `sameSet` compared through a
   * `Set` — which collapsed the duplicate. So the build rejected a document the
   * cross-check happily verified. Two validators disagreeing about what a valid
   * document IS defeats the point of having two.
   */
  const duplicateCases: [string, string, string][] = [
    ["required_rules", "      - provenance\n", "      - provenance\n      - contract\n"],
    ["status_vocabulary", "      - unknown\n", "      - unknown\n      - ok\n"],
    [
      "optional_evidence",
      "      - discovery_observation\n",
      "      - discovery_observation\n      - discovery_observation\n",
    ],
    ["dominance.unestablishable", "        - not_requested\n", "        - not_requested\n        - error\n"],
  ];

  for (const [field, anchor, repeated] of duplicateCases) {
    test(`a repeated element in ${field} is refused`, () => {
      const text = declaredText();
      const patched = text.replace(anchor, repeated);
      // Guard: the replacement must actually have changed the document, or the
      // test would "pass" by exercising an untouched file.
      expect(patched).not.toBe(text);
      expect(() => parseDeclaredPolicy(patched, "demo.strict")).toThrow(/must be unique/);
    });
  }

  test("sameSet no longer hides a duplicate by collapsing it", () => {
    // The comparison itself must be able to SEE the difference. If it deduped
    // first, this pair would compare equal — which is exactly the hole.
    const withDuplicate = compareDeclaredToEnforced(
      {
        profile: POLICY_PROFILE,
        revision: POLICY_REVISION,
        requiredRules: [...REQUIRED_CHECKS, "contract"],
        statusVocabulary: [...EVIDENCE_STATUSES],
        dominance: enforcedPolicy().dominance,
        optionalEvidence: ["discovery_observation"],
        ceiling: { allowed: true, mayRaise: false, mayReject: false },
      },
      enforcedPolicy(),
    );
    expect(withDuplicate.join(" ")).toContain("required_rules");
  });

  integrationTest(
    "a duplicate in the real policy.yml caps the decision",
    async () => {
      const original = declaredText();
      try {
        writeFileSync(
          POLICY_PATH,
          original.replace("      - provenance\n", "      - provenance\n      - contract\n"),
        );
        const result = await evaluateDelegation(request(), config());
        expect(result.policyContract?.status).toBe("unreadable");
        expect(result.policyContract?.differences?.join(" ")).toContain("unique");
        expect(result.decision).toBe("needs_review");
        expect(result.decision).not.toBe("rejected");
      } finally {
        writeFileSync(POLICY_PATH, original);
      }
    },
    120_000,
  );
});

// ---- audit round 4 (extended): schema parity, not just list uniqueness ----

describe("#26 audit 4b: the runtime reader accepts nothing the schema rejects", () => {
  /**
   * The duplicate-list finding was one instance of a larger question: do the two
   * validators agree about what a valid document IS? Walking every constraint in
   * `policy.schema.json` found two more disagreements.
   */
  const patched = (find: string, replaceWith: string): string => {
    const text = declaredText();
    const out = text.replace(find, replaceWith);
    expect(out).not.toBe(text); // the fixture must actually have changed
    return out;
  };

  test("an empty dominance value is refused (schema: minLength 1)", () => {
    expect(() =>
      parseDeclaredPolicy(patched("      violated: failed", '      violated: ""'), "demo.strict"),
    ).toThrow(/violated/);
    expect(() =>
      parseDeclaredPolicy(patched("      satisfied: ok", '      satisfied: ""'), "demo.strict"),
    ).toThrow(/satisfied/);
  });

  test("an empty list item is refused (schema: items.minLength 1)", () => {
    expect(() => parseDeclaredPolicy(patched("      - unknown\n", '      - ""\n'), "demo.strict")).toThrow(
      /not understandable|does not satisfy its schema/,
    );
  });

  test("quoting is normalised, so both validators read the same string", () => {
    // Without unquoting, `violated: ""` reached the runtime reader as the
    // two-character literal `""` while the schema saw an empty string — two
    // validators disagreeing about the SAME bytes, which is the failure this
    // module exists to prevent.
    const declared = parseDeclaredPolicy(
      patched("      violated: failed", '      violated: "failed"'),
      "demo.strict",
    );
    expect(declared.dominance.violated).toBe("failed");
  });

  test("but a QUOTED boolean stays a string, exactly as YAML reads it", () => {
    // `'false'` is the string "false" to a YAML parser, not the boolean, so it
    // cannot satisfy `type: boolean`. This is the distinction the old hand-rolled
    // parser had to implement itself; now the same `yaml` library CB uses decides
    // it, which is the point of Issue #63.
    expect(() =>
      parseDeclaredPolicy(patched("      may_raise: false", "      may_raise: 'false'"), "demo.strict"),
    ).toThrow(/expected boolean/);
  });
});

// ---- Issue #63: the parser is the one Contract Builder uses --------------

describe("#63: YAML features that must be refused", () => {
  const source = () => sourceWith(declaredText());

  test("an alias is refused", () => {
    // Aliases let a tiny document expand into a huge one. The policy file has no
    // legitimate use for them, so they are refused rather than counted.
    const doc = declaredText()
      .replace("policies:", "shared: &shared [contract]\npolicies:")
      .replace("      - contract\n", "      - *shared\n");
    const text = doc.replace("      - *shared\n", "      - *shared\n");
    expect(text).toContain("*shared");
    expect(() => parseDeclaredPolicySource(sourceWith(text), "demo.strict")).toThrow(/alias|Alias/);
  });

  test("a multi-document stream is refused", () => {
    // "Which document is the policy?" must have exactly one answer.
    const text = `${declaredText()}\n---\npolicies: []\n`;
    expect(() => parseDeclaredPolicySource(sourceWith(text), "demo.strict")).toThrow(
      /exactly one YAML document/,
    );
  });

  test("the gateway reads the SCHEMA from the CB profile, not a copy", () => {
    // If the schema file is missing the gateway must fail loudly rather than
    // validate against something embedded here — that is how the two validators
    // would drift apart again.
    // A reported `unreadable`, not a thrown exception: the pipeline turns it into
    // a capped verdict, and a crash here would be a different failure mode.
    const withoutSchema = checkPolicyContract(REPO_ROOT, enforcedPolicy(), {
      source: () => ({ document: declaredText(), schemas: [] }),
    });
    expect(withoutSchema.kind).toBe("unreadable");
    const schemaText = readFileSync(path.join(REPO_ROOT, POLICY_SCHEMA_PATH), "utf8");
    expect(schemaText).toContain('"additionalProperties": false');
  });

  test("a document that satisfies the schema but names no profile is refused", () => {
    const empty = "policies: []\n";
    expect(() => parseDeclaredPolicySource(sourceWith(empty), "demo.strict")).toThrow(
      /declares no profile|does not satisfy its schema/,
    );
    expect(source()).toBeDefined();
  });
});
