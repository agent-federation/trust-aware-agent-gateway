// Signed assessor verdicts (Issue #57).
//
// The point of these tests is the SAME one #23's make: a valid signature is not
// a truth claim. An assessor's verdict says "I, this assessor, assert this about
// that target" — verification establishes exactly that, and the gateway reports
// it without resolving anything between assessors who disagree.

import { afterEach, describe, expect, test } from "bun:test";
import { generateKeyPairSync } from "node:crypto";
import { readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { defaultCbRepoRoot } from "../src/adapters/cbAdapter.js";
import { defaultUiaRoot } from "../src/adapters/uiaAdapter.js";
import { assessorRegistryIdentity } from "../src/assessors.js";
import {
  type AssessorRegistration,
  isValidAssertedAt,
  parseVerdict,
  type SignedVerdict,
  signVerdict,
  VERDICT_FORMAT_VERSION,
  VERDICT_PURPOSE,
  type VerdictClaim,
  VerdictError,
  type VerdictPayload,
  type VerdictSubject,
  verifyVerdict,
} from "../src/assessorVerdict.js";
import { evaluateDelegation } from "../src/orchestrator.js";
import { KEY_AUTHORIZATION_POLICY_VERSION } from "../src/trustRoots.js";
import { DEMO_TRUST_KEYS } from "./trustFixture.js";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const CB_ROOT = process.env.GATEWAY_CB_ROOT ?? defaultCbRepoRoot(REPO_ROOT);
const UIA_ROOT = process.env.GATEWAY_UIA_ROOT ?? defaultUiaRoot(REPO_ROOT);
const INTEGRATION = CB_ROOT !== null && UIA_ROOT !== null;
const integrationTest = INTEGRATION ? test : test.skip;

const ASSESSOR_A_KEY = "demo:assessor-a-2026-12";
const DEMO_NOW = 1_700_000_000_000;

const temporaryPaths: string[] = [];
afterEach(() => {
  while (temporaryPaths.length > 0) {
    const target = temporaryPaths.pop();
    if (target !== undefined) rmSync(target, { recursive: true, force: true });
  }
});

/**
 * The registrations the checked-in registry actually produces.
 *
 * Needed wherever attribution is exercised: without a registry, verification
 * cannot tell whether the signing key speaks for the assessor that claims the
 * verdict — which is the fact the audit found missing.
 */
/**
 * A key set a test controls: real Ed25519 pairs, so a signature actually
 * verifies through the SAME path production uses.
 *
 * Needed because the repository's demo keys ship public halves only — their
 * private halves are deliberately not checked in — so a test that must produce a
 * VERIFYING signature generates its own pair and registers it. Nothing secret
 * lands on disk, and no test depends on a file outside the repository.
 */
function controlledKeys(): {
  keys: {
    keyId: string;
    publicKeyRaw: string;
    scopes: ["assessor-verdict"];
    environment: "demo";
    description: string;
  }[];
  seed: Uint8Array;
} {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    keys: [
      {
        keyId: "test:assessor-a",
        publicKeyRaw: (publicKey.export({ format: "jwk" }) as { x: string }).x,
        scopes: ["assessor-verdict"],
        environment: "demo",
        description: "test key",
      },
    ],
    seed: new Uint8Array(Buffer.from((privateKey.export({ format: "jwk" }) as { d: string }).d, "base64url")),
  };
}

const checkedInRegistrations: AssessorRegistration[] = [
  { id: "domain:assessor.a", keyId: "demo:assessor-a-2026-12", attestation: "detached-signature" },
  { id: "domain:assessor.b", keyId: "demo:assessor-b-2026-12", attestation: "detached-signature" },
  { id: "domain:demo.assessor", keyId: null, attestation: "none" },
];

function payloadFor(overrides: Partial<VerdictPayload> = {}): VerdictPayload {
  return {
    purpose: VERDICT_PURPOSE,
    formatVersion: VERDICT_FORMAT_VERSION,
    assessorId: "domain:assessor.a",
    ...subject,
    claim: "identity-binding",
    claimOutcome: "supports",
    assertedAt: "2026-12-13T00:00:00.000Z",
    ...overrides,
  };
}

const subject: VerdictSubject = {
  targetRef: "target:demo.analysis-agent",
  participantId: "participant:demo.analysis-agent",
  identityVersionId: "idv:demo.analysis-agent@1",
  originVersionId: "idv:demo.analysis-agent@origin",
};

/** A throwaway key: used to sign, never trusted — trust comes from the pin. */
function testKeyPair(): Uint8Array {
  const { privateKey } = generateKeyPairSync("ed25519");
  return new Uint8Array(Buffer.from((privateKey.export({ format: "jwk" }) as { d: string }).d, "base64url"));
}
/**
function payloadFor(overrides: Partial<VerdictPayload> = {}): VerdictPayload {
  return {
    purpose: VERDICT_PURPOSE,
    formatVersion: VERDICT_FORMAT_VERSION,
    assessorId: "domain:assessor.a",
    ...subject,
    claim: "identity-binding",
    claimOutcome: "supports",
    assertedAt: "2026-12-13T00:00:00.000Z",
    ...overrides,
  };
}

/** The repository's real signed verdicts, which verify against the pinned key. */
const demoVerdict = (name: string): SignedVerdict =>
  parseVerdict(JSON.parse(readFileSync(path.join(REPO_ROOT, "fixtures/verdicts", name), "utf8")) as unknown);

function writeInRepo(relative: string, value: unknown, raw?: string): string {
  const absolute = path.join(REPO_ROOT, relative);
  // `raw` writes exact bytes: some tests need malformed text, which cannot be
  // produced through JSON.stringify.
  writeFileSync(absolute, raw ?? JSON.stringify(value, null, 2));
  temporaryPaths.push(absolute);
  return relative;
}

function request(overrides: Record<string, unknown> = {}) {
  return {
    taskRef: "task:demo.analysis",
    targetRef: "target:demo.analysis-agent",
    invocations: [
      { id: "INVOKE-001", payload_kind: "dataset-ref", relations: { target_task: "TASK-ANALYSIS" } },
    ],
    policyProfile: "demo.strict",
    ...overrides,
  };
}

function config(extra: Record<string, unknown> = {}) {
  return {
    now: DEMO_NOW,
    ...(CB_ROOT === null ? {} : { cbRepoRoot: CB_ROOT }),
    ...(UIA_ROOT === null ? {} : { uiaRoot: UIA_ROOT }),
    ...extra,
  };
}

// ---- the trust root ------------------------------------------------------

describe("#57: assessor keys are pinned and scoped", () => {
  test("assessor keys exist, are scoped to verdicts and nothing else", () => {
    const assessorA = DEMO_TRUST_KEYS.find((key) => key.keyId === ASSESSOR_A_KEY);
    expect(assessorA).toBeDefined();
    // Scoped to verdicts ONLY: a key that may vouch for a claim is not thereby a
    // key that may attest target evidence.
    expect(assessorA?.scopes).toEqual(["assessor-verdict"]);
    const evidenceKey = DEMO_TRUST_KEYS.find((key) => key.keyId === "demo:evidence-key-2026-12");
    // ...and the evidence key cannot sign verdicts.
    expect(evidenceKey?.scopes).toEqual(["target-evidence"]);
  });

  test("a verdict signed with an evidence-scoped key is not authorized", () => {
    const verdict = {
      ...demoVerdict("assessor-a-identity-binding.json"),
      keyId: "demo:evidence-key-2026-12",
    };
    const result = verifyVerdict(verdict, subject, "demo", checkedInRegistrations, DEMO_TRUST_KEYS);
    // The signature cannot even be checked against a key scoped elsewhere, and
    // the authorization verdict is separate and explicit.
    expect(result.authorization.kind).toBe("not-authorized");
    expect(result.established).toBe(false);
  });
});

// ---- verification vs authorization vs binding ----------------------------

describe("#57: three separate facts decide a verdict", () => {
  test("the repository's verdicts verify against the pinned key", () => {
    for (const name of ["assessor-a-identity-binding.json", "assessor-a-provenance-lineage.json"]) {
      const result = verifyVerdict(
        demoVerdict(name),
        subject,
        "demo",
        checkedInRegistrations,
        DEMO_TRUST_KEYS,
      );
      expect(result.signature.status, name).toBe("valid");
      expect(result.authorization.kind, name).toBe("authorized");
      expect(result.subjectBinding, name).toBe("matched");
      expect(result.established, name).toBe(true);
    }
  });

  test("a tampered payload breaks the signature but leaves the key authorized", () => {
    const verdict = demoVerdict("assessor-a-identity-binding.json");
    const tampered = { ...verdict, payload: { ...verdict.payload, claimOutcome: "contradicts" as const } };
    const result = verifyVerdict(tampered, subject, "demo", undefined, DEMO_TRUST_KEYS);
    expect(result.signature.status).toBe("invalid");
    expect(result.authorization.kind).toBe("authorized");
    expect(result.established).toBe(false);
  });

  test("a tampered signature is invalid, not a different failure", () => {
    const verdict = demoVerdict("assessor-a-identity-binding.json");
    const result = verifyVerdict(
      { ...verdict, signature: Buffer.alloc(64, 7).toString("base64url") },
      subject,
      "demo",
      undefined,
      DEMO_TRUST_KEYS,
    );
    expect(result.signature.status).toBe("invalid");
    expect(result.established).toBe(false);
  });

  test("an unknown keyId cannot have its signature checked, and is unknown", () => {
    const verdict = { ...demoVerdict("assessor-a-identity-binding.json"), keyId: "assessor:not-pinned" };
    const result = verifyVerdict(verdict, subject, "demo", undefined, DEMO_TRUST_KEYS);
    expect(result.authorization.kind).toBe("unknown-key");
    expect(result.signature.status).toBe("invalid");
    expect(result.established).toBe(false);
  });

  test("a VALID verdict for another target is refused by the subject binding", () => {
    // The replay case: every cryptographic check passes, and the verdict is still
    // about somebody else. Reporting this as a forged signature would be wrong —
    // it is the wrong document.
    const verdict = demoVerdict("assessor-a-identity-binding.json");
    const otherSubject: VerdictSubject = { ...subject, targetRef: "target:demo.mismatched-agent" };
    const result = verifyVerdict(verdict, otherSubject, "demo", undefined, DEMO_TRUST_KEYS);
    expect(result.signature.status).toBe("valid");
    expect(result.authorization.kind).toBe("authorized");
    expect(result.subjectBinding).toBe("mismatched");
    expect(result.established).toBe(false);
  });

  test("an evidence bundle cannot be replayed as a verdict (purpose separates them)", () => {
    const bundle = JSON.parse(
      readFileSync(path.join(REPO_ROOT, "fixtures/evidence/demo-analysis-agent.bundle.json"), "utf8"),
    ) as Record<string, unknown>;
    expect(() => parseVerdict(bundle)).toThrow(VerdictError);
    try {
      parseVerdict(bundle);
    } catch (error) {
      expect((error as VerdictError).problems.join(" ")).toContain("purpose");
    }
  });

  test("a verdict cannot name a claim outside the closed vocabulary", () => {
    const verdict = demoVerdict("assessor-a-identity-binding.json");
    const bad = {
      ...verdict,
      payload: { ...verdict.payload, claim: "everything-is-fine" as VerdictClaim },
    };
    // Detail lives in `problems`; `message` is a stable class name.
    let thrown: unknown;
    try {
      parseVerdict(bad);
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBeInstanceOf(VerdictError);
    expect((thrown as VerdictError).problems.join(" ")).toContain("payload.claim");
  });

  test("a demo key in production does not establish a verdict", () => {
    const result = verifyVerdict(
      demoVerdict("assessor-a-identity-binding.json"),
      subject,
      "production",
      undefined,
      DEMO_TRUST_KEYS,
    );
    expect(result.signature.status).toBe("valid");
    expect(result.authorization.kind).toBe("not-authorized");
    expect(result.established).toBe(false);
  });

  test("a throwaway key signs, but does not verify against the pin", () => {
    const bundle = signVerdict(payloadFor(), ASSESSOR_A_KEY, testKeyPair());
    const result = verifyVerdict(bundle, subject, "demo", undefined, DEMO_TRUST_KEYS);
    // Proves the check uses the trust root rather than the document's own claim.
    expect(result.signature.status).toBe("invalid");
    expect(result.established).toBe(false);
  });
});

// ---- end to end ----------------------------------------------------------

describe("#57: assessor verdicts in a decision", () => {
  const verdictPaths = [
    "fixtures/verdicts/assessor-a-identity-binding.json",
    "fixtures/verdicts/assessor-a-provenance-lineage.json",
  ];

  integrationTest(
    "verified verdicts are reported, and do not by themselves change the verdict",
    async () => {
      const withoutVerdicts = await evaluateDelegation(request(), config());
      const withVerdicts = await evaluateDelegation(
        request(),
        config({ assessorVerdictPaths: verdictPaths }),
      );

      // A verdict is supplementary: it does not flip the decision either way.
      expect(withVerdicts.decision).toBe(withoutVerdicts.decision);
      expect(withVerdicts.assessorVerdicts).toHaveLength(2);
      for (const verdict of withVerdicts.assessorVerdicts ?? []) {
        expect(verdict.signatureStatus).toBe("valid");
        expect(verdict.authorization).toBe("authorized");
        expect(verdict.subjectBinding).toBe("matched");
        expect(verdict.established).toBe(true);
        // The decision names WHO vouched, which is the whole point.
        expect(verdict.assessorId).toBe("domain:assessor.a");
      }
      expect(withVerdicts.limitations.join(" ")).toContain("does not make the claim true");
    },
    120_000,
  );

  integrationTest(
    "a verdict about another target does not support this decision",
    async () => {
      const verdict = demoVerdict("assessor-a-identity-binding.json");
      const foreign = {
        ...verdict,
        payload: { ...verdict.payload, targetRef: "target:demo.mismatched-agent" },
      };
      // Signed with a throwaway key, so this tests BOTH that a tampered payload
      // fails and that the subject check exists independently.
      const path0 = writeInRepo("fixtures/verdicts/.foreign.json", foreign);

      const result = await evaluateDelegation(request(), config({ assessorVerdictPaths: [path0] }));
      expect(result.assessorVerdicts?.[0]?.established).toBe(false);
      expect(result.assessorVerdicts?.[0]?.subjectBinding).toBe("mismatched");
      expect(result.limitations.join(" ")).toContain("not established");
    },
    120_000,
  );

  integrationTest(
    "an unreadable verdict is reported, not silently skipped",
    async () => {
      const broken = path.join(REPO_ROOT, "fixtures/verdicts/.broken.json");
      writeFileSync(broken, "{ not a verdict");
      temporaryPaths.push(broken);

      const result = await evaluateDelegation(
        request(),
        config({ assessorVerdictPaths: ["fixtures/verdicts/.broken.json"] }),
      );
      // A mistyped path must not look like "no assessor vouched".
      const check = result.checks.find((candidate) => candidate.source === "assessor-verdict");
      expect(check?.status).toBe("error");
      expect(check?.diagnostics.join(" ")).toContain("fail-closed");
    },
    120_000,
  );

  integrationTest(
    "two assessors that disagree are both reported and neither wins",
    async () => {
      // The claim this feature exists to make honest: the gateway says who
      // vouched for what. It does not decide who is right.
      //
      // Self-contained: no private key is needed, because the second verdict is
      // tampered — it names the same claim with the opposite outcome, and its
      // signature no longer matches. That is a real disagreement at the level the
      // decision reports: one established "supports", one declared "contradicts"
      // that could not be established.
      const base = demoVerdict("assessor-a-identity-binding.json");
      const contradicting = {
        ...base,
        payload: { ...base.payload, claimOutcome: "contradicts" as const },
      };
      const path0 = writeInRepo("fixtures/verdicts/.contradicts.json", contradicting);

      const result = await evaluateDelegation(
        request(),
        config({
          assessorVerdictPaths: ["fixtures/verdicts/assessor-a-identity-binding.json", path0],
        }),
      );

      // Two entries for one claim, with different declared outcomes.
      const onClaim = (result.assessorVerdicts ?? []).filter((v) => v.claim === "identity-binding");
      expect(onClaim.map((v) => v.claimOutcome).sort()).toEqual(["contradicts", "supports"]);
      // Exactly one is established — and the other is reported as a limitation
      // rather than silently dropped.
      expect(onClaim.filter((v) => v.established)).toHaveLength(1);
      expect(result.limitations.join(" ")).toContain("not established");
    },
    120_000,
  );
});

// ---- audit round 1: P1-1 assessor identity is bound to the key -----------

describe("#57 audit P1: a verdict belongs to the assessor the key speaks for", () => {
  const registrations = () => [
    { id: "domain:assessor.a", keyId: "demo:assessor-a-2026-12", attestation: "detached-signature" as const },
    { id: "domain:assessor.b", keyId: "demo:assessor-b-2026-12", attestation: "detached-signature" as const },
    { id: "domain:demo.assessor", keyId: null, attestation: "none" as const },
  ];
  const verdict = () => demoVerdict("assessor-a-identity-binding.json");

  test("assessor A + key A -> attributed", () => {
    const result = verifyVerdict(verdict(), subject, "demo", registrations(), DEMO_TRUST_KEYS);
    expect(result.attribution.status).toBe("attributed");
    expect(result.established).toBe(true);
  });

  test("assessor A + key B -> NOT established (the audit's core finding)", () => {
    // Signed for real with B's key, claiming to be A. Every cryptographic check
    // passes: the key is pinned, authorized for this scope, the signature is
    // genuine. Only the registry knows this key speaks for B, not A.
    // Signed FOR REAL with a key the test controls, claiming to be assessor A
    // while the registry binds that key to assessor B.
    const { keys, seed } = controlledKeys();
    const forged = signVerdict(payloadFor({ assessorId: "domain:assessor.a" }), "test:assessor-a", seed);
    const registrationsWithB = [
      {
        id: "domain:assessor.a",
        keyId: "demo:assessor-a-2026-12",
        attestation: "detached-signature" as const,
      },
      { id: "domain:assessor.b", keyId: "test:assessor-a", attestation: "detached-signature" as const },
    ];
    const result = verifyVerdict(forged, subject, "demo", registrationsWithB, keys);
    expect(result.signature.status).toBe("valid");
    expect(result.authorization.kind).toBe("authorized");
    expect(result.attribution.status).toBe("key-mismatch");
    expect(result.established).toBe(false);
  });

  test("assessor B + key A -> NOT established", () => {
    const relabeled = { ...verdict(), payload: { ...verdict().payload, assessorId: "domain:assessor.b" } };
    const result = verifyVerdict(relabeled, subject, "demo", registrations(), DEMO_TRUST_KEYS);
    expect(result.attribution.status).toBe("key-mismatch");
    expect(result.established).toBe(false);
  });

  test("an unknown assessor with a valid signature is not established", () => {
    // Isolated properly: the verdict is SIGNED for the unknown assessor, so the
    // signature is valid and only attribution can refuse it. Relabelling an
    // existing verdict would break the signature and test the wrong thing.
    const { keys, seed } = controlledKeys();
    const signed = signVerdict(payloadFor({ assessorId: "domain:nobody" }), "test:assessor-a", seed);
    const result = verifyVerdict(
      signed,
      subject,
      "demo",
      // `domain:nobody` is absent from the registry on purpose: the signature is
      // genuine and the key is trusted, so only "is this assessor registered at
      // all" can refuse it.
      registrations(),
      keys,
    );
    expect(result.signature.status).toBe("valid");
    expect(result.attribution.status).toBe("unknown-assessor");
    expect(result.established).toBe(false);
  });

  test("an assessor registered as unsigned cannot produce a signed verdict", () => {
    const { keys, seed } = controlledKeys();
    const signed = signVerdict(payloadFor({ assessorId: "domain:demo.assessor" }), "test:assessor-a", seed);
    const result = verifyVerdict(signed, subject, "demo", registrations(), keys);
    expect(result.signature.status).toBe("valid");
    expect(result.attribution.status).toBe("unsupported-attestation");
    expect(result.established).toBe(false);
  });

  test("registry unavailable is a refusal, never a pass", () => {
    const result = verifyVerdict(verdict(), subject, "demo", null, DEMO_TRUST_KEYS);
    expect(result.attribution.status).toBe("registry-unavailable");
    // The signature still verified — the two facts are reported separately.
    expect(result.signature.status).toBe("valid");
    expect(result.established).toBe(false);
  });

  test("cryptographic validity and attribution stay separate results", () => {
    const result = verifyVerdict(verdict(), subject, "demo", null, DEMO_TRUST_KEYS);
    expect(result.signature.status).toBe("valid");
    expect(result.authorization.kind).toBe("authorized");
    expect(result.attribution.status).toBe("registry-unavailable");
  });
});

// ---- audit round 1: P2-6 strict timestamps -------------------------------

describe("#57 audit P2: assertedAt is a strict UTC instant", () => {
  test("invalid calendar dates and non-UTC forms are refused", () => {
    for (const bad of [
      "2026-02-30T00:00:00.000Z", // never exists
      "2026-12-13T00:00:00Z", // no milliseconds
      "2026-12-13T00:00:00.000+03:00", // offset, not Z
      "2026-13-01T00:00:00.000Z", // month 13
      "yesterday",
      "",
    ]) {
      expect(isValidAssertedAt(bad), bad).toBe(false);
    }
  });

  test("a canonical UTC instant is accepted, including a future one", () => {
    // Future timestamps are allowed on purpose: there is no trusted-time
    // authority here, so refusing them would only punish clock skew.
    expect(isValidAssertedAt("2026-12-13T00:00:00.000Z")).toBe(true);
    expect(isValidAssertedAt("2099-01-01T00:00:00.000Z")).toBe(true);
  });

  test("a verdict with a malformed timestamp is refused at parse time", () => {
    const verdict = demoVerdict("assessor-a-identity-binding.json");
    const bad = { ...verdict, payload: { ...verdict.payload, assertedAt: "2026-02-30T00:00:00.000Z" } };
    let thrown: unknown;
    try {
      parseVerdict(bad);
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBeInstanceOf(VerdictError);
    expect((thrown as VerdictError).problems.join(" ")).toContain("assertedAt");
  });
});

// ---- audit round 1: P2-4 policy version ----------------------------------

describe("#57 audit P2: the key authorization policy version", () => {
  test("verdict verification reports the current policy version", () => {
    const result = verifyVerdict(
      demoVerdict("assessor-a-identity-binding.json"),
      subject,
      "demo",
      [{ id: "domain:assessor.a", keyId: "demo:assessor-a-2026-12", attestation: "detached-signature" }],
      DEMO_TRUST_KEYS,
    );
    expect(result.policyVersion).toBe(KEY_AUTHORIZATION_POLICY_VERSION);
  });
});

// ---- audit round 1: P1-2 verdicts in the decision identity ---------------

describe("#57 audit P1: verdicts are part of the decision identity", () => {
  const A = "fixtures/verdicts/assessor-a-identity-binding.json";
  const B = "fixtures/verdicts/assessor-b-identity-binding.json";

  integrationTest(
    "same verdicts in a different order -> same identity",
    async () => {
      // Order of a configuration list is not a property of the evaluation.
      const forward = await evaluateDelegation(request(), config({ assessorVerdictPaths: [A, B] }));
      const backward = await evaluateDelegation(request(), config({ assessorVerdictPaths: [B, A] }));
      expect(forward.decisionId).toBe(backward.decisionId);
    },
    120_000,
  );

  integrationTest(
    "adding a verdict changes the identity; removing it changes it back",
    async () => {
      const none = await evaluateDelegation(request(), config());
      const one = await evaluateDelegation(request(), config({ assessorVerdictPaths: [A] }));
      const both = await evaluateDelegation(request(), config({ assessorVerdictPaths: [A, B] }));
      expect(one.decisionId).not.toBe(none.decisionId);
      expect(both.decisionId).not.toBe(one.decisionId);
      expect(both.decisionId).not.toBe(none.decisionId);
    },
    120_000,
  );

  integrationTest(
    "a verdict that FAILS verification still changes the identity",
    async () => {
      // The audit's point: an invalid verdict must not disappear from the identity
      // merely because it failed.
      const tampered = {
        ...demoVerdict("assessor-a-identity-binding.json"),
        signature: Buffer.alloc(64, 11).toString("base64url"),
      };
      const tamperedPath = writeInRepo("fixtures/verdicts/.tampered-identity.json", tampered);

      const good = await evaluateDelegation(request(), config({ assessorVerdictPaths: [A] }));
      const bad = await evaluateDelegation(request(), config({ assessorVerdictPaths: [tamperedPath] }));
      const none = await evaluateDelegation(request(), config());

      expect(bad.decisionId).not.toBe(good.decisionId);
      expect(bad.decisionId).not.toBe(none.decisionId);
      expect(bad.assessorVerdicts?.[0]?.established).toBe(false);
    },
    120_000,
  );

  integrationTest(
    "an UNUSABLE verdict is bound by path and failure, not dropped",
    async () => {
      const broken = path.join(REPO_ROOT, "fixtures/verdicts/.unusable-a.json");
      writeFileSync(broken, "{ not a verdict");
      temporaryPaths.push(broken);

      const brokenRun = await evaluateDelegation(
        request(),
        config({ assessorVerdictPaths: ["fixtures/verdicts/.unusable-a.json"] }),
      );
      const none = await evaluateDelegation(request(), config());
      expect(brokenRun.decisionId).not.toBe(none.decisionId);
    },
    120_000,
  );

  integrationTest(
    "different signed payloads give different identities",
    async () => {
      const base = demoVerdict("assessor-a-identity-binding.json");
      const altered = { ...base, payload: { ...base.payload, assertedAt: "2026-12-13T09:09:09.000Z" } };
      // The identity binds the DIGEST of the signed payload, so two different
      // payloads must give different identities regardless of who signs. Proven
      // here at the identity-material level, which is where the binding lives:
      // a valid re-signing would need a private key the repository does not hold.
      const first = await evaluateDelegation(request(), config({ assessorVerdictPaths: [A] }));
      const alteredPath = writeInRepo("fixtures/verdicts/.altered-payload.json", altered);
      const second = await evaluateDelegation(request(), config({ assessorVerdictPaths: [alteredPath] }));
      expect(first.decisionId).not.toBe(second.decisionId);
      // ...and the altered one is refused (its signature no longer matches), so
      // the difference is recorded as a failed verdict, not silently ignored.
      expect(second.assessorVerdicts?.[0]?.established).toBe(false);
    },
    120_000,
  );
});

// ---- audit round 1: P1-3 two genuinely independent assessors --------------

describe("#57 audit P1: two independent assessors, disagreeing for real", () => {
  integrationTest(
    "both signatures verify independently, and the disagreement is established",
    async () => {
      const result = await evaluateDelegation(
        request(),
        config({
          assessorVerdictPaths: [
            "fixtures/verdicts/assessor-a-identity-binding.json",
            "fixtures/verdicts/assessor-b-identity-binding.json",
          ],
        }),
      );

      const [a, b] = result.assessorVerdicts ?? [];
      // Each verdict is established on its OWN merits: valid signature, authorized
      // key, AND attributed to the assessor that holds that key.
      expect(a?.assessorId).toBe("domain:assessor.a");
      expect(a?.signatureStatus).toBe("valid");
      expect(a?.authorization).toBe("authorized");
      expect(a?.subjectBinding).toBe("matched");
      expect(a?.established).toBe(true);
      expect(a?.claimOutcome).toBe("supports");

      expect(b?.assessorId).toBe("domain:assessor.b");
      expect(b?.signatureStatus).toBe("valid");
      expect(b?.authorization).toBe("authorized");
      expect(b?.subjectBinding).toBe("matched");
      expect(b?.established).toBe(true);
      expect(b?.claimOutcome).toBe("contradicts");

      // The gateway reports the disagreement and picks nobody.
      expect(result.assessorDisagreement).toHaveLength(1);
      expect(result.assessorDisagreement?.[0]?.state).toBe("established");
      expect(result.assessorDisagreement?.[0]?.winner).toBe("none");
      expect(result.limitations.join(" ")).toContain("does not decide which assessor is authoritative");
    },
    120_000,
  );

  integrationTest(
    "disagreement is DECLARED, not established, when one side fails",
    async () => {
      // The same claim and outcomes, but B's verdict is tampered: nobody has shown
      // the disagreement is real rather than a broken document.
      const tamperedB = {
        ...demoVerdict("assessor-b-identity-binding.json"),
        signature: Buffer.alloc(64, 13).toString("base64url"),
      };
      const tamperedPath = writeInRepo("fixtures/verdicts/.tampered-b.json", tamperedB);

      const result = await evaluateDelegation(
        request(),
        config({
          assessorVerdictPaths: ["fixtures/verdicts/assessor-a-identity-binding.json", tamperedPath],
        }),
      );
      expect(result.assessorDisagreement?.[0]?.state).toBe("declared");
      expect(result.limitations.join(" ")).toContain("not a demonstrated disagreement");
    },
    120_000,
  );

  integrationTest(
    "agreeing assessors report no disagreement at all",
    async () => {
      const result = await evaluateDelegation(
        request(),
        config({
          assessorVerdictPaths: [
            "fixtures/verdicts/assessor-a-identity-binding.json",
            "fixtures/verdicts/assessor-a-provenance-lineage.json",
            "fixtures/verdicts/assessor-b-provenance-lineage.json",
          ],
        }),
      );
      expect(result.assessorDisagreement).toBeUndefined();
      expect((result.assessorVerdicts ?? []).every((verdict) => verdict.established)).toBe(true);
    },
    120_000,
  );
});

// ---- audit round 2: P2-1 registry digest binds keyId ---------------------

describe("#57 audit 2 P2-1: the registry digest binds the assessor→key mapping", () => {
  const registryEntry = (overrides: Record<string, unknown> = {}) => ({
    id: "domain:assessor.a",
    kind: "third-party" as const,
    trustBasis: "a basis",
    addedBy: "a test",
    publicKey: null,
    keyId: "demo:assessor-a-2026-12",
    attestation: "detached-signature" as const,
    ...overrides,
  });

  test("the same registry yields the same digest", () => {
    const one = assessorRegistryIdentity("assessors:local:v1", [registryEntry() as never]);
    const two = assessorRegistryIdentity("assessors:local:v1", [registryEntry() as never]);
    expect(one).toBe(two);
  });

  test("changing ONLY the key binding changes the digest", () => {
    // The binding decides which pinned key speaks for this assessor. If it is
    // not in the digest, the registry identity would stay the same while that
    // mapping quietly changed.
    const original = assessorRegistryIdentity("assessors:local:v1", [registryEntry() as never]);
    const rebinding = assessorRegistryIdentity("assessors:local:v1", [
      registryEntry({ keyId: "demo:assessor-b-2026-12" }) as never,
    ]);
    const removed = assessorRegistryIdentity("assessors:local:v1", [registryEntry({ keyId: null }) as never]);
    expect(rebinding).not.toBe(original);
    expect(removed).not.toBe(original);
  });

  integrationTest(
    "a re-binding of ANOTHER assessor still changes the decision id",
    async () => {
      // The audit's precise point: the verdict under evaluation belongs to A, and
      // we re-bind B. The decision must still differ, because what B can establish
      // in this evaluation changed.
      //
      // Uses a TEMPORARY registry, never the checked-in fixture: `afterEach` deletes
      // everything a test registered, and pointing it at `fixtures/assessors.json`
      // made this test delete the repository's own registry. A test may not own a
      // file the product depends on.
      const original = readFileSync(path.join(REPO_ROOT, "fixtures/assessors.json"), "utf8");
      const rebound = JSON.parse(original) as { assessors: { id: string; keyId: string | null }[] };
      for (const entry of rebound.assessors) {
        if (entry.id === "domain:assessor.b") entry.keyId = "demo:assessor-a-2026-12";
      }
      const reboundPath = writeInRepo("fixtures/assessors.rebound.tmp.json", rebound);

      const before = await evaluateDelegation(
        request(),
        config({ assessorVerdictPaths: ["fixtures/verdicts/assessor-a-identity-binding.json"] }),
      );
      const after = await evaluateDelegation(
        request(),
        config({
          assessorVerdictPaths: ["fixtures/verdicts/assessor-a-identity-binding.json"],
          assessorRegistryPath: reboundPath,
        }),
      );

      // The verdict belongs to A, whose binding did not change — yet the decision
      // differs, because the trust configuration it was computed under differs.
      expect(after.decisionId).not.toBe(before.decisionId);
      // The fixture itself is untouched: this test owns only its own file.
      expect(readFileSync(path.join(REPO_ROOT, "fixtures/assessors.json"), "utf8")).toBe(original);
    },
    120_000,
  );
});

// ---- audit round 2: P2-2 unusable verdicts bind their raw bytes ----------

describe("#57 audit 2 P2-2: a broken verdict is identified by its BYTES", () => {
  integrationTest(
    "two unusable verdicts with IDENTICAL diagnostics still differ",
    async () => {
      // The audit's point, sharpened. Two documents at one path, valid JSON, both
      // refused with the exact same diagnostic text ("payload has unknown field
      // zz") — only the bytes differ. Path, error class and diagnostics are all
      // identical, so WITHOUT the source digest the decision ids collapse.
      //
      // Verified by defect reintroduction: with the source digest forced to null,
      // both runs produced the SAME id. That is the reproducibility hole.
      const document = (marker: number) =>
        JSON.stringify({
          payload: {
            purpose: VERDICT_PURPOSE,
            formatVersion: VERDICT_FORMAT_VERSION,
            assessorId: "domain:assessor.a",
            targetRef: subject.targetRef,
            participantId: subject.participantId,
            identityVersionId: subject.identityVersionId,
            originVersionId: subject.originVersionId,
            claim: "identity-binding",
            claimOutcome: "supports",
            assertedAt: "2026-12-13T00:00:00.000Z",
            // An unknown field: refused, but with a message that names only "zz".
            zz: marker,
          },
          keyId: "demo:assessor-a-2026-12",
          algorithm: "ed25519",
          signature: "AAAA",
        });

      const run = async (marker: number) => {
        writeInRepo("fixtures/verdicts/.same-diagnostic.json", undefined, document(marker));
        return evaluateDelegation(
          request(),
          config({ assessorVerdictPaths: ["fixtures/verdicts/.same-diagnostic.json"] }),
        );
      };

      const first = await run(1);
      const second = await run(2);

      const diagnosticsOf = (result: typeof first) =>
        result.checks
          .filter((check) => check.source === "assessor-verdict")
          .map((check) => check.diagnostics);
      // Every other field of the decision is identical...
      expect(diagnosticsOf(first)).toEqual(diagnosticsOf(second));
      expect(first.decision).toBe("needs_review");
      // ...and the identities still differ, because the BYTES are bound.
      expect(first.decisionId).not.toBe(second.decisionId);
    },
    120_000,
  );

  integrationTest(
    "two different SyntaxError documents do not share an id",
    async () => {
      const run = async (body: string) => {
        writeInRepo("fixtures/verdicts/.corrupt.json", undefined, body);
        return evaluateDelegation(
          request(),
          config({ assessorVerdictPaths: ["fixtures/verdicts/.corrupt.json"] }),
        );
      };
      const broken = await run("{ broken");
      const nullPayload = await run('{"payload": null}');
      expect(broken.decision).toBe("needs_review");
      expect(nullPayload.decision).toBe("needs_review");
      expect(broken.decisionId).not.toBe(nullPayload.decisionId);
    },
    120_000,
  );

  integrationTest(
    "the same corrupt bytes at the same path keep the same decision id",
    async () => {
      // Determinism in the other direction: identical input, identical identity.
      const run = async () => {
        writeInRepo("fixtures/verdicts/.corrupt-stable.json", undefined, "{ broken");
        return evaluateDelegation(
          request(),
          config({ assessorVerdictPaths: ["fixtures/verdicts/.corrupt-stable.json"] }),
        );
      };
      const one = await run();
      const two = await run();
      expect(one.decisionId).toBe(two.decisionId);
    },
    120_000,
  );

  integrationTest(
    "a MISSING file is identified deterministically too",
    async () => {
      const run = () =>
        evaluateDelegation(
          request(),
          config({ assessorVerdictPaths: ["fixtures/verdicts/.absent-forever.json"] }),
        );
      const one = await run();
      const two = await run();
      // Unreadable is a state, not a crash: same path, same absence, same id.
      expect(one.decisionId).toBe(two.decisionId);
      expect(one.decision).toBe("needs_review");
    },
    120_000,
  );
});

// ---- audit round 3: the byte digest survives a decode failure -------------

describe("#57 audit 3: invalid UTF-8 and BOM are bound by their bytes", () => {
  const VERDICT_PATH = "fixtures/verdicts/.encoded.json";

  /** Writes EXACT bytes: the cases below are not valid text. */
  const writeBytes = (bytes: number[]): void => {
    const absolute = path.join(REPO_ROOT, VERDICT_PATH);
    writeFileSync(absolute, Buffer.from(bytes));
    temporaryPaths.push(absolute);
  };

  const run = () => evaluateDelegation(request(), config({ assessorVerdictPaths: [VERDICT_PATH] }));

  integrationTest(
    "two different invalid-UTF-8 files at one path differ in identity",
    async () => {
      // The residual defect this round fixes: the reader decoded before any digest
      // existed, so a decode failure left `sourceDigest: null` and two DIFFERENT
      // malformed files shared an id. Bytes are now hashed before decoding.
      writeBytes([0x7b, 0xff, 0xfe, 0x7d]); // "{" + invalid bytes + "}"
      const first = await run();

      writeBytes([0x7b, 0x80, 0x81, 0x7d]); // different invalid bytes, same path
      const second = await run();

      expect(first.decision).toBe("needs_review");
      expect(second.decision).toBe("needs_review");
      // Refused either way, but BOUND differently.
      expect(first.decisionId).not.toBe(second.decisionId);
    },
    120_000,
  );

  integrationTest(
    "the same invalid bytes keep the same identity",
    async () => {
      const bytes = [0x7b, 0xff, 0xfe, 0x7d];
      writeBytes(bytes);
      const one = await run();
      writeBytes(bytes);
      const two = await run();
      expect(one.decisionId).toBe(two.decisionId);
    },
    120_000,
  );

  integrationTest(
    "a BOM distinguishes the file it prefixes",
    async () => {
      // The reader refuses a leading BOM rather than stripping it. That refusal
      // must still be bound: a BOM-prefixed file is not "unreadable", it is a
      // specific document that was refused.
      writeBytes([0xef, 0xbb, 0xbf, 0x7b, 0x7d]); // BOM + "{}"
      const withBom = await run();

      writeBytes([0x7b, 0x7d]); // the same "{}" without the BOM
      const withoutBom = await run();

      expect(withBom.decision).toBe("needs_review");
      expect(withoutBom.decision).toBe("needs_review");
      expect(withBom.decisionId).not.toBe(withoutBom.decisionId);
    },
    120_000,
  );

  integrationTest(
    "an unreadable path still reports a deterministic null digest",
    async () => {
      // A genuinely missing file cannot be hashed; that is `null`, and it stays
      // deterministic — the branch the audit asked to preserve.
      const run2 = () =>
        evaluateDelegation(
          request(),
          config({ assessorVerdictPaths: ["fixtures/verdicts/.never-exists.json"] }),
        );
      const one = await run2();
      const two = await run2();
      expect(one.decisionId).toBe(two.decisionId);
      expect(one.decision).toBe("needs_review");
    },
    120_000,
  );
});
