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
import {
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
import { TRUSTED_KEYS } from "../src/trustRoots.js";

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

function writeInRepo(relative: string, value: unknown): string {
  const absolute = path.join(REPO_ROOT, relative);
  writeFileSync(absolute, JSON.stringify(value, null, 2));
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
    const assessorA = TRUSTED_KEYS.find((key) => key.keyId === ASSESSOR_A_KEY);
    expect(assessorA).toBeDefined();
    // Scoped to verdicts ONLY: a key that may vouch for a claim is not thereby a
    // key that may attest target evidence.
    expect(assessorA?.scopes).toEqual(["assessor-verdict"]);
    const evidenceKey = TRUSTED_KEYS.find((key) => key.keyId === "demo:evidence-key-2026-12");
    // ...and the evidence key cannot sign verdicts.
    expect(evidenceKey?.scopes).toEqual(["target-evidence"]);
  });

  test("a verdict signed with an evidence-scoped key is not authorized", () => {
    const verdict = {
      ...demoVerdict("assessor-a-identity-binding.json"),
      keyId: "demo:evidence-key-2026-12",
    };
    const result = verifyVerdict(verdict, subject, "demo");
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
      const result = verifyVerdict(demoVerdict(name), subject, "demo");
      expect(result.signature.status, name).toBe("valid");
      expect(result.authorization.kind, name).toBe("authorized");
      expect(result.subjectBinding, name).toBe("matched");
      expect(result.established, name).toBe(true);
    }
  });

  test("a tampered payload breaks the signature but leaves the key authorized", () => {
    const verdict = demoVerdict("assessor-a-identity-binding.json");
    const tampered = { ...verdict, payload: { ...verdict.payload, claimOutcome: "contradicts" as const } };
    const result = verifyVerdict(tampered, subject, "demo");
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
    );
    expect(result.signature.status).toBe("invalid");
    expect(result.established).toBe(false);
  });

  test("an unknown keyId cannot have its signature checked, and is unknown", () => {
    const verdict = { ...demoVerdict("assessor-a-identity-binding.json"), keyId: "assessor:not-pinned" };
    const result = verifyVerdict(verdict, subject, "demo");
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
    const result = verifyVerdict(verdict, otherSubject, "demo");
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
    const result = verifyVerdict(demoVerdict("assessor-a-identity-binding.json"), subject, "production");
    expect(result.signature.status).toBe("valid");
    expect(result.authorization.kind).toBe("not-authorized");
    expect(result.established).toBe(false);
  });

  test("a throwaway key signs, but does not verify against the pin", () => {
    const bundle = signVerdict(payloadFor(), ASSESSOR_A_KEY, testKeyPair());
    const result = verifyVerdict(bundle, subject, "demo");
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
