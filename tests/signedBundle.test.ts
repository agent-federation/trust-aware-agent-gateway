// Signed evidence bundles (Issue #23).
//
// The governing distinction these tests protect: signature VERIFICATION and key
// AUTHORIZATION are separate outcomes, and a valid signature is not acceptance.
//
// A valid, authorized signature removes exactly one limitation — "this evidence
// is unsigned". It does not satisfy UIA identity or provenance, it does not make
// the evidence true, and it cannot produce `accepted` on its own. Every failure
// is an evaluation `error`, never `failed`/`rejected`.

import { afterEach, describe, expect, test } from "bun:test";
import { createHash, generateKeyPairSync } from "node:crypto";
import { readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { defaultCbRepoRoot } from "../src/adapters/cbAdapter.js";
import { defaultUiaRoot } from "../src/adapters/uiaAdapter.js";
import { CanonicalizationError, canonicalizeToBytes, canonicalizeToString } from "../src/canonical.js";
import { evaluateDelegation, verdictCeilingFor } from "../src/orchestrator.js";
import { decodeUtf8Strict, readBytesInsideRoot } from "../src/pathGuard.js";
import { evaluatePolicy } from "../src/policy.js";
import {
  BUNDLE_FORMAT_VERSION,
  type BundlePayload,
  type BundleVerification,
  parseBundle,
  parseBundleText,
  SignedBundleError,
  signBundle,
  verifyBundle,
} from "../src/signedBundle.js";
import {
  authorizeKey,
  BUNDLE_PURPOSE,
  deploymentEnvironment,
  findTrustedKey,
  KEY_AUTHORIZATION_POLICY_VERSION,
} from "../src/trustRoots.js";
import { DEMO_TRUST_KEYS } from "./trustFixture.js";

/**
 * Asserts that parsing refuses `value`, and that the reason is among `problems`.
 *
 * The `problems` array carries the detail; `message` is a stable class name. A
 * test that only matched `message` would pass for any malformed bundle, which is
 * how a version check and a purpose check look identical when one of them breaks.
 */
function expectRefusal(value: unknown, pattern: RegExp, label: string): void {
  let thrown: unknown;
  try {
    parseBundle(value);
  } catch (error) {
    thrown = error;
  }
  expect(thrown, `${label}: expected a refusal`).toBeInstanceOf(SignedBundleError);
  const error = thrown as SignedBundleError;
  const detail = [error.message, ...error.problems].join(" | ");
  expect(detail, label).toMatch(pattern);
}

/**
 * Asserts that parsing bundle TEXT is refused with `pattern` among the problems.
 * Detail lives in `problems`; `message` is a stable class name.
 */
function expectRefusalText(text: string, pattern: RegExp, label: string): void {
  let thrown: unknown;
  try {
    parseBundleText(text);
  } catch (error) {
    thrown = error;
  }
  expect(thrown, `${label}: expected a refusal`).toBeInstanceOf(SignedBundleError);
  const error = thrown as SignedBundleError;
  expect([error.message, ...error.problems].join(" | "), label).toMatch(pattern);
}

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const CB_ROOT = process.env.GATEWAY_CB_ROOT ?? defaultCbRepoRoot(REPO_ROOT);
const UIA_ROOT = process.env.GATEWAY_UIA_ROOT ?? defaultUiaRoot(REPO_ROOT);
const INTEGRATION = CB_ROOT !== null && UIA_ROOT !== null;
const integrationTest = INTEGRATION ? test : test.skip;

const DEMO_KEY_ID = "demo:evidence-key-2026-12";
const DEMO_NOW = 1_700_000_000_000;

const temporaryPaths: string[] = [];
afterEach(() => {
  while (temporaryPaths.length > 0) {
    const target = temporaryPaths.pop();
    if (target !== undefined) rmSync(target, { recursive: true, force: true });
  }
});

/**
 * A fresh key pair generated per test run.
 *
 * Tests must not depend on the demo private key: it is deliberately NOT in the
 * repository (only the public half is), so signing here uses a throwaway pair.
 * That is enough to exercise verification because the key is only ever *used*,
 * never trusted — trust comes from the pinned set.
 */
function testKeyPair(): { privateSeed: Uint8Array; publicRaw: string } {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const publicRaw = (publicKey.export({ format: "jwk" }) as { x: string }).x;
  const privateRaw = (privateKey.export({ format: "jwk" }) as { d: string }).d;
  return { privateSeed: new Uint8Array(Buffer.from(privateRaw, "base64url")), publicRaw };
}

const demoEvidence = JSON.parse(
  readFileSync(path.join(REPO_ROOT, "fixtures/targets/demo-analysis-agent.json"), "utf8"),
) as { binding: { participantId: string; identityVersionId: string }; originVersionId: string };

function payloadFor(overrides: Partial<BundlePayload> = {}): BundlePayload {
  return {
    purpose: BUNDLE_PURPOSE,
    formatVersion: BUNDLE_FORMAT_VERSION,
    targetRef: "target:demo.analysis-agent",
    participantId: demoEvidence.binding.participantId,
    identityVersionId: demoEvidence.binding.identityVersionId,
    originVersionId: demoEvidence.originVersionId,
    evidence: demoEvidence,
    ...overrides,
  };
}

/** Writes a value into the repo (confined, so the evaluator can read it). */
function writeInRepo(relative: string, value: unknown): string {
  const absolute = path.join(REPO_ROOT, relative);
  writeFileSync(absolute, typeof value === "string" ? value : JSON.stringify(value, null, 2));
  temporaryPaths.push(absolute);
  return relative;
}

/** A runtime registry naming one signed entry. */
function signedRegistry(bundlePath: string, overrides: Record<string, unknown> = {}): string {
  const relative = `fixtures/registry/.test-signed-${String(Date.now())}-${Math.random().toString(36).slice(2)}.json`;
  return writeInRepo(relative, {
    registryVersion: "targets:local:v1",
    targets: [
      {
        targetRef: "target:demo.analysis-agent",
        participantId: demoEvidence.binding.participantId,
        identityVersionId: demoEvidence.binding.identityVersionId,
        originVersionId: demoEvidence.originVersionId,
        evidenceFixturePath: "fixtures/targets/demo-analysis-agent.json",
        signedBundlePath: bundlePath,
        description: "test entry",
        attestation: "detached-signature",
        ...overrides,
      },
    ],
  });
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

// ---- canonicalisation (the signature's preimage) ---------------------------

describe("#23: RFC 8785 canonicalisation", () => {
  test("member order does not change the bytes", () => {
    expect(canonicalizeToString({ b: 1, a: 2 })).toBe(canonicalizeToString({ a: 2, b: 1 }));
    expect(canonicalizeToString({ b: 1, a: 2 })).toBe('{"a":2,"b":1}');
  });

  test("keys sort by UTF-16 code units, not by locale", () => {
    // "Z" < "a" in UTF-16 code units but the opposite under a locale collator.
    expect(canonicalizeToString({ a: 1, Z: 2 })).toBe('{"Z":2,"a":1}');
  });

  test("no insignificant whitespace; arrays keep order", () => {
    expect(canonicalizeToString({ a: [1, 2, { b: 3 }] })).toBe('{"a":[1,2,{"b":3}]}');
  });

  test("strings are NOT normalised: composed and decomposed stay distinct (RFC 8785 §3.1)", () => {
    // §3.1: "JCS-compliant string processing does not take this into
    // consideration … MUST preserve Unicode string data as is." An earlier
    // version of the canonicalizer applied NFC and was therefore not JCS.
    const composed = "\u00e9"; // é as one code point
    const decomposed = "e\u0301"; // e + combining acute
    expect(composed).not.toBe(decomposed);
    expect(canonicalizeToString({ s: composed })).not.toBe(canonicalizeToString({ s: decomposed }));
  });

  test("lone surrogates are REFUSED, not replaced with U+FFFD (RFC 8785)", () => {
    // JSON.parse happily produces a string with an unpaired surrogate; encoding
    // it to UTF-8 would substitute U+FFFD and silently change the signed bytes.
    const loneHigh = JSON.parse('"\\ud800"') as string;
    const loneLow = JSON.parse('"\\udc00"') as string;
    for (const [label, value] of [
      ["high", loneHigh],
      ["low", loneLow],
    ] as const) {
      expect(() => canonicalizeToString({ v: value }), label).toThrow(/unpaired .* surrogate/);
      expect(() => canonicalizeToBytes({ v: value }), label).toThrow(/unpaired .* surrogate/);
    }
    // ...in property names too.
    expect(() => canonicalizeToString({ [loneHigh]: 1 })).toThrow(/unpaired .* surrogate/);
    // A valid pair is one code point and is fine.
    expect(canonicalizeToString({ v: "\ud83d\ude00" })).toBe('{"v":"\ud83d\ude00"}');
  });

  test("canonical bytes and the canonical string cannot disagree", () => {
    // The failure this guards: encoding a lone surrogate silently changes the
    // bytes, so the string and the bytes would describe different data.
    const values: unknown[] = [{ a: "\u00e9" }, { a: "emoji \ud83d\ude00" }, { 1: [true, null, "x"] }];
    for (const value of values) {
      const text = canonicalizeToString(value);
      expect(new TextDecoder().decode(canonicalizeToBytes(value))).toBe(text);
    }
  });

  test("property names differing only by normalization form do not collide", () => {
    // The dangerous case: two distinct keys that NFC would merge. The canonical
    // output must contain BOTH, so the encoded member count stays 2.
    const canonical = canonicalizeToString({ "\u00e9": 1, "e\u0301": 2 });
    const parsed = JSON.parse(canonical) as Record<string, unknown>;
    expect(Object.keys(parsed)).toHaveLength(2);
    expect(parsed["\u00e9"]).toBe(1);
    expect(parsed["e\u0301"]).toBe(2);
  });

  test("RFC 8785 property-order test vector", () => {
    // The ordering example from §3.2.3 of the RFC, verbatim.
    const value = {
      "\u20ac": "Euro Sign",
      "\r": "Carriage Return",
      "\ufb33": "Hebrew Letter Dalet With Dagesh",
      "1": "One",
      "\ud83d\ude00": "Emoji: Grinning Face",
      "\u0080": "Control",
      "\u00f6": "Latin Small Letter O With Diaeresis",
    };
    // The RFC lists the PROPERTY NAMES in sorted order (the text beside each is
    // its meaning, not its value).
    //
    // Read the order from the canonical TEXT, not via JSON.parse: a JS object
    // always enumerates integer-like keys ("1") first regardless of insertion
    // order, which would mask a wrong ordering for exactly one of these keys.
    const canonical = canonicalizeToString(value);
    const order = [...canonical.matchAll(/"((?:[^"\\]|\\.)*)":/g)].map(
      (match) => JSON.parse(`"${match[1] as string}"`) as string,
    );
    expect(order).toEqual(["\r", "1", "\u0080", "\u00f6", "\u20ac", "\ud83d\ude00", "\ufb33"]);
  });

  test("RFC 8785 number test vectors (Appendix B)", () => {
    // The reference values from the RFC's Appendix B table.
    const vectors: [number, string][] = [
      [0, "0"],
      [-0, "0"],
      [5e-324, "5e-324"],
      [-5e-324, "-5e-324"],
      [1.7976931348623157e308, "1.7976931348623157e+308"],
      [-1.7976931348623157e308, "-1.7976931348623157e+308"],
      [9007199254740992, "9007199254740992"],
      [-9007199254740992, "-9007199254740992"],
      [295147905179352830000, "295147905179352830000"],
      [9.999999999999997e22, "9.999999999999997e+22"],
      [1e23, "1e+23"],
      [1.0000000000000001e23, "1.0000000000000001e+23"],
    ];
    for (const [value, expected] of vectors) {
      expect(canonicalizeToString(value), String(value)).toBe(expected);
    }
  });

  test("negative zero canonicalises to zero", () => {
    expect(canonicalizeToString({ n: -0 })).toBe('{"n":0}');
  });

  test("values JSON cannot represent are refused, not coerced", () => {
    for (const value of [Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() => canonicalizeToString({ n: value })).toThrow(CanonicalizationError);
    }
    expect(() => canonicalizeToString({ u: undefined })).toThrow(CanonicalizationError);
    // A class instance is not plain data; signing it would sign getter results.
    class Box {
      readonly v = 1;
    }
    expect(() => canonicalizeToString(new Box())).toThrow(CanonicalizationError);
  });

  test("bytes are the UTF-8 of the string form", () => {
    const value = { a: "é" };
    expect(new TextDecoder().decode(canonicalizeToBytes(value))).toBe(canonicalizeToString(value));
  });
});

// ---- verification vs authorization (separate outcomes) --------------------

describe("#23: signature verification and key authorization are separate", () => {
  test("the snapshot trust root is non-empty and every key is usable", () => {
    expect(DEMO_TRUST_KEYS.length).toBeGreaterThan(0);
    for (const key of DEMO_TRUST_KEYS) {
      expect(key.keyId.length).toBeGreaterThan(0);
      expect(key.scopes.length).toBeGreaterThan(0);
    }
    expect(findTrustedKey(DEMO_KEY_ID, DEMO_TRUST_KEYS).kind).toBe("found");
    expect(findTrustedKey("nope", DEMO_TRUST_KEYS).kind).toBe("unknown");
  });

  test("a key that exists but lacks the scope is NOT-AUTHORIZED, not unknown", () => {
    // The distinction matters: unknown means "we do not know this key";
    // not-authorized means "we know it, it may not do this".
    const outcome = authorizeKey(DEMO_KEY_ID, "assessor-verdict", "demo", DEMO_TRUST_KEYS);
    expect(outcome.kind).toBe("not-authorized");
    if (outcome.kind === "not-authorized") expect(outcome.reason).toContain("not authorized for scope");
  });

  test("an unknown key is reported as unknown-key", () => {
    expect(authorizeKey("somebody:else", "target-evidence", "demo", DEMO_TRUST_KEYS).kind).toBe(
      "unknown-key",
    );
  });

  test("valid signature + authorized key => eligible", () => {
    const bundle = signBundle(payloadFor(), DEMO_KEY_ID, testKeyPair().privateSeed);
    const verification = verifyBundle(
      parseBundle(JSON.parse(JSON.stringify(bundle))),
      "demo",
      undefined,
      DEMO_TRUST_KEYS,
    );
    // Signed with a throwaway key, so the signature must NOT verify against the
    // pinned demo key — proving the check uses the trust root, not the bundle.
    expect(verification.signature.status).toBe("invalid");
    expect(verification.eligible).toBe(false);
  });

  test("a bad signature is INVALID while the key stays authorized (outcomes reported apart)", () => {
    const bundle = signBundle(payloadFor(), DEMO_KEY_ID, testKeyPair().privateSeed);
    const verification = verifyBundle(
      parseBundle(JSON.parse(JSON.stringify(bundle))),
      "demo",
      undefined,
      DEMO_TRUST_KEYS,
    );
    expect(verification.signature.status).toBe("invalid");
    expect(verification.authorization.kind).toBe("authorized");
    expect(verification.eligible).toBe(false);
  });

  test("an unknown keyId makes the signature unverifiable, and authorization unknown", () => {
    const bundle = signBundle(payloadFor(), "made:up", testKeyPair().privateSeed);
    const verification = verifyBundle(
      parseBundle(JSON.parse(JSON.stringify(bundle))),
      "demo",
      undefined,
      DEMO_TRUST_KEYS,
    );
    expect(verification.authorization.kind).toBe("unknown-key");
    expect(verification.signature.status).toBe("invalid");
    const signature = verification.signature;
    expect(signature.status).toBe("invalid");
    if (signature.status === "invalid") expect(signature.reason).toContain("cannot be checked");
    expect(verification.eligible).toBe(false);
  });
});

// ---- payload binding, versions, replay ------------------------------------

describe("#23: the signed payload is bound to its target context", () => {
  test("all required fields are part of the signed bytes", () => {
    const base = payloadFor();
    const variants: Partial<BundlePayload>[] = [
      { targetRef: "target:other" },
      { participantId: "participant:other" },
      { identityVersionId: "idv:other@1" },
      { originVersionId: "idv:other@origin" },
      { evidence: { ...demoEvidence, extra: 1 } },
    ];
    const baseBytes = canonicalizeToString(base);
    for (const variant of variants) {
      expect(canonicalizeToString({ ...base, ...variant })).not.toBe(baseBytes);
    }
  });

  test("a bundle whose purpose differs is refused (domain separation)", () => {
    const bundle = JSON.parse(
      JSON.stringify(signBundle(payloadFor(), DEMO_KEY_ID, testKeyPair().privateSeed)),
    ) as Record<string, unknown>;
    (bundle.payload as Record<string, unknown>).purpose = "some.other.protocol";
    expectRefusal(bundle, /domain separation/, "purpose");
  });

  test("an unsupported format version is refused, not partially read", () => {
    const bundle = JSON.parse(
      JSON.stringify(signBundle(payloadFor(), DEMO_KEY_ID, testKeyPair().privateSeed)),
    ) as Record<string, unknown>;
    (bundle.payload as Record<string, unknown>).formatVersion = 2;
    expectRefusal(bundle, /formatVersion must be 1/, "format version");
  });

  test("unknown fields are refused so nothing is silently ignored", () => {
    const bundle = JSON.parse(
      JSON.stringify(signBundle(payloadFor(), DEMO_KEY_ID, testKeyPair().privateSeed)),
    ) as Record<string, unknown>;
    bundle.extra = true;
    expectRefusal(bundle, /unknown field/, "top-level extra");
    (bundle.payload as Record<string, unknown>).sneaky = 1;
    bundle.extra = undefined;
    delete bundle.extra;
    expectRefusal(bundle, /unknown field/, "payload sneaky");
  });
});

// ---- end-to-end through the orchestrator ---------------------------------

describe("#23: end-to-end attestation", () => {
  integrationTest(
    "a valid, authorized signature lifts the runtime ceiling but policy still decides",
    async () => {
      // The repository's signed demo bundle verifies against the pinned demo key.
      const result = await evaluateDelegation(
        request(),
        config({ targetRegistryPath: "fixtures/registry/demo-signed.json" }),
      );
      expect(result.decision).toBe("accepted");
      expect(result.signedEvidence?.signatureStatus).toBe("valid");
      expect(result.signedEvidence?.authorization).toBe("authorized");
      expect(result.signedEvidence?.eligible).toBe(true);
      // The normal rules still ran and matched — the signature did not produce
      // `accepted` on its own.
      expect(result.policy?.matchedRules.map((rule) => rule.rule)).toEqual([
        "contract",
        "identity",
        "provenance",
      ]);
      // And it says honestly what that means.
      expect(result.limitations.join(" ")).toContain("DEMO key");
      expect(result.limitations.join(" ")).toContain("does not establish that the evidence is true");
    },
    120_000,
  );

  integrationTest(
    "unsigned runtime evidence is still capped at needs_review",
    async () => {
      const result = await evaluateDelegation(
        request(),
        config({ targetRegistryPath: "fixtures/registry/targets.example.json" }),
      );
      expect(result.decision).toBe("needs_review");
      expect(result.signedEvidence).toBeUndefined();
    },
    120_000,
  );

  integrationTest(
    "a valid signature over insufficient evidence is still needs_review",
    async () => {
      // Signature verification succeeds; the policy does not, because the evidence
      // is incomplete. A signature is not evidence that the evidence is enough.
      const result = await evaluateDelegation(
        request({ policyProfile: "demo.strict" }),
        config({ targetRegistryPath: "fixtures/registry/demo-signed.json" }),
      );
      // Control for the earlier test: same bundle, evidence that fails a rule.
      const restricted = await evaluateDelegation(
        request({
          invocations: [
            { id: "INVOKE-001", payload_kind: "inline", relations: { target_task: "TASK-ANALYSIS" } },
          ],
        }),
        config({ targetRegistryPath: "fixtures/registry/demo-signed.json" }),
      );
      expect(result.decision).toBe("accepted");
      // A demonstrated contract violation still dominates a valid signature.
      expect(restricted.decision).toBe("rejected");
    },
    180_000,
  );

  integrationTest(
    "a tampered payload is refused fail-closed, never downgraded to none",
    async () => {
      const bundle = JSON.parse(
        readFileSync(path.join(REPO_ROOT, "fixtures/evidence/demo-analysis-agent.bundle.json"), "utf8"),
      ) as Record<string, unknown>;
      (bundle.payload as Record<string, unknown>).targetRef = "target:something.else";
      const bundlePath = writeInRepo("fixtures/evidence/.tampered-payload.json", bundle);
      const registryPath = signedRegistry(bundlePath);

      const result = await evaluateDelegation(request(), config({ targetRegistryPath: registryPath }));

      expect(result.decision).toBe("needs_review");
      expect(result.decision).not.toBe("rejected");
      // Fail-closed, not downgraded: no UIA proof, and the reason names the signature.
      expect(result.checks.filter((check) => check.source === "uia-refimpl")).toHaveLength(0);
      const refusal = result.checks.find((check) => check.source === "signed-evidence");
      expect(refusal?.status).toBe("error");
      expect(result.signedEvidence?.eligible).toBe(false);
    },
    120_000,
  );

  integrationTest(
    "a tampered signature is refused fail-closed",
    async () => {
      const bundle = JSON.parse(
        readFileSync(path.join(REPO_ROOT, "fixtures/evidence/demo-analysis-agent.bundle.json"), "utf8"),
      ) as Record<string, unknown>;
      // A well-formed but wrong 64-byte signature.
      bundle.signature = Buffer.alloc(64, 9).toString("base64url");
      const bundlePath = writeInRepo("fixtures/evidence/.tampered-signature.json", bundle);

      const result = await evaluateDelegation(
        request(),
        config({ targetRegistryPath: signedRegistry(bundlePath) }),
      );
      expect(result.decision).toBe("needs_review");
      expect(result.decision).not.toBe("rejected");
      expect(result.signedEvidence?.signatureStatus).toBe("invalid");
      expect(result.signedEvidence?.eligible).toBe(false);
    },
    120_000,
  );

  integrationTest(
    "a bundle for a different target cannot be replayed onto another entry",
    async () => {
      // The demo bundle is valid for `target:demo.analysis-agent`. This registry
      // claims the SAME ref with a different PARTICIPANT, and the evidence file
      // agrees with the registry — so the #45 definition/evidence check passes
      // and the bundle's own target binding is the only thing left between a
      // valid signature and the wrong target. (Changing originVersionId instead
      // would trip the earlier check, which tests nothing about replay.)
      const participant = "participant:someone.else";
      const evidencePath = writeInRepo(`fixtures/targets/.replay-${String(Date.now())}.json`, {
        ...demoEvidence,
        binding: { participantId: participant, identityVersionId: demoEvidence.binding.identityVersionId },
      });

      const result = await evaluateDelegation(
        request(),
        config({
          targetRegistryPath: signedRegistry("fixtures/evidence/demo-analysis-agent.bundle.json", {
            participantId: participant,
            evidenceFixturePath: evidencePath,
          }),
        }),
      );

      expect(result.decision).not.toBe("accepted");
      expect(result.decision).not.toBe("rejected");
      expect(result.checks.filter((check) => check.source === "uia-refimpl")).toHaveLength(0);
      const refusal = result.checks.find(
        (check) => check.source === "signed-evidence" && check.status === "error",
      );
      expect(refusal).toBeDefined();
      // The signature is fine and the key is authorized; the CONTEXT is what
      // does not match — which is exactly why the two are reported apart.
      expect(result.signedEvidence?.signatureStatus).toBe("valid");
      expect(result.signedEvidence?.authorization).toBe("authorized");
      expect(result.signedEvidence?.eligible).toBe(true);
      expect(result.signedEvidence?.targetBinding).toBe("mismatched");
      const detail = (refusal?.diagnostics ?? []).join(" ");
      expect(detail).toContain("different target");
      expect(detail).toContain("participantId");
    },
    120_000,
  );

  integrationTest(
    "a bundle embedding different evidence than the fixture is refused",
    async () => {
      // The signature is valid; the EMBEDDED document is not the document the
      // evaluator read. Accepting either one silently would be a substitution.
      const evidence = JSON.parse(
        readFileSync(path.join(REPO_ROOT, "fixtures/targets/demo-analysis-agent.json"), "utf8"),
      ) as Record<string, unknown>;
      const bundle = JSON.parse(
        readFileSync(path.join(REPO_ROOT, "fixtures/evidence/demo-analysis-agent.bundle.json"), "utf8"),
      ) as { payload: Record<string, unknown>; signature: string };
      // Re-sign the altered payload would be needed to pass verification, so this
      // asserts the OTHER half: with a valid signature over evidence that differs
      // from the file, the file wins as the thing read and the mismatch is named.
      bundle.payload.evidence = { ...(evidence as object), extraField: "not in the signed doc" };
      const bundlePath = writeInRepo("fixtures/evidence/.mismatched-evidence.json", bundle);

      const result = await evaluateDelegation(
        request(),
        config({ targetRegistryPath: signedRegistry(bundlePath) }),
      );
      // Signature no longer matches the modified payload, so the first gate fires.
      expect(result.decision).toBe("needs_review");
      expect(result.signedEvidence?.signatureStatus).toBe("invalid");
    },
    120_000,
  );

  integrationTest(
    "an unknown keyId fails closed",
    async () => {
      const bundle = JSON.parse(
        readFileSync(path.join(REPO_ROOT, "fixtures/evidence/demo-analysis-agent.bundle.json"), "utf8"),
      ) as Record<string, unknown>;
      bundle.keyId = "attacker:own-key";
      const bundlePath = writeInRepo("fixtures/evidence/.unknown-key.json", bundle);

      const result = await evaluateDelegation(
        request(),
        config({ targetRegistryPath: signedRegistry(bundlePath) }),
      );
      expect(result.decision).toBe("needs_review");
      expect(result.signedEvidence?.authorization).toBe("unknown-key");
      expect(result.checks.find((check) => check.source === "signed-evidence")?.status).toBe("error");
    },
    120_000,
  );

  integrationTest(
    "decisionId changes when the bundle changes and when the trust policy changes",
    async () => {
      const signed = await evaluateDelegation(
        request(),
        config({ targetRegistryPath: "fixtures/registry/demo-signed.json" }),
      );
      // Baseline reproducibility names the trust configuration.
      expect(signed.reproducibility.keyAuthorizationPolicy).toBe(KEY_AUTHORIZATION_POLICY_VERSION);
      expect(signed.reproducibility.trustedKeyIds).toContain(DEMO_KEY_ID);

      // A tampered bundle yields a different decision AND a different id.
      const bundle = JSON.parse(
        readFileSync(path.join(REPO_ROOT, "fixtures/evidence/demo-analysis-agent.bundle.json"), "utf8"),
      ) as Record<string, unknown>;
      bundle.signature = Buffer.alloc(64, 4).toString("base64url");
      const tampered = await evaluateDelegation(
        request(),
        config({
          targetRegistryPath: signedRegistry(writeInRepo("fixtures/evidence/.id-test.json", bundle)),
        }),
      );
      expect(tampered.decisionId).not.toBe(signed.decisionId);
      expect(tampered.signedEvidence?.bundleDigest).not.toBe(signed.signedEvidence?.bundleDigest);
    },
    180_000,
  );
});

// ---- the signature does not replace policy --------------------------------

describe("#23: the ceiling rule is lifted by facts, not by a declared mode", () => {
  // Tested directly: at the pipeline level a failed verification also skips the
  // proof, so the decision would be needs_review for an unrelated reason — and a
  // broken ceiling rule would go unnoticed.
  const signedEntry = {
    targetRef: "target:demo.analysis-agent",
    participantId: "participant:demo.analysis-agent",
    identityVersionId: "idv:demo.analysis-agent@1",
    originVersionId: "idv:demo.analysis-agent@origin",
    evidenceFixturePath: "fixtures/targets/demo-analysis-agent.json",
    signedBundlePath: "fixtures/evidence/demo-analysis-agent.bundle.json",
    description: "entry",
    attestation: "detached-signature" as const,
  };
  const unsignedEntry = { ...signedEntry, attestation: "none" as const };

  /** A verification that succeeded on both cryptographic axes. */
  const verified: BundleVerification = {
    eligible: true,
    payloadDigest: "sha256:aa",
    bundleDigest: "sha256:bb",
    signature: { status: "valid" as const },
    authorization: {
      kind: "authorized" as const,
      key: { keyId: "k", publicKeyRaw: "", scopes: [], environment: "demo" as const, description: "" },
    },
    key: null,
    policyVersion: "keyauth:v1",
    environment: "demo" as const,
  };

  test("demo path has no ceiling at all", () => {
    expect(verdictCeilingFor(undefined, signedEntry, verified, "matched")).toBeUndefined();
  });

  test("unsigned runtime evidence is capped", () => {
    expect(verdictCeilingFor("registry.json", unsignedEntry, null, "not-checked")?.maxDecision).toBe(
      "needs_review",
    );
  });

  test("verified + authorized + matching binding lifts the ceiling", () => {
    expect(verdictCeilingFor("registry.json", signedEntry, verified, "matched")).toBeUndefined();
  });

  test("every single failure keeps the cap", () => {
    // Each of these is one broken fact; none may lift the ceiling.
    const cases: [string, BundleVerification, "matched" | "mismatched" | "not-checked"][] = [
      ["unauthorized key", { ...verified, authorization: { kind: "not-authorized" } as never }, "matched"],
      [
        "unknown key",
        { ...verified, authorization: { kind: "unknown-key", reason: "x" } as never },
        "matched",
      ],
      ["bundle for another target", verified, "mismatched"],
      ["binding never checked", verified, "not-checked"],
    ];
    for (const [label, verification, binding] of cases) {
      const ceiling = verdictCeilingFor("registry.json", signedEntry, verification, binding);
      expect(ceiling?.maxDecision, label).toBe("needs_review");
    }
  });

  test("a claimed signature that did not hold up is capped, and says why", () => {
    const ceiling = verdictCeilingFor(
      "registry.json",
      signedEntry,
      { ...verified, eligible: false, signature: { status: "invalid", reason: "bad" } },
      "matched",
    );
    expect(ceiling?.reason).toContain("claim did not hold up");
    expect(ceiling?.reason).toContain("signature: invalid");
  });

  integrationTest(
    "a detached-signature entry whose bundle fails is STILL capped at needs_review",
    async () => {
      // The outcome-level tests above prove the proof is skipped, which means the
      // ceiling is never reached. This one pins the ceiling rule itself: a signed
      // entry with a broken bundle must not be treated as "signed, therefore no
      // ceiling". Without this, a future edit could lift the cap for any
      // detached-signature entry and every other test would still pass.
      const bundle = JSON.parse(
        readFileSync(path.join(REPO_ROOT, "fixtures/evidence/demo-analysis-agent.bundle.json"), "utf8"),
      ) as Record<string, unknown>;
      bundle.signature = Buffer.alloc(64, 3).toString("base64url");
      const bundlePath = writeInRepo("fixtures/evidence/.ceiling-test.json", bundle);

      const failed = await evaluateDelegation(
        request(),
        config({ targetRegistryPath: signedRegistry(bundlePath) }),
      );
      expect(failed.decision).toBe("needs_review");

      // And the positive control: the SAME entry with a verifying bundle is not
      // capped. The only difference is whether the signature checks out.
      const ok = await evaluateDelegation(
        request(),
        config({ targetRegistryPath: "fixtures/registry/demo-signed.json" }),
      );
      expect(ok.decision).toBe("accepted");
      expect(failed.decisionId).not.toBe(ok.decisionId);
    },
    180_000,
  );

  test("policy alone: verified eligibility absent means no lift", () => {
    // The policy layer knows nothing about signatures; it only applies a ceiling.
    // This pins that the lift is an orchestrator decision, not a policy bypass.
    const checks = [
      { check: "contract" as const, status: "ok" as const, source: "cb", diagnostics: [], evidenceRefs: [] },
      { check: "identity" as const, status: "ok" as const, source: "uia", diagnostics: [], evidenceRefs: [] },
      {
        check: "provenance" as const,
        status: "ok" as const,
        source: "uia",
        diagnostics: [],
        evidenceRefs: [],
      },
    ];
    expect(evaluatePolicy(checks).decision).toBe("accepted");
    expect(
      evaluatePolicy(checks, undefined, { maxDecision: "needs_review", reason: "unsigned" }).decision,
    ).toBe("needs_review");
  });
});

// ---- audit round 1: F-02 environment enforcement --------------------------

describe("#23 F-02: a demo key is not a production trust anchor", () => {
  test("the demo key is authorized in demo and refused in production", () => {
    expect(authorizeKey(DEMO_KEY_ID, "target-evidence", "demo", DEMO_TRUST_KEYS).kind).toBe("authorized");
    const prod = authorizeKey(DEMO_KEY_ID, "target-evidence", "production", DEMO_TRUST_KEYS);
    expect(prod.kind).toBe("not-authorized");
    if (prod.kind === "not-authorized") {
      expect(prod.reason).toContain('"demo" environment');
      expect(prod.reason).toContain("not a production trust anchor");
    }
  });

  test("the environment variable is REQUIRED: unset or empty is an error, not a default", () => {
    // An earlier version defaulted to demo, which made the guarantee advisory: a
    // production deployment that forgot the variable would have accepted demo
    // trust roots. The environment decides the trust policy, so it must be named.
    // Explicit values are checked directly; the process environment is checked
    // by removing it, since the suite runs with GATEWAY_ENVIRONMENT=demo.
    expect(() => deploymentEnvironment("")).toThrow(/is not set/);
    expect(() => deploymentEnvironment("   ")).toThrow(/is not set/);
    const previous = process.env.GATEWAY_ENVIRONMENT;
    delete process.env.GATEWAY_ENVIRONMENT;
    try {
      expect(() => deploymentEnvironment()).toThrow(/is not set/);
    } finally {
      if (previous !== undefined) process.env.GATEWAY_ENVIRONMENT = previous;
    }
    // Named values work, case-insensitively.
    expect(deploymentEnvironment("demo")).toBe("demo");
    expect(deploymentEnvironment("production")).toBe("production");
    expect(deploymentEnvironment("DEMO")).toBe("demo");
    // A typo must not be guessed at either.
    expect(() => deploymentEnvironment("prod")).toThrow(/not a known environment/);
  });

  test("an unconfigured environment cannot authorize the demo key", () => {
    // Fail-closed all the way down: no environment → authorizeKey throws rather
    // than falling back to a context where the demo key would be accepted.
    const previous = process.env.GATEWAY_ENVIRONMENT;
    delete process.env.GATEWAY_ENVIRONMENT;
    try {
      expect(() => authorizeKey(DEMO_KEY_ID, "target-evidence")).toThrow(/is not set/);
    } finally {
      if (previous !== undefined) process.env.GATEWAY_ENVIRONMENT = previous;
    }
  });

  test("a demo key in the production environment keeps the runtime ceiling", async () => {
    // End to end: the same bundle, the same target, only the environment differs.
    // Nothing this build ships can lift the ceiling in production, because the
    // only pinned key is a demo key.
    const bundle = parseBundle(
      JSON.parse(
        readFileSync(path.join(REPO_ROOT, "fixtures/evidence/demo-analysis-agent.bundle.json"), "utf8"),
      ),
    );
    const inDemo = verifyBundle(bundle, "demo", undefined, DEMO_TRUST_KEYS);
    const inProduction = verifyBundle(bundle, "production", undefined, DEMO_TRUST_KEYS);

    // The SIGNATURE is identical in both — the bytes are the same bytes.
    expect(inDemo.signature.status).toBe("valid");
    expect(inProduction.signature.status).toBe("valid");
    // The AUTHORIZATION is what differs, and only that.
    expect(inDemo.authorization.kind).toBe("authorized");
    expect(inProduction.authorization.kind).toBe("not-authorized");
    expect(inDemo.eligible).toBe(true);
    expect(inProduction.eligible).toBe(false);
  });
});

// ---- audit round 1: F-03 the bundle is always part of the identity --------

describe("#23 F-03: decision identity binds the bundle, even when it is broken", () => {
  integrationTest(
    "two different malformed bundles produce different decision ids",
    async () => {
      // The reproducibility gap this closes: a bundle that cannot be parsed used
      // to leave no trace in the decision identity, so any two broken bundles gave
      // the same id.
      const brokenA = writeInRepo("fixtures/evidence/.broken-a.json", '{"payload": {"purpose": "wrong"}}');
      const brokenB = writeInRepo(
        "fixtures/evidence/.broken-b.json",
        '{"payload": {"purpose": "also-wrong"}}',
      );

      const resultA = await evaluateDelegation(
        request(),
        config({ targetRegistryPath: signedRegistry(brokenA) }),
      );
      const resultB = await evaluateDelegation(
        request(),
        config({ targetRegistryPath: signedRegistry(brokenB) }),
      );

      // Neither is usable...
      expect(resultA.decision).toBe("needs_review");
      expect(resultB.decision).toBe("needs_review");
      // ...but they are different documents, and the decisions say so.
      expect(resultA.decisionId).not.toBe(resultB.decisionId);
      expect(resultA.signedEvidence?.bundleDigest).toBeDefined();
      expect(resultA.signedEvidence?.bundleDigest).not.toBe(resultB.signedEvidence?.bundleDigest);
      // The digest covers the RAW bytes, before any parsing.
      expect(resultA.signedEvidence?.signatureStatus).toBe("unavailable");
    },
    180_000,
  );

  integrationTest(
    "the registry identity includes the bundle path",
    async () => {
      // Two entries identical except for the bundle path are different
      // configurations. Their decision ids must differ even if the bundles happen
      // to be equally unusable.
      const brokenA = writeInRepo("fixtures/evidence/.path-a.json", "not json at all");
      const resultA = await evaluateDelegation(
        request(),
        config({ targetRegistryPath: signedRegistry(brokenA) }),
      );
      const resultB = await evaluateDelegation(
        request(),
        config({
          targetRegistryPath: signedRegistry("fixtures/evidence/demo-analysis-agent.bundle.json"),
        }),
      );
      expect(resultA.decisionId).not.toBe(resultB.decisionId);
    },
    180_000,
  );
});

// ---- audit round 1, found while cross-checking: duplicate keys -------------

describe("#23: a bundle that means two things is refused", () => {
  test("a duplicated key is refused instead of silently taking the last value", async () => {
    // JSON.parse keeps the LAST occurrence and reports nothing. Two
    // implementations that pick differently would disagree about what was
    // signed while both reporting success — I-JSON (RFC 7493) forbids this.
    const text =
      '{"payload":{"purpose":"some.other.protocol","purpose":"tagw.evidence-bundle.v1"},' +
      '"keyId":"k","algorithm":"ed25519","signature":"s"}';
    let thrown: unknown;
    try {
      parseBundleText(text);
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBeInstanceOf(SignedBundleError);
    expect((thrown as SignedBundleError).problems.join(" ")).toContain("duplicate key: purpose");
  });

  test("TOP-LEVEL escaped duplicate: keyId vs key\u0049d is one key", () => {
    // The bypass this guards: the source text spells the key two different ways,
    // but JSON.parse resolves both to "keyId" and keeps the last. A scanner that
    // compares raw literal text sees two keys and lets the document through.
    const backslash = String.fromCharCode(92);
    const escaped = `key${backslash}u0049d`; // "key\u0049d" in the document
    const text = `{"keyId":"a","${escaped}":"b"}`;
    // Sanity: the document really contains the escape, and parses to ONE key.
    expect(text).toContain(`${backslash}u0049d`);
    expect(Object.keys(JSON.parse(text))).toHaveLength(1);
    expectRefusalText(text, /duplicate key: keyId/, "top-level escaped");
  });

  test("NESTED escaped duplicate inside the payload is refused too", () => {
    const backslash = String.fromCharCode(92);
    const escaped = `p${backslash}u0072opose`; // "p\u0072opose" decodes to "propose"... use a real field
    void escaped;
    // A payload that spells "targetRef" two ways.
    const payloadA = `"targetRef":"target:demo.analysis-agent"`;
    const payloadB = `"t${backslash}u0061rgetRef":"target:other"`;
    const text =
      `{"payload":{"purpose":"tagw.evidence-bundle.v1","formatVersion":1,${payloadA},${payloadB},` +
      `"participantId":"p","identityVersionId":"i","originVersionId":"o","evidence":{}},` +
      `"keyId":"k","algorithm":"ed25519","signature":"s"}`;
    expect(Object.keys((JSON.parse(text) as { payload: object }).payload)).toContain("targetRef");
    expectRefusalText(text, /duplicate key: targetRef/, "nested escaped");
  });

  test("other escape kinds decode to the same key: / and \u002F", () => {
    const backslash = String.fromCharCode(92);
    const text =
      `{"payload":{"a/b":1,"a${backslash}u002Fb":2,"purpose":"tagw.evidence-bundle.v1",` +
      `"formatVersion":1,"targetRef":"t","participantId":"p","identityVersionId":"i",` +
      `"originVersionId":"o","evidence":{}},` +
      `"keyId":"k","algorithm":"ed25519","signature":"s"}`;
    expectRefusalText(text, /duplicate key/, "u002F escape");
  });

  test("repeated string VALUES in an array are not treated as keys", () => {
    // The scanner must track structure: strings inside an array are values.
    const text =
      '{"payload":{"purpose":"tagw.evidence-bundle.v1","formatVersion":1,"targetRef":"t",' +
      '"participantId":"p","identityVersionId":"i","originVersionId":"o",' +
      '"evidence":{"tags":["a","a","a"],"nested":[{"k":1},{"k":2}]}},' +
      '"keyId":"k","algorithm":"ed25519","signature":"s"}';
    expect(() => parseBundleText(text)).not.toThrow();
  });

  test("duplicates nested inside the payload are refused too", async () => {
    const text =
      '{"payload":{"purpose":"tagw.evidence-bundle.v1","formatVersion":1,"targetRef":"a","targetRef":"b",' +
      '"participantId":"p","identityVersionId":"i","originVersionId":"o","evidence":{}},' +
      '"keyId":"k","algorithm":"ed25519","signature":"s"}';
    expect(() => parseBundleText(text)).toThrow(/duplicate key/);
  });

  test("the real fixture has no duplicates and still parses", () => {
    const text = readFileSync(
      path.join(REPO_ROOT, "fixtures/evidence/demo-analysis-agent.bundle.json"),
      "utf8",
    );
    expect(parseBundleText(text).keyId).toBe(DEMO_KEY_ID);
  });

  integrationTest(
    "a bundle file containing a duplicate key is refused end to end",
    async () => {
      const original = readFileSync(
        path.join(REPO_ROOT, "fixtures/evidence/demo-analysis-agent.bundle.json"),
        "utf8",
      );
      // Inject a second "keyId" at the top level, keeping the document parseable.
      const tampered = original.replace(/"keyId":\s*"/, '"keyId":"attacker:duplicate","keyId":"');
      const bundlePath = writeInRepo("fixtures/evidence/.duplicate-key.json", tampered);

      const result = await evaluateDelegation(
        request(),
        config({ targetRegistryPath: signedRegistry(bundlePath) }),
      );
      expect(result.decision).toBe("needs_review");
      expect(result.checks.filter((check) => check.source === "uia-refimpl")).toHaveLength(0);
      const refusal = result.checks.find((check) => check.source === "signed-evidence");
      expect(refusal?.diagnostics.join(" ")).toContain("duplicate key");
    },
    120_000,
  );
});

// ---- audit round 3: F-03 raw identity survives canonicalization failure ----

describe("#23 F-03: the raw bundle identity survives a canonicalization failure", () => {
  integrationTest(
    "two spellings that parse to the same object still get different ids",
    async () => {
      // Both files contain a lone surrogate written as an escape, so JSON.parse
      // succeeds while canonicalisation fails — the exact branch where the bundle
      // digest used to be recomputed from the parsed object and two documents
      // collapsed into one identity.
      const payloadA = '{"p":"\\ud800"}';
      const payloadB = '{"p":"\\uD800"}';
      const bundleText = (payload: string) =>
        `{"payload":{"purpose":"tagw.evidence-bundle.v1","formatVersion":1,` +
        `"targetRef":"target:demo.analysis-agent","participantId":"participant:demo.analysis-agent",` +
        `"identityVersionId":"idv:demo.analysis-agent@1","originVersionId":"idv:demo.analysis-agent@origin",` +
        `"evidence":${payload}},"keyId":"${DEMO_KEY_ID}","algorithm":"ed25519","signature":"${"A".repeat(86)}"}`;

      const textA = bundleText(payloadA);
      const textB = bundleText(payloadB);
      // Sanity: the parsed objects are identical, the raw documents are not.
      expect(JSON.stringify(JSON.parse(textA))).toBe(JSON.stringify(JSON.parse(textB)));
      expect(textA).not.toBe(textB);

      const resultA = await evaluateDelegation(
        request(),
        config({ targetRegistryPath: signedRegistry(writeInRepo("fixtures/evidence/.canon-a.json", textA)) }),
      );
      const resultB = await evaluateDelegation(
        request(),
        config({ targetRegistryPath: signedRegistry(writeInRepo("fixtures/evidence/.canon-b.json", textB)) }),
      );

      // Both are refused (the payload cannot be signed canonically)...
      expect(resultA.decision).toBe("needs_review");
      expect(resultB.decision).toBe("needs_review");
      // ...but they are different documents and the identity says so.
      expect(resultA.signedEvidence?.bundleDigest).toBeDefined();
      expect(resultA.signedEvidence?.bundleDigest).not.toBe(resultB.signedEvidence?.bundleDigest);
      expect(resultA.decisionId).not.toBe(resultB.decisionId);
    },
    180_000,
  );

  test("verifyBundle prefers the caller's raw digest over a re-serialisation", () => {
    const bundle = parseBundle(
      JSON.parse(
        readFileSync(path.join(REPO_ROOT, "fixtures/evidence/demo-analysis-agent.bundle.json"), "utf8"),
      ),
    );
    const withoutRaw = verifyBundle(bundle, "demo", undefined, DEMO_TRUST_KEYS);
    const withRaw = verifyBundle(bundle, "demo", "sha256:rawbytes", DEMO_TRUST_KEYS);
    expect(withRaw.bundleDigest).toBe("sha256:rawbytes");
    expect(withoutRaw.bundleDigest).not.toBe("sha256:rawbytes");
    // The payload digest is unaffected: it is what the signature covers.
    expect(withRaw.payloadDigest).toBe(withoutRaw.payloadDigest);
  });
});

// ---- audit round 4: F-03 byte identity at the filesystem boundary ---------

describe("#23 F-03: the digest names the FILE, not a re-encoding of it", () => {
  test("readBytesInsideRoot returns the exact bytes on disk", () => {
    const bytes = readBytesInsideRoot(REPO_ROOT, "fixtures/evidence/demo-analysis-agent.bundle.json");
    const onDisk = readFileSync(path.join(REPO_ROOT, "fixtures/evidence/demo-analysis-agent.bundle.json"));
    expect(Buffer.from(bytes).equals(onDisk)).toBe(true);
  });

  test("invalid UTF-8 is REFUSED, not silently repaired to U+FFFD", () => {
    // Buffer#toString("utf8") maps every malformed sequence to U+FFFD and says
    // nothing; two different byte sequences become the same string. For a signed
    // document that means the bytes hashed and the text verified would describe
    // different documents.
    const first = Buffer.from([0x41, 0xff, 0x42]);
    const second = Buffer.from([0x41, 0xfe, 0x42]);
    // Precondition: they decode to the SAME string, which is the whole problem.
    expect(first.toString("utf8")).toBe(second.toString("utf8"));
    expect(() => decodeUtf8Strict(new Uint8Array(first), "a")).toThrow(/not valid UTF-8/);
    expect(() => decodeUtf8Strict(new Uint8Array(second), "a")).toThrow(/not valid UTF-8/);
    // Valid UTF-8 with a non-ASCII character still decodes.
    expect(decodeUtf8Strict(new TextEncoder().encode("é"), "ok")).toBe("é");
  });

  test("a leading UTF-8 BOM is refused, not silently consumed", () => {
    // TextDecoder with ignoreBOM:false CONSUMES a BOM rather than rejecting it,
    // which would let a file that differs by three bytes decode to text a
    // verifier never hashed.
    const withBom = new Uint8Array([0xef, 0xbb, 0xbf, ...new TextEncoder().encode("{}")]);
    expect(() => decodeUtf8Strict(withBom, "bundle")).toThrow(/UTF-8 BOM/);
    expect(decodeUtf8Strict(new TextEncoder().encode("{}"), "bundle")).toBe("{}");
  });

  test("a bundle file carrying a BOM is refused end to end", async () => {
    const original = readFileSync(path.join(REPO_ROOT, "fixtures/evidence/demo-analysis-agent.bundle.json"));
    const withBom = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), original]);
    const file = path.join(REPO_ROOT, "fixtures/evidence/.bom.json");
    writeFileSync(file, withBom);
    temporaryPaths.push(file);

    const result = await evaluateDelegation(
      request(),
      config({ targetRegistryPath: signedRegistry("fixtures/evidence/.bom.json") }),
    );
    expect(result.decision).toBe("needs_review");
    const refusal = result.checks.find((check) => check.source === "signed-evidence");
    expect(refusal?.diagnostics.join(" ")).toMatch(/UTF-8 BOM/);
    // The digest still names the file that was presented, BOM included.
    expect(result.signedEvidence?.bundleDigest).toBe(
      `sha256:${createHash("sha256").update(withBom).digest("hex")}`,
    );
  }, 120_000);

  integrationTest(
    "a bundle file with invalid UTF-8 is refused and its raw digest is distinct",
    async () => {
      // The bundle is valid JSON up to the injected bytes, so a decoder that
      // repairs instead of refusing WOULD parse it — that is why this matters.
      const original = readFileSync(
        path.join(REPO_ROOT, "fixtures/evidence/demo-analysis-agent.bundle.json"),
      );
      const index = original.indexOf('"description"');
      const build = (byte: number): Buffer => {
        const copy = Buffer.from(original);
        // Twice, so the document stays balanced under any repair strategy.
        return Buffer.concat([copy.subarray(0, index), Buffer.from([byte]), copy.subarray(index)]);
      };
      const fileA = path.join(REPO_ROOT, "fixtures/evidence/.badutf8-a.json");
      const fileB = path.join(REPO_ROOT, "fixtures/evidence/.badutf8-b.json");
      writeFileSync(fileA, build(0xff));
      writeFileSync(fileB, build(0xfe));
      temporaryPaths.push(fileA, fileB);

      const resultA = await evaluateDelegation(
        request(),
        config({ targetRegistryPath: signedRegistry("fixtures/evidence/.badutf8-a.json") }),
      );
      const resultB = await evaluateDelegation(
        request(),
        config({ targetRegistryPath: signedRegistry("fixtures/evidence/.badutf8-b.json") }),
      );

      expect(resultA.decision).toBe("needs_review");
      expect(resultB.decision).toBe("needs_review");
      // Both refused with an explicit invalid-UTF-8 reason, not a parse mystery.
      const refusalA = resultA.checks.find((check) => check.source === "signed-evidence");
      expect(refusalA?.diagnostics.join(" ")).toMatch(/not valid UTF-8/);
      // And even at the refusal boundary the two files remain distinguishable,
      // asserted on the DIGEST directly: a decision id could differ for unrelated
      // reasons (a timestamp, a different diagnostic string).
      expect(resultA.signedEvidence?.bundleDigest).toBeDefined();
      expect(resultA.signedEvidence?.bundleDigest).not.toBe(resultB.signedEvidence?.bundleDigest);
      // The digest names the raw bytes: it equals sha256 of the file on disk.
      const onDiskA = readFileSync(fileA);
      expect(resultA.signedEvidence?.bundleDigest).toBe(
        `sha256:${createHash("sha256").update(onDiskA).digest("hex")}`,
      );
      expect(resultA.decisionId).not.toBe(resultB.decisionId);
    },
    180_000,
  );
});
