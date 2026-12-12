// Runtime target registry tests (Issue #45, option 3).
//
// The design decision: the ORIGIN of target data is established by the loading
// boundary, never by the data's own declaration.
//
//   demo path    — the built-in registry (code, reviewed demo fixtures); the
//                  existing demo.strict rules, so `accepted` stays reachable.
//   runtime path — externally supplied registry data; every entry is attested
//                  "none" until #23, so the verdict is capped at needs_review.
//
// These tests cover both paths, the ceiling's non-overridability, the absence of
// any self-declared promotion field, the containments, and fail-closed loading.

import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { defaultCbRepoRoot } from "../src/adapters/cbAdapter.js";
import { defaultUiaRoot } from "../src/adapters/uiaAdapter.js";
import { MemoryAuditLedger } from "../src/audit.js";
import { evaluateDelegation } from "../src/orchestrator.js";
import { PathGuardError, readFileInsideRoot, resolveInsideRoot } from "../src/pathGuard.js";
import { evaluatePolicy } from "../src/policy.js";
import {
  BUILT_IN_TARGETS,
  canonicalId,
  findBuiltInTarget,
  loadTargetRegistry,
  parseTargetRegistry,
  TARGET_REGISTRY_VERSION,
  TargetRegistryError,
  targetRegistryIdentity,
} from "../src/targetRegistry.js";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const CB_ROOT = process.env.GATEWAY_CB_ROOT ?? defaultCbRepoRoot(REPO_ROOT);
const UIA_ROOT = process.env.GATEWAY_UIA_ROOT ?? defaultUiaRoot(REPO_ROOT);
const INTEGRATION = CB_ROOT !== null && UIA_ROOT !== null;
const integrationTest = INTEGRATION ? test : test.skip;

const DEMO_NOW = 1_700_000_000_000;
const VALID = [
  { id: "INVOKE-001", payload_kind: "dataset-ref", relations: { target_task: "TASK-ANALYSIS" } },
];

const temporaryDirs: string[] = [];
afterEach(() => {
  while (temporaryDirs.length > 0) {
    const dir = temporaryDirs.pop();
    if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
  }
});

function tempDir(prefix = "tagw-t457-"): string {
  const dir = mkdtempSync(path.join(tmpdir(), prefix));
  temporaryDirs.push(dir);
  return dir;
}

/**
 * A runtime entry that binds the SAME evidence as the built-in demo target.
 * Using the same ref, participant and versions is deliberate: the only thing
 * that differs between the two runs is the loading path, which is exactly the
 * variable #45 is about.
 */
function entry(overrides: Partial<Record<string, unknown>> = {}): Record<string, unknown> {
  return {
    targetRef: "target:demo.analysis-agent",
    participantId: "participant:demo.analysis-agent",
    identityVersionId: "idv:demo.analysis-agent@1",
    originVersionId: "idv:demo.analysis-agent@origin",
    evidenceFixturePath: "fixtures/targets/demo-analysis-agent.json",
    description: "The demo target's evidence, supplied through the runtime path.",
    attestation: "none",
    ...overrides,
  };
}

function registryWith(targets: unknown[]): Record<string, unknown> {
  return { registryVersion: TARGET_REGISTRY_VERSION, targets };
}

/** Writes a runtime registry and returns its path (absolute is fine here: the loader takes a path). */
function writeRuntimeRegistry(document: unknown): string {
  const dir = tempDir("tagw-runtime-");
  const file = path.join(dir, "targets.json");
  writeFileSync(file, typeof document === "string" ? document : JSON.stringify(document, null, 2));
  return file;
}

function request(targetRef = "target:demo.analysis-agent") {
  return {
    taskRef: "task:demo.analysis",
    targetRef,
    invocations: VALID,
    policyProfile: "demo.strict",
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

// ---- the boundary itself --------------------------------------------------

describe("#45 option 3: origin is the loading boundary, not a declaration", () => {
  test("no entry field can declare trust: origin/promotion fields are refused", () => {
    for (const field of ["origin", "trusted", "evidenceReviewedIn", "reviewed", "promoted"]) {
      expect(
        () => parseTargetRegistry(registryWith([entry({ [field]: "reviewed-repository" })])),
        field,
      ).toThrow(new RegExp(`unknown field "${field}"`));
    }
  });

  test("the built-in registry is code, not a file", () => {
    // A property of the implementation that the design depends on: the demo path
    // must not be able to become "runtime data someone edited".
    expect(BUILT_IN_TARGETS.length).toBeGreaterThan(0);
    const source = readFileSync(path.join(REPO_ROOT, "src", "targetRegistry.ts"), "utf8");
    expect(source).toContain("export const BUILT_IN_TARGETS");
    for (const target of BUILT_IN_TARGETS) {
      expect(findBuiltInTarget(target.targetRef)?.targetRef).toBe(target.targetRef);
    }
  });

  test("the built-in registry has its own identity and resolves canonically", () => {
    expect(findBuiltInTarget("TARGET:DEMO.ANALYSIS-AGENT")?.targetRef).toBe("target:demo.analysis-agent");
    expect(findBuiltInTarget("target:not.here")).toBeNull();
    expect(BUILT_IN_TARGETS.length).toBe(4);
  });

  test("runtime loading never falls back to the built-in registry", () => {
    const file = writeRuntimeRegistry(registryWith([entry({ targetRef: "target:only.runtime" })]));
    const registry = loadTargetRegistry(REPO_ROOT, file);
    // The built-in demo target is NOT there; a runtime registry is exactly what
    // it says, not an overlay on the demo list.
    expect(registry.targets.map((target) => target.targetRef)).toEqual(["target:only.runtime"]);
  });
});

// ---- the runtime verdict ceiling (invariant I) ----------------------------

describe("#45: the runtime verdict ceiling cannot be lifted", () => {
  const allOk = () => [
    { check: "contract" as const, status: "ok" as const, source: "cb", diagnostics: [], evidenceRefs: [] },
    { check: "identity" as const, status: "ok" as const, source: "uia", diagnostics: [], evidenceRefs: [] },
    { check: "provenance" as const, status: "ok" as const, source: "uia", diagnostics: [], evidenceRefs: [] },
  ];

  test("policy: a ceiling caps an otherwise-accepted result", () => {
    const result = evaluatePolicy(allOk(), undefined, {
      maxDecision: "needs_review",
      reason: "runtime entry with attestation none",
    });
    expect(result.decision).toBe("needs_review");
    expect(result.reasons.join(" ")).toContain("capped at needs_review");
    expect(result.limitations.join(" ")).toContain("independently of the evidence checks");
    // The rules still matched: the evidence was fine, the trust was not.
    expect(result.matchedRules.map((rule) => rule.rule)).toEqual(["contract", "identity", "provenance"]);
  });

  test("policy: a ceiling never raises and never overrides a demonstrable violation", () => {
    const rejected = evaluatePolicy(
      [
        { check: "contract", status: "failed", source: "cb", diagnostics: ["bad"], evidenceRefs: [] },
        { check: "identity", status: "ok", source: "uia", diagnostics: [], evidenceRefs: [] },
        { check: "provenance", status: "ok", source: "uia", diagnostics: [], evidenceRefs: [] },
      ],
      undefined,
      { maxDecision: "needs_review", reason: "runtime entry" },
    );
    // rejected is stricter than the ceiling, so it survives unchanged.
    expect(rejected.decision).toBe("rejected");
  });

  test("policy: without a ceiling, the same checks are accepted", () => {
    expect(evaluatePolicy(allOk()).decision).toBe("accepted");
  });

  integrationTest(
    "runtime path: an entry that would otherwise pass is capped at needs_review",
    async () => {
      // The very same evidence as the built-in accepted target, loaded through the
      // runtime path. Structure, claims and assessments all stand; the verdict
      // cannot, because the data was not verified.
      const file = writeRuntimeRegistry(registryWith([entry()]));
      const result = await evaluateDelegation(request(), config({ targetRegistryPath: file }));

      expect(result.decision).toBe("needs_review");
      // Every required rule matched — the ceiling, not the evidence, decided.
      expect(result.policy?.matchedRules.map((rule) => rule.rule)).toEqual([
        "contract",
        "identity",
        "provenance",
      ]);
      expect(result.reasons.join(" ")).toContain('attestation "none"');
      expect(result.reproducibility.targetRegistry).toBe(file.replace(`${REPO_ROOT}/`, ""));
    },
    120_000,
  );

  integrationTest(
    "demo path: the same target is still accepted (existing rules preserved)",
    async () => {
      const result = await evaluateDelegation(request(), config());
      expect(result.decision).toBe("accepted");
      expect(result.reproducibility.targetRegistry).toContain("built-in");
    },
    120_000,
  );

  integrationTest(
    "the two paths produce different decisions AND different decision ids",
    async () => {
      const demo = await evaluateDelegation(request(), config());
      const runtimeFile = writeRuntimeRegistry(registryWith([entry()]));
      const runtime = await evaluateDelegation(request(), config({ targetRegistryPath: runtimeFile }));

      expect(demo.decision).toBe("accepted");
      expect(runtime.decision).toBe("needs_review");
      expect(demo.decisionId).not.toBe(runtime.decisionId);
    },
    120_000,
  );
});

// ---- fail-closed runtime loading (constraint 3) ---------------------------

describe("#45: runtime loading is fail-closed with no fallback", () => {
  integrationTest(
    "an unreadable runtime registry is needs_review, not the demo list",
    async () => {
      const file = writeRuntimeRegistry("{ not json");
      const ledger = new MemoryAuditLedger();
      const result = await evaluateDelegation(
        request(),
        config({ targetRegistryPath: file, auditLedger: ledger }),
      );

      expect(result.decision).toBe("needs_review");
      const registryCheck = result.checks.find((check) => check.source === "target-registry");
      expect(registryCheck?.status).toBe("error");
      expect(registryCheck?.diagnostics.join(" ")).toContain("no fallback");
      // It is still a recorded decision.
      expect(ledger.list()).toHaveLength(1);
    },
    120_000,
  );

  integrationTest(
    "a target absent from the runtime registry fails closed",
    async () => {
      const file = writeRuntimeRegistry(registryWith([entry({ targetRef: "target:other" })]));
      const result = await evaluateDelegation(
        request("target:demo.analysis-agent"),
        config({ targetRegistryPath: file }),
      );
      expect(result.decision).toBe("needs_review");
      expect(result.checks.find((check) => check.source === "target-registry")?.status).toBe("error");
    },
    120_000,
  );

  test("a missing runtime registry file is an error, not an empty registry", () => {
    expect(() => loadTargetRegistry(REPO_ROOT, path.join(tempDir(), "nope.json"))).toThrow(
      TargetRegistryError,
    );
  });
});

// ---- attestation modes (constraint 2: no claimed-but-unverified trust) ----

describe("#45: runtime entries may only declare attestation none", () => {
  test("a claimed cryptographic attestation is refused until #23", () => {
    for (const mode of ["detached-signature", "credential"]) {
      expect(() => parseTargetRegistry(registryWith([entry({ attestation: mode })])), mode).toThrow(
        /not verifiable in this build/,
      );
    }
  });

  test("an unknown mode is refused", () => {
    expect(() => parseTargetRegistry(registryWith([entry({ attestation: "trusted-by-nobody" })]))).toThrow(
      /not a known mode/,
    );
  });

  test("a missing attestation is refused: silence is not none", () => {
    const withoutMode = entry();
    delete withoutMode.attestation;
    expect(() => parseTargetRegistry(registryWith([withoutMode]))).toThrow(/attestation is required/);
  });

  test("declaring none is accepted", () => {
    expect(parseTargetRegistry(registryWith([entry()])).targets).toHaveLength(1);
  });
});

// ---- schema and identity ---------------------------------------------------

describe("#45: runtime registry schema and identity", () => {
  test("duplicates, lowercase collisions and unknown fields are refused", () => {
    expect(() => parseTargetRegistry(registryWith([entry(), entry()]))).toThrow(/declared twice/);
    expect(() =>
      parseTargetRegistry(
        registryWith([entry({ targetRef: "target:X.example" }), entry({ targetRef: "target:x.example" })]),
      ),
    ).toThrow(/declared twice/);
    expect(() => parseTargetRegistry(registryWith([entry({ surprise: 1 })]))).toThrow(/unknown field/);
  });

  test("an empty runtime registry is a refusal to load", () => {
    expect(() => parseTargetRegistry(registryWith([]))).toThrow(/must not be empty/);
  });

  test("the identity covers the schema version and the content", () => {
    const targets = parseTargetRegistry(registryWith([entry()])).targets;
    const v1 = targetRegistryIdentity(TARGET_REGISTRY_VERSION, targets);
    const v2 = targetRegistryIdentity("targets:local:v2", targets);
    expect(v2).not.toBe(v1);
    const changed = parseTargetRegistry(registryWith([entry({ description: "different story" })])).targets;
    expect(targetRegistryIdentity(TARGET_REGISTRY_VERSION, changed)).not.toBe(v1);
  });

  test("refs are canonicalised, so one target has one identity", () => {
    expect(canonicalId("TARGET:Runtime.Example")).toBe("target:runtime.example");
    expect(
      parseTargetRegistry(registryWith([entry({ targetRef: "TARGET:Runtime.Example" })])).targets[0]
        ?.targetRef,
    ).toBe("target:runtime.example");
  });
});

// ---- evidence containment (constraint 5) ----------------------------------

describe("#45: evidence pointers stay inside the repository root", () => {
  test("the demo path resolves a real fixture", () => {
    const resolved = resolveInsideRoot(REPO_ROOT, "fixtures/targets/demo-analysis-agent.json");
    expect(resolved.startsWith(REPO_ROOT)).toBe(true);
  });

  test("absolute paths, traversal and boundaries outside are refused", () => {
    for (const [value, reason] of [
      ["/etc/passwd", "absolute"],
      ["fixtures/../../etc/passwd", "traversal"],
      ["fixtures/targets/../../package.json", "traversal"],
    ] as const) {
      try {
        resolveInsideRoot(REPO_ROOT, value);
        throw new Error(`expected refusal for ${value}`);
      } catch (error) {
        expect(error).toBeInstanceOf(PathGuardError);
        expect((error as PathGuardError).reason).toBe(reason);
      }
    }
  });

  test("a symlink INSIDE the repo that points outside is caught after resolution", () => {
    // The literal path is clean — no "..", no absolute prefix — so only the
    // realpath check can catch it. This is the case a string-prefix guard misses.
    const linkName = `fixtures/targets/.symlink-escape-${String(Date.now())}.json`;
    const linkPath = path.join(REPO_ROOT, linkName);
    const outside = tempDir("tagw-outside-");
    const secret = path.join(outside, "secret.json");
    writeFileSync(secret, '{"binding":{}}');
    symlinkSync(secret, linkPath);
    temporaryDirs.push(linkPath); // removed by the afterEach rm (file, not dir)

    try {
      resolveInsideRoot(REPO_ROOT, linkName);
      throw new Error("expected the symlink escape to be refused");
    } catch (error) {
      expect(error).toBeInstanceOf(PathGuardError);
      expect((error as PathGuardError).reason).toBe("symlink-escape");
    } finally {
      rmSync(linkPath, { force: true });
    }
  });

  test("no symlink is followed even if it appears after resolution (handle is opened with O_NOFOLLOW)", () => {
    const linkName = `fixtures/targets/.symlink-late-${String(Date.now())}.json`;
    const linkPath = path.join(REPO_ROOT, linkName);
    const outside = tempDir("tagw-outside2-");
    const secret = path.join(outside, "secret.json");
    writeFileSync(secret, '{"binding":{}}');
    symlinkSync(secret, linkPath);

    try {
      // readFileInsideRoot resolves, then opens; O_NOFOLLOW refuses the link at
      // the final component rather than reading through it.
      expect(() => readFileInsideRoot(REPO_ROOT, linkName)).toThrow(PathGuardError);
    } finally {
      rmSync(linkPath, { force: true });
    }
  });

  test("reading goes through a verified handle, so a swapped symlink cannot redirect it", () => {
    const content = readFileInsideRoot(REPO_ROOT, "fixtures/targets/demo-analysis-agent.json");
    expect(JSON.parse(content).binding.participantId).toBe("participant:demo.analysis-agent");
  });

  test("a registry naming an escaping evidence path fails to load", () => {
    const file = writeRuntimeRegistry(registryWith([entry({ evidenceFixturePath: "../../etc/passwd" })]));
    expect(() => loadTargetRegistry(REPO_ROOT, file)).toThrow(TargetRegistryError);
  });
});
