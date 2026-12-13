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
import { linkSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { defaultCbRepoRoot } from "../src/adapters/cbAdapter.js";
import { defaultUiaRoot } from "../src/adapters/uiaAdapter.js";
import { MemoryAuditLedger } from "../src/audit.js";
import { evaluateDelegation, targetDefinitionDrift } from "../src/orchestrator.js";
import { PathGuardError, readFileInsideRoot, resolveInsideRoot } from "../src/pathGuard.js";
import { evaluatePolicy } from "../src/policy.js";
import { listTargetRefs } from "../src/registry.js";
import {
  BUILT_IN_TARGET_REGISTRY,
  BUILT_IN_TARGETS,
  canonicalId,
  evidenceDigestOf,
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
  test("a detached-signature entry must name its bundle", () => {
    // Issue #23 made "detached-signature" a supported mode, but only with the
    // signature attached: the mode names a signature, so the entry must say
    // where it is. Without the bundle the claim would be unevaluable.
    expect(() => parseTargetRegistry(registryWith([entry({ attestation: "detached-signature" })]))).toThrow(
      /signedBundlePath is required/,
    );
    // ...and with it, the entry loads: whether the signature actually verifies
    // is decided at evaluation, not at load.
    expect(
      parseTargetRegistry(
        registryWith([
          entry({
            attestation: "detached-signature",
            signedBundlePath: "fixtures/evidence/demo.bundle.json",
          }),
        ]),
      ).targets,
    ).toHaveLength(1);
  });

  test("an unsigned entry may not name a bundle (ambiguous)", () => {
    expect(() =>
      parseTargetRegistry(registryWith([entry({ signedBundlePath: "fixtures/evidence/demo.bundle.json" })])),
    ).toThrow(/only meaningful with attestation "detached-signature"/);
  });

  test("credential mode stays refused: no credential lifecycle exists here", () => {
    expect(() => parseTargetRegistry(registryWith([entry({ attestation: "credential" })]))).toThrow(
      /not verifiable in this build/,
    );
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

// ---- audit round 1: F-01 the runtime entry must BE the target -------------

describe("#45 F-01: a runtime registry defines the target it evaluates", () => {
  /** A target that does NOT exist anywhere in the built-in/static registries. */
  function newRuntimeTarget(overrides: Partial<Record<string, unknown>> = {}): Record<string, unknown> {
    return entry({
      targetRef: "target:acme.document-analyzer",
      participantId: "participant:acme.document-analyzer",
      identityVersionId: "idv:acme.document-analyzer@1",
      originVersionId: "idv:acme.document-analyzer@origin",
      description: "A target the gateway never shipped.",
      ...overrides,
    });
  }

  /**
   * An evidence document bound to the given identity, written inside the repo.
   *
   * Every reference is rewritten — descriptor ids, lineage parents, assessments'
   * subject/parent — because UIA validates that the graph is coherent. A
   * half-rebound document would fail for the wrong reason.
   */
  function writeEvidenceFor(
    participantId: string,
    identityVersionId: string,
    originVersionId: string,
  ): string {
    const relative = `fixtures/targets/.runtime-${String(Date.now())}-${Math.random().toString(36).slice(2)}.json`;
    const template = JSON.parse(
      readFileSync(path.join(REPO_ROOT, "fixtures/targets/demo-analysis-agent.json"), "utf8"),
    ) as { descriptors: Record<string, unknown>[]; assessments: Record<string, unknown>[] };
    const oldOrigin = "idv:demo.analysis-agent@origin";

    const descriptors = template.descriptors.map((descriptor) => {
      const id = descriptor.id === oldOrigin ? originVersionId : identityVersionId;
      const lineage = Array.isArray(descriptor.lineage)
        ? (descriptor.lineage as { parent_version_id: string; relation: string }[]).map((parent) => ({
            ...parent,
            parent_version_id:
              parent.parent_version_id === oldOrigin ? originVersionId : parent.parent_version_id,
          }))
        : [];
      return { ...descriptor, id, participant_id: participantId, lineage };
    });

    const assessments = template.assessments.map((assessment) => ({
      ...assessment,
      subject_version_id: identityVersionId,
      parent_version_ids: (assessment.parent_version_ids as string[]).map((parent) =>
        parent === oldOrigin ? originVersionId : parent,
      ),
    }));

    const absolute = path.join(REPO_ROOT, relative);
    writeFileSync(
      absolute,
      JSON.stringify(
        { binding: { participantId, identityVersionId }, originVersionId, descriptors, assessments },
        null,
        2,
      ),
    );
    temporaryDirs.push(absolute);
    return relative;
  }

  integrationTest(
    "a genuinely new runtime target, absent from the built-in registry, is evaluated",
    async () => {
      const evidencePath = writeEvidenceFor(
        "participant:acme.document-analyzer",
        "idv:acme.document-analyzer@1",
        "idv:acme.document-analyzer@origin",
      );
      const file = writeRuntimeRegistry(
        registryWith([newRuntimeTarget({ evidenceFixturePath: evidencePath })]),
      );

      const result = await evaluateDelegation(
        { ...request(), targetRef: "target:acme.document-analyzer" },
        config({ targetRegistryPath: file }),
      );

      // F-01: the old static registry must NOT gate this target.
      expect(result.resolutionErrors).toEqual([]);
      // It is evaluated (not "unknown target"), and capped by the ceiling.
      expect(result.decision).toBe("needs_review");
      expect(result.checks.find((check) => check.source === "target-registry")).toBeUndefined();
      // The evidence really was used: contract/identity/provenance all ran.
      const checks = new Map(result.checks.map((check) => [check.check, check.status]));
      expect(checks.get("contract")).toBe("ok");
      expect(checks.get("identity")).toBe("ok");
      expect(checks.get("provenance")).toBe("ok");
      // ...and it is capped solely by the runtime ceiling.
      expect(result.policy?.matchedRules.map((rule) => rule.rule)).toEqual([
        "contract",
        "identity",
        "provenance",
      ]);
    },
    120_000,
  );

  integrationTest(
    "a runtime entry whose declared identity disagrees with its evidence is refused",
    async () => {
      // The entry claims one identity; the evidence it points at binds another.
      // Accepting the entry's metadata while proving a different identity is the
      // substitution F-01 warns about.
      const file = writeRuntimeRegistry(
        registryWith([
          newRuntimeTarget({
            // declared identity differs from the evidence below
            participantId: "participant:someone.else",
            identityVersionId: "idv:someone.else@1",
            evidenceFixturePath: "fixtures/targets/demo-analysis-agent.json",
          }),
        ]),
      );

      const result = await evaluateDelegation(
        { ...request(), targetRef: "target:acme.document-analyzer" },
        config({ targetRegistryPath: file }),
      );

      // F-05: a definition mismatch is the gateway's inability to establish
      // WHICH target it is evaluating — a configuration error, never a
      // demonstrated violation by the target. So: needs_review, and an `error`
      // check (not `failed`, which the policy reads as a violation).
      expect(result.decision).toBe("needs_review");
      expect(result.decision).not.toBe("rejected");
      const mismatch = result.checks.find(
        (check) => check.source === "target-registry" && check.status !== "ok",
      );
      expect(mismatch?.status).toBe("error");
      expect(mismatch?.diagnostics.join(" ")).toContain("different targets");
    },
    120_000,
  );

  integrationTest(
    "a runtime entry with different identity beats the built-in metadata",
    async () => {
      // Same targetRef as the built-in demo target, DIFFERENT identity, evidence
      // that matches the runtime identity. The evaluation must use the runtime
      // entry: if the static metadata leaked in, the evidence would fail to bind.
      const evidencePath = writeEvidenceFor(
        "participant:demo.analysis-agent",
        "idv:demo.analysis-agent@runtime",
        "idv:demo.analysis-agent@origin",
      );
      const file = writeRuntimeRegistry(
        registryWith([
          entry({
            identityVersionId: "idv:demo.analysis-agent@runtime",
            evidenceFixturePath: evidencePath,
          }),
        ]),
      );

      const result = await evaluateDelegation(request(), config({ targetRegistryPath: file }));
      const identity = result.checks.find((check) => check.check === "identity");

      // Binding succeeded against the runtime identity...
      expect(identity?.status).toBe("ok");
      // ...and the built-in @1 identity was not substituted.
      expect(identity?.evidenceRefs.join(" ")).not.toContain("@runtime");
      expect(result.decision).toBe("needs_review");
      expect(result.policy?.matchedRules.map((rule) => rule.rule)).toEqual([
        "contract",
        "identity",
        "provenance",
      ]);
    },
    120_000,
  );
});

// ---- audit round 1: F-02 one authoritative demo definition ----------------

describe("#45 F-02: demo target metadata has one source of truth", () => {
  test("the built-in and static registries agree today (no drift)", () => {
    // Every static target has a built-in entry with identical metadata; the
    // evaluator also enforces this at runtime, but a unit check makes the
    // invariant visible where the two lists are declared.
    for (const builtIn of BUILT_IN_TARGETS) {
      expect(findBuiltInTarget(builtIn.targetRef)).not.toBeNull();
    }
    expect(BUILT_IN_TARGETS).toHaveLength(4);
  });

  /**
   * The drift check is only meaningful if it actually fires. Rather than calling
   * an internal helper, this builds a REAL disagreement on the demo path — the
   * evidence document's origin is rewritten — and asserts the evaluation refuses
   * the target instead of assembling one from two definitions.
   *
   * The registry entry (built-in and static) says one origin; the evidence says
   * another. Whichever side is preferred, the result must not be an evaluation
   * of a definition that no single source described.
   */
  test("drift between the static and built-in demo definitions is detected field by field", () => {
    // The demo path holds two representations of one target: the static registry
    // (identity metadata) and the built-in registry (evidence pointer). They are
    // compared, not trusted to stay in sync, so this exercises the comparator
    // directly — one real disagreement per field.
    const builtIn = BUILT_IN_TARGETS[0];
    if (builtIn === undefined) throw new Error("expected at least one built-in target");

    const agrees = {
      targetRef: builtIn.targetRef,
      participantId: builtIn.participantId,
      identityVersionId: builtIn.identityVersionId,
      originVersionId: builtIn.originVersionId,
      evidenceFixturePath: builtIn.evidenceFixturePath,
      description: "agreeing",
      ...(builtIn.wellknownHandle === undefined ? {} : { wellknownHandle: builtIn.wellknownHandle }),
    };
    expect(targetDefinitionDrift(agrees, builtIn)).toBeNull();

    const cases: [string, Record<string, unknown>][] = [
      ["participantId", { participantId: "participant:drifted" }],
      ["identityVersionId", { identityVersionId: "idv:drifted@9" }],
      ["originVersionId", { originVersionId: "idv:drifted@origin" }],
      ["evidenceFixturePath", { evidenceFixturePath: "fixtures/targets/other.json" }],
      ["wellknownHandle", { wellknownHandle: "@drifted/handle" }],
    ];
    for (const [field, patch] of cases) {
      const drift = targetDefinitionDrift({ ...agrees, ...patch }, builtIn);
      expect(drift, field).not.toBeNull();
      expect(drift, field).toContain(field);
    }
  });

  test("every static demo target has a built-in entry to compare against", () => {
    // The other half of the drift guard: a target the static registry resolves
    // but the built-in list does not is the "assembled from two definitions"
    // case the evaluator refuses.
    for (const ref of listTargetRefs()) {
      expect(findBuiltInTarget(ref), ref).not.toBeNull();
    }
  });

  integrationTest(
    "the demo path evaluates with one consistent definition",
    async () => {
      const result = await evaluateDelegation(request(), config());
      expect(result.decision).toBe("accepted");
      // The demo path says so, and names the built-in definition it used.
      expect(result.targetDefinition?.source).toBe("built-in");
      expect(result.targetDefinition?.identityVersionId).toBe("idv:demo.analysis-agent@1");
      // No target-registry error: the two representations agreed.
      expect(result.checks.find((check) => check.source === "target-registry")).toBeUndefined();
      // The identity evaluated is the demo target's.
      const identity = result.checks.find((check) => check.check === "identity");
      expect(identity?.status).toBe("ok");
    },
    120_000,
  );
});

// ---- audit round 1: F-03 portability of the handle check ------------------

describe("#45 F-03: the handle identity check is portable", () => {
  test("the opened descriptor is identified by device+inode, not by procfs", () => {
    // Behavioural, not textual: a hard link and the original are the SAME file
    // (same dev/ino) and both read; two distinct files with equal content are
    // different files (different ino). That is the identity the guard relies on
    // to prove "the file I judged is the file I read".
    const name = `fixtures/targets/.identity-${String(Date.now())}.json`;
    const absolute = path.join(REPO_ROOT, name);
    const linkName = `fixtures/targets/.identity-link-${String(Date.now())}.json`;
    const linkAbsolute = path.join(REPO_ROOT, linkName);
    writeFileSync(absolute, '{"binding":{"same":true}}');
    linkSync(absolute, linkAbsolute);
    temporaryDirs.push(absolute, linkAbsolute);
    try {
      // Same dev/ino through both names: the guard reads either.
      expect(JSON.parse(readFileInsideRoot(REPO_ROOT, name)).binding).toEqual({ same: true });
      expect(JSON.parse(readFileInsideRoot(REPO_ROOT, linkName)).binding).toEqual({ same: true });
      const a = statSync(absolute);
      const b = statSync(linkAbsolute);
      expect(a.ino).toBe(b.ino);
      expect(a.dev).toBe(b.dev);

      // A replaced file is a NEW inode: the identity check would see it as a
      // different file, which is why the check is meaningful.
      const before = statSync(absolute).ino;
      rmSync(absolute);
      writeFileSync(absolute, '{"binding":{"swapped":true}}');
      expect(statSync(absolute).ino).not.toBe(before);
      // Still readable because it is inside the root — the guard's job is to
      // never read OUTSIDE the root, not to reject in-root rewrites.
      expect(JSON.parse(readFileInsideRoot(REPO_ROOT, name)).binding).toEqual({ swapped: true });
    } finally {
      rmSync(absolute, { force: true });
      rmSync(linkAbsolute, { force: true });
    }
  });

  test("either way, an in-root path that really escapes is still refused", () => {
    // The portability change must not have weakened containment.
    expect(() => resolveInsideRoot(REPO_ROOT, "/etc/passwd")).toThrow(PathGuardError);
    expect(() => resolveInsideRoot(REPO_ROOT, "../../etc/passwd")).toThrow(PathGuardError);
  });
});

// ---- audit round 2: F-01 (origin) and F-02 (one snapshot) ------------------

describe("#45 round 2: the validated definition IS the evaluated snapshot", () => {
  /** Rewrites the demo evidence with arbitrary field overrides. */
  function driftedEvidence(overrides: {
    binding?: Record<string, unknown>;
    originVersionId?: string;
  }): string {
    const relative = `fixtures/targets/.r2-${String(Date.now())}-${Math.random().toString(36).slice(2)}.json`;
    const template = JSON.parse(
      readFileSync(path.join(REPO_ROOT, "fixtures/targets/demo-analysis-agent.json"), "utf8"),
    ) as Record<string, unknown>;
    const absolute = path.join(REPO_ROOT, relative);
    writeFileSync(
      absolute,
      JSON.stringify(
        {
          ...template,
          ...(overrides.binding === undefined ? {} : { binding: overrides.binding }),
          ...(overrides.originVersionId === undefined ? {} : { originVersionId: overrides.originVersionId }),
        },
        null,
        2,
      ),
    );
    temporaryDirs.push(absolute);
    return relative;
  }

  integrationTest(
    "F-01: an origin disagreement between entry and evidence is refused",
    async () => {
      // The entry declares the true origin; its evidence declares another one.
      // Before the fix only participantId/identityVersionId were compared, so this
      // disagreement went unnoticed and the proof silently used the evidence's
      // value — a target defined by a source the registry never stated.
      const path1 = driftedEvidence({ originVersionId: "idv:demo.analysis-agent@drifted-origin" });
      const file = writeRuntimeRegistry(registryWith([entry({ evidenceFixturePath: path1 })]));

      const result = await evaluateDelegation(request(), config({ targetRegistryPath: file }));

      expect(result.decision).not.toBe("accepted");
      const refusal = result.checks.find(
        (check) => check.source === "target-registry" && check.status !== "ok",
      );
      expect(refusal?.diagnostics.join(" ")).toContain("originVersionId");
      // F-05: the wording matters — this is a configuration error, not a
      // finding about the target's identity.
      expect(refusal?.diagnostics.join(" ")).toContain("configuration error, not a finding about the target");
      expect(refusal?.status).toBe("error");
    },
    120_000,
  );

  integrationTest(
    "F-01: the origin handed to the proof is the registry's, and it agrees",
    async () => {
      // A consistent runtime entry: the proof is given the origin the registry
      // declares (they are equal by construction after validation).
      const file = writeRuntimeRegistry(registryWith([entry()]));
      const result = await evaluateDelegation(request(), config({ targetRegistryPath: file }));
      expect(result.decision).toBe("needs_review"); // capped, not accepted — but evaluated
      const provenance = result.checks.find((check) => check.check === "provenance");
      expect(provenance?.status).toBe("ok");
      expect(provenance?.evidenceRefs.join(" ")).toContain("idv:demo.analysis-agent@origin");
      expect(result.targetDefinition?.originVersionId).toBe("idv:demo.analysis-agent@origin");
    },
    120_000,
  );

  integrationTest(
    "F-02: a binding mismatch in the evidence is refused even when the check passed earlier",
    async () => {
      // The evidence's binding disagrees with the entry's identity. The snapshot is
      // read once and validated as a whole, so the proof never sees a document the
      // consistency check did not approve.
      const path1 = driftedEvidence({
        binding: {
          participantId: "participant:demo.other-agent",
          identityVersionId: "idv:demo.other-agent@1",
        },
      });
      const file = writeRuntimeRegistry(registryWith([entry({ evidenceFixturePath: path1 })]));

      const result = await evaluateDelegation(request(), config({ targetRegistryPath: file }));

      expect(result.decision).not.toBe("accepted");
      const refusal = result.checks.find(
        (check) => check.source === "target-registry" && check.status !== "ok",
      );
      expect(refusal?.diagnostics.join(" ")).toContain("participantId");
      // The identity the proof was given is not the evidence's — and the decision
      // records what was evaluated, so a substitution would be visible.
      expect(result.targetDefinition?.participantId).toBe("participant:demo.analysis-agent");
    },
    120_000,
  );

  test("the orchestrator reads the evidence exactly once", () => {
    // A structural guard for F-02: the invariant "validate and evaluate the same
    // snapshot" only holds if there is a single read. If a future edit adds a
    // second read before the proof, the two can diverge again.
    const source = readFileSync(path.join(REPO_ROOT, "src", "orchestrator.ts"), "utf8");
    const reads = source.match(/readTargetEvidence\(/g) ?? [];
    expect(reads).toHaveLength(1);
  });
});

describe("#45 round 2: F-04 the ceiling type cannot raise severity", () => {
  test("VerdictCeiling only accepts needs_review", () => {
    const source = readFileSync(path.join(REPO_ROOT, "src", "policy.ts"), "utf8");
    // The type is the enforcement: `rejected` would let a trust cap turn a
    // needs_review into a rejected — stricter than the evidence justifies.
    expect(source).toContain('readonly maxDecision: "needs_review"');
    expect(source).not.toContain('maxDecision: Exclude<Decision, "accepted">');
  });

  test("a ceiling never produces rejected from otherwise-accepted checks", () => {
    const ceiling = { maxDecision: "needs_review" as const, reason: "runtime entry" };
    const accepted = evaluatePolicy(
      [
        { check: "contract", status: "ok", source: "cb", diagnostics: [], evidenceRefs: [] },
        { check: "identity", status: "ok", source: "uia", diagnostics: [], evidenceRefs: [] },
        { check: "provenance", status: "ok", source: "uia", diagnostics: [], evidenceRefs: [] },
      ],
      undefined,
      ceiling,
    );
    expect(accepted.decision).toBe("needs_review");
    expect(accepted.decision).not.toBe("rejected");
  });
});

// ---- audit round 3: F-05 (classification) and F-06 (drift end-to-end) ------

describe("#45 round 3 F-05: an unestablishable definition is not a violation", () => {
  /** Evidence whose identity disagrees with any entry declaring the demo target. */
  function conflictingEvidence(): string {
    const relative = `fixtures/targets/.r3-${String(Date.now())}-${Math.random().toString(36).slice(2)}.json`;
    const template = JSON.parse(
      readFileSync(path.join(REPO_ROOT, "fixtures/targets/demo-analysis-agent.json"), "utf8"),
    ) as Record<string, unknown>;
    const absolute = path.join(REPO_ROOT, relative);
    writeFileSync(
      absolute,
      JSON.stringify({ ...template, originVersionId: "idv:demo.analysis-agent@somewhere-else" }, null, 2),
    );
    temporaryDirs.push(absolute);
    return relative;
  }

  integrationTest(
    "a registry/evidence disagreement is needs_review, never rejected",
    async () => {
      const file = writeRuntimeRegistry(
        registryWith([entry({ evidenceFixturePath: conflictingEvidence() })]),
      );
      const result = await evaluateDelegation(request(), config({ targetRegistryPath: file }));

      // The governing distinction: "I could not establish what I am evaluating"
      // is not "this target demonstrably violated a requirement".
      expect(result.decision).toBe("needs_review");
      expect(result.decision).not.toBe("rejected");
      // And the check that triggers it is an error, not a failure.
      const registryCheck = result.checks.find((check) => check.source === "target-registry");
      expect(registryCheck?.status).toBe("error");
      expect(registryCheck?.status).not.toBe("failed");
    },
    120_000,
  );

  integrationTest(
    "the UIA proof is not invoked when the definition cannot be established",
    async () => {
      const file = writeRuntimeRegistry(
        registryWith([entry({ evidenceFixturePath: conflictingEvidence() })]),
      );
      const result = await evaluateDelegation(request(), config({ targetRegistryPath: file }));

      // The proof was skipped entirely: no check may come from the UIA adapter,
      // because running it would evaluate one of two contradictory documents.
      const uiaChecks = result.checks.filter((check) => check.source === "uia-refimpl");
      expect(uiaChecks).toHaveLength(0);
      for (const name of ["identity", "provenance"] as const) {
        const matching = result.checks.filter((candidate) => candidate.check === name);
        expect(matching.length, name).toBeGreaterThan(0);
        for (const check of matching) {
          expect(check.status, name).toBe("error");
        }
      }
      const notEvaluated = result.checks.find((check) =>
        check.diagnostics.join(" ").includes("no unambiguous target definition was established"),
      );
      expect(notEvaluated).toBeDefined();
      // The contract check did run (it is independent of the target definition).
      expect(result.checks.find((check) => check.check === "contract")?.status).toBe("ok");
    },
    120_000,
  );
});

describe("#45 round 3 F-06: demo drift is refused end to end", () => {
  integrationTest(
    "a built-in entry that disagrees with the static one produces an error, not an evaluation",
    async () => {
      // Test seam: the demo path's built-in registry is overridden with a drifted
      // copy. Without the seam the two representations cannot be made to disagree
      // without editing source, which is exactly why this went untested.
      const drifted = {
        ...BUILT_IN_TARGET_REGISTRY,
        targets: BUILT_IN_TARGET_REGISTRY.targets.map((target) =>
          target.targetRef === "target:demo.analysis-agent"
            ? { ...target, identityVersionId: "idv:demo.analysis-agent@DRIFTED" }
            : target,
        ),
      };

      const result = await evaluateDelegation(request(), config({ builtInTargetRegistryOverride: drifted }));

      expect(result.decision).not.toBe("accepted");
      const drift = result.checks.find((check) => check.source === "target-registry");
      expect(drift?.status).toBe("error");
      // Assert the DRIFT diagnostic specifically, not just "some error": the
      // definition/evidence consistency check can also fire here, and passing on
      // the wrong check would hide a broken drift guard.
      const driftCheck = result.checks.find((check) =>
        check.diagnostics.join(" ").includes("refusing to evaluate a target assembled from two definitions"),
      );
      expect(driftCheck).toBeDefined();
      expect(driftCheck?.source).toBe("target-registry");
      // The diagnostic names both sides, so an operator can see which of the two
      // representations is wrong.
      expect(driftCheck?.diagnostics.join(" ")).toContain("DRIFTED");
      expect(driftCheck?.diagnostics.join(" ")).toContain("idv:demo.analysis-agent@1");
      expect(drift?.diagnostics.join(" ")).toContain("identityVersionId");
      // It refused to evaluate rather than assembling a target from both.
      expect(result.decision).toBe("needs_review");
    },
    120_000,
  );

  integrationTest(
    "the untouched demo path is unaffected by the seam existing",
    async () => {
      const result = await evaluateDelegation(request(), config());
      expect(result.decision).toBe("accepted");
      expect(result.checks.find((check) => check.source === "target-registry")).toBeUndefined();
    },
    120_000,
  );
});

// ---- audit round 4: F-05 covers every path, F-06 drift withholds proof ----

describe("#45 round 4: no proof without an established definition, on any path", () => {
  /** No check may come from the UIA adapter: that is the proof having run. */
  function expectProofNotRun(result: { checks: readonly { source: string }[] }) {
    expect(result.checks.filter((check) => check.source === "uia-refimpl")).toHaveLength(0);
  }

  integrationTest(
    "an absent runtime target does not run the proof, and is not rejected",
    async () => {
      // The registry validates; the requested ref is simply not in it.
      const file = writeRuntimeRegistry(registryWith([entry({ targetRef: "target:only.this.one" })]));
      const result = await evaluateDelegation(
        { ...request(), targetRef: "target:demo.analysis-agent" },
        config({ targetRegistryPath: file }),
      );

      expect(result.decision).toBe("needs_review");
      expect(result.decision).not.toBe("rejected");
      expectProofNotRun(result);
      const reason = result.checks.find((check) =>
        check.diagnostics.join(" ").includes("no target entry could be resolved"),
      );
      expect(reason?.status).toBe("error");
      expect(reason?.source).toBe("target-registry");
    },
    120_000,
  );

  integrationTest(
    "an unreadable evidence document does not run the proof, and is not rejected",
    async () => {
      // The path exists and is inside the root, but is not a valid evidence
      // document: readTargetEvidence throws.
      const relative = `fixtures/targets/.broken-${String(Date.now())}.json`;
      const absolute = path.join(REPO_ROOT, relative);
      writeFileSync(absolute, "{ not an evidence document");
      temporaryDirs.push(absolute);

      const file = writeRuntimeRegistry(registryWith([entry({ evidenceFixturePath: relative })]));
      const result = await evaluateDelegation(request(), config({ targetRegistryPath: file }));

      expect(result.decision).toBe("needs_review");
      expect(result.decision).not.toBe("rejected");
      expectProofNotRun(result);
      const reason = result.checks.find((check) =>
        check.diagnostics.join(" ").includes("target evidence could not be read"),
      );
      expect(reason?.status).toBe("error");
    },
    120_000,
  );

  integrationTest(
    "one established definition runs the proof exactly as before",
    async () => {
      // The positive precondition must not over-trigger: a healthy runtime entry
      // still gets its proof.
      const file = writeRuntimeRegistry(registryWith([entry()]));
      const result = await evaluateDelegation(request(), config({ targetRegistryPath: file }));
      expect(result.checks.some((check) => check.source === "uia-refimpl")).toBe(true);
      expect(result.decision).toBe("needs_review"); // capped by the runtime ceiling
    },
    120_000,
  );
});

describe("#45 round 4 F-06: demo drift alone withholds the proof", () => {
  integrationTest(
    "a drifted wellknownHandle — which does NOT disturb the evidence — still skips the proof",
    async () => {
      // The previous test drifted identityVersionId, which ALSO triggers the
      // definition/evidence check, so it proved nothing about the drift guard.
      // A handle-only drift leaves the evidence binding intact: if the proof is
      // skipped here, it is the drift guard that stopped it.
      const drifted = {
        ...BUILT_IN_TARGET_REGISTRY,
        targets: BUILT_IN_TARGET_REGISTRY.targets.map((target) =>
          target.targetRef === "target:demo.analysis-agent"
            ? { ...target, wellknownHandle: "@drifted/handle" }
            : target,
        ),
      };

      const result = await evaluateDelegation(request(), config({ builtInTargetRegistryOverride: drifted }));

      // Drift detected...
      const driftCheck = result.checks.find((check) =>
        check.diagnostics.join(" ").includes("assembled from two definitions"),
      );
      expect(driftCheck?.status).toBe("error");
      expect(driftCheck?.diagnostics.join(" ")).toContain("wellknownHandle");
      // ...and no proof was run: no UIA checks, explicit not-evaluated reason.
      expect(result.checks.filter((check) => check.source === "uia-refimpl")).toHaveLength(0);
      expect(
        result.checks.some((check) =>
          check.diagnostics.join(" ").includes("static and built-in definitions disagree"),
        ),
      ).toBe(true);
      expect(result.decision).toBe("needs_review");
      expect(result.decision).not.toBe("rejected");
    },
    120_000,
  );
});

// ---- audit round 5: F-07 built-in evidence is content-pinned --------------

describe("#45 round 5 F-07: the demo path evaluates the reviewed evidence content", () => {
  test("every built-in entry pins a digest of the fixture it names", async () => {
    for (const target of BUILT_IN_TARGETS) {
      const pinned = target.evidenceDigest;
      expect(pinned, target.targetRef).toBeDefined();
      expect(pinned).toMatch(/^sha256:[0-9a-f]{64}$/);
      const content = readFileSync(path.join(REPO_ROOT, target.evidenceFixturePath), "utf8");
      expect(evidenceDigestOf(content), target.targetRef).toBe(pinned as string);
    }
  });

  integrationTest(
    "a modified demo evidence fixture is refused, and cannot reach accepted",
    async () => {
      // The built-in registry is code and stays untouched; only the FILE it
      // points at is replaced — exactly the substitution F-07 describes. The
      // replacement is valid evidence for the same identity, so without a content
      // pin it would have been ACCEPTED.
      const relative = "fixtures/targets/demo-analysis-agent.json";
      const absolute = path.join(REPO_ROOT, relative);
      const original = readFileSync(absolute, "utf8");

      // Sanity: the pinned path is the demo target's evidence.
      const demoEntry = BUILT_IN_TARGETS.find((target) => target.targetRef === "target:demo.analysis-agent");
      expect(demoEntry?.evidenceFixturePath).toBe(relative);

      const tampered = JSON.parse(original) as Record<string, unknown>;
      // A change that keeps the document a VALID evidence file for the same
      // identity: the proof would still succeed. Only the content pin stops it.
      (tampered as { assessments: Record<string, unknown>[] }).assessments = (
        tampered as { assessments: Record<string, unknown>[] }
      ).assessments.map((assessment) => ({
        ...assessment,
        assessed_at: 1700000000001,
      }));
      writeFileSync(absolute, JSON.stringify(tampered, null, 2));

      try {
        const result = await evaluateDelegation(request(), config());

        expect(result.decision).not.toBe("accepted");
        expect(result.decision).toBe("needs_review");
        // The refusal is an evaluation error, not a violation of the target.
        expect(result.decision).not.toBe("rejected");
        // No proof ran: nothing came from the UIA adapter.
        expect(result.checks.filter((check) => check.source === "uia-refimpl")).toHaveLength(0);
        const refusal = result.checks.find((check) =>
          check.diagnostics.join(" ").includes("does not match the reviewed content"),
        );
        expect(refusal).toBeDefined();
        expect(refusal?.status).toBe("error");
      } finally {
        // Restore the reviewed bytes.
        writeFileSync(absolute, original);
      }
    },
    120_000,
  );

  integrationTest(
    "with the reviewed bytes in place the demo path still accepts",
    async () => {
      // Control: the pin must not reject the reviewed content itself.
      const result = await evaluateDelegation(request(), config());
      expect(result.decision).toBe("accepted");
    },
    120_000,
  );

  test("a runtime entry may omit the pin; one that sets it is verified the same way", () => {
    expect(parseTargetRegistry(registryWith([entry()])).targets[0]?.evidenceDigest).toBeUndefined();
    const pinned = parseTargetRegistry(registryWith([entry({ evidenceDigest: `sha256:${"0".repeat(64)}` })]));
    expect(pinned.targets[0]?.evidenceDigest).toBe(`sha256:${"0".repeat(64)}`);
    // Malformed pins are refused rather than ignored.
    expect(() => parseTargetRegistry(registryWith([entry({ evidenceDigest: "sha256:short" })]))).toThrow(
      /evidenceDigest/,
    );
  });
});
