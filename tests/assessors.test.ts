// Assessor registry tests (Issue #22).
//
// "Who may vouch" is data. These tests cover the three things that make it a
// registry rather than a config knob: the file is validated, self-attestation
// is refused, and anything unreadable fails closed as needs_review instead of
// silently falling back to a built-in anchor.

import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { defaultCbRepoRoot } from "../src/adapters/cbAdapter.js";
import { defaultUiaRoot } from "../src/adapters/uiaAdapter.js";
import {
  ASSESSOR_REGISTRY_VERSION,
  AssessorRegistryError,
  forbiddenAssessorIds,
  loadAssessorRegistry,
  parseAssessorRegistry,
  trustedAssessorIds,
  validateAssessorEntry,
} from "../src/assessors.js";
import { MemoryAuditLedger } from "../src/audit.js";
import { evaluateDelegation } from "../src/orchestrator.js";
import { GATEWAY_DOMAIN } from "../src/registry.js";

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

function writeRegistry(document: unknown): string {
  const dir = mkdtempSync(path.join(tmpdir(), "tagw-assessors-"));
  temporaryDirs.push(dir);
  const file = path.join(dir, "assessors.json");
  writeFileSync(file, typeof document === "string" ? document : JSON.stringify(document, null, 2));
  return file;
}

function entry(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: "domain:reviewer.example",
    kind: "third-party",
    trustBasis: "Named in the demo's deployment note; evaluates one specific claims family.",
    addedBy: "test",
    publicKey: null,
    attestation: "none",
    ...overrides,
  };
}

function registryWith(assessors: unknown[]): Record<string, unknown> {
  return { registryVersion: ASSESSOR_REGISTRY_VERSION, assessors };
}

describe("assessor registry: the checked-in file", () => {
  test("loads, validates, and yields the demo assessor as data", () => {
    const registry = loadAssessorRegistry(REPO_ROOT);
    expect(registry.version).toBe(ASSESSOR_REGISTRY_VERSION);
    expect(registry.source).toBe("fixtures/assessors.json");
    expect(trustedAssessorIds(registry)).toEqual(["domain:demo.assessor"]);
  });

  test("every entry documents its trust basis and admits whether it signs anything", () => {
    const registry = loadAssessorRegistry(REPO_ROOT);
    for (const assessor of registry.assessors) {
      // The human reviewing the file must be able to see WHY this party counts
      // and HOW STRONG that claim is — an unsigned demo anchor says so.
      expect(assessor.trustBasis.length).toBeGreaterThan(20);
      expect(assessor.addedBy.length).toBeGreaterThan(0);
      if (assessor.attestation === "none") {
        expect(assessor.publicKey).toBeNull();
      }
    }
  });

  test("is deterministic: the same file always yields the same list", () => {
    const first = trustedAssessorIds(loadAssessorRegistry(REPO_ROOT));
    const second = trustedAssessorIds(loadAssessorRegistry(REPO_ROOT));
    expect(first).toEqual(second);
  });

  test("the demo anchor is a demo assumption, stated in the file itself", () => {
    const text = readFileSync(path.join(REPO_ROOT, "fixtures", "assessors.json"), "utf8");
    expect(text).toContain("demo");
    expect(text.toLowerCase()).toContain("not a protocol or global trust decision");
  });
});

describe("assessor registry: validation", () => {
  test("a well-formed entry passes", () => {
    expect(validateAssessorEntry(entry(), "assessors[0]")).toEqual([]);
  });

  test("a produced registry keeps the order of the file", () => {
    const registry = parseAssessorRegistry(
      registryWith([entry({ id: "domain:b.example" }), entry({ id: "domain:a.example" })]),
    );
    expect(trustedAssessorIds(registry)).toEqual(["domain:b.example", "domain:a.example"]);
  });

  test("every problem is reported at once, not one per attempt", () => {
    let caught: AssessorRegistryError | null = null;
    try {
      parseAssessorRegistry(
        registryWith([
          entry({ id: "not-a-domain", kind: "wizard" }),
          entry({ id: "domain:no-basis.example", trustBasis: "" }),
        ]),
      );
    } catch (error) {
      caught = error as AssessorRegistryError;
    }
    expect(caught).toBeInstanceOf(AssessorRegistryError);
    const problems = caught?.problems.join("\n") ?? "";
    expect(problems).toContain("not a domain id");
    expect(problems).toContain("kind must be one of");
    expect(problems).toContain("trustBasis");
    expect(problems.length).toBeGreaterThan(50);
  });

  test("duplicate ids are refused", () => {
    expect(() =>
      parseAssessorRegistry(
        registryWith([entry({ id: "domain:dup.example" }), entry({ id: "domain:dup.example" })]),
      ),
    ).toThrow(/declared twice/);
  });

  test("an empty registry is a refusal to load, not a silent downgrade", () => {
    expect(() => parseAssessorRegistry(registryWith([]))).toThrow(/must not be empty/);
  });

  test("a wrong registry version is refused", () => {
    expect(() => parseAssessorRegistry({ registryVersion: "assessors:v0", assessors: [entry()] })).toThrow(
      /registryVersion/,
    );
  });

  test("a signed attestation without a key is refused", () => {
    expect(() =>
      parseAssessorRegistry(registryWith([entry({ attestation: "detached-signature", publicKey: null })])),
    ).toThrow(/names no publicKey/);
  });

  test("a non-object document is refused", () => {
    expect(() => parseAssessorRegistry([])).toThrow(/not a JSON object/);
    expect(() => parseAssessorRegistry(null)).toThrow(/not a JSON object/);
  });

  test("unparseable JSON on disk is reported, not thrown raw", () => {
    const file = writeRegistry("{ this is not json");
    expect(() => loadAssessorRegistry(path.dirname(file))).toThrow(AssessorRegistryError);
  });

  test("a missing file is reported", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "tagw-empty-"));
    temporaryDirs.push(dir);
    expect(() => loadAssessorRegistry(dir)).toThrow(/not found/);
  });
});

describe("assessor registry: self-attestation is refused", () => {
  test("the gateway's own domain can never be an assessor", () => {
    const problems = validateAssessorEntry(entry({ id: GATEWAY_DOMAIN }), "assessors[0]");
    expect(problems.join(" ")).toContain("must never be its own assessor");
    expect(() => parseAssessorRegistry(registryWith([entry({ id: GATEWAY_DOMAIN })]))).toThrow(
      /its own assessor/,
    );
  });

  test("a registered target can never attest itself", () => {
    const forbidden = forbiddenAssessorIds();
    expect(forbidden).toContain(GATEWAY_DOMAIN);
    expect(forbidden).toContain("participant:demo.analysis-agent");
    // A target's participant id is not even a domain id, so it fails both the
    // format check and the self-attestation check; both must be reported.
    let caught: AssessorRegistryError | null = null;
    try {
      parseAssessorRegistry(registryWith([entry({ id: "participant:demo.analysis-agent" })]));
    } catch (error) {
      caught = error as AssessorRegistryError;
    }
    const problems = caught?.problems.join("\n") ?? "";
    expect(problems).toContain("not a domain id");
    expect(problems).toContain("target must never attest itself");
  });

  test("the forbidden set is derived, not a second hard-coded list", () => {
    // Gateway domain + one participant id per registered target.
    expect(forbiddenAssessorIds().length).toBeGreaterThanOrEqual(2);
    expect(new Set(forbiddenAssessorIds()).size).toBe(forbiddenAssessorIds().length);
  });
});

describe("assessor registry: evaluation follows it (end-to-end)", () => {
  function request() {
    return {
      taskRef: "task:demo.analysis",
      targetRef: "target:demo.analysis-agent",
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

  integrationTest(
    "the checked-in registry reproduces the demo decisions",
    async () => {
      const accepted = await evaluateDelegation(request(), config());
      expect(accepted.decision).toBe("accepted");
      expect(accepted.reproducibility.trustedAssessors).toEqual(["domain:demo.assessor"]);
      expect(accepted.reproducibility.assessorRegistry).toBe("fixtures/assessors.json");
      const provenance = accepted.checks.find((check) => check.check === "provenance");
      expect(provenance?.status).toBe("ok");
    },
    60_000,
  );

  integrationTest(
    "a registry that trusts nobody makes the proof unestablishable",
    async () => {
      // Same fixtures, same evidence — only the trust list changes. The proof
      // cannot be built from an assessor nobody vouches for, so the decision
      // must be needs_review, never accepted and never "rejected".
      const file = writeRegistry(registryWith([entry({ id: "domain:someone-else.example" })]));
      const result = await evaluateDelegation(request(), config({ assessorRegistryPath: file }));
      expect(result.decision).toBe("needs_review");
      const provenance = result.checks.find((check) => check.check === "provenance");
      expect(provenance?.status).toBe("insufficient");
      expect(result.reproducibility.trustedAssessors).toEqual(["domain:someone-else.example"]);
    },
    60_000,
  );

  integrationTest(
    "an unreadable registry fails closed as needs_review, with an error check",
    async () => {
      const file = writeRegistry("{ not json");
      const ledger = new MemoryAuditLedger();
      const result = await evaluateDelegation(
        request(),
        config({ assessorRegistryPath: file, auditLedger: ledger }),
      );
      expect(result.decision).toBe("needs_review");
      const registryCheck = result.checks.find((check) => check.source === "assessor-registry");
      expect(registryCheck?.status).toBe("error");
      expect(registryCheck?.diagnostics.join(" ")).toContain("fail-closed");
      // No silent fallback to the old anchor.
      expect(result.reproducibility.trustedAssessors).toEqual([]);
      expect(result.reproducibility.trustedAssessor).toBe("unresolved");
      // And it is still a recorded decision, not a crash.
      expect(ledger.list()).toHaveLength(1);
      expect(ledger.list()[0]?.decision).toBe("needs_review");
    },
    60_000,
  );
});

describe("assessor registry: what the demo serves matches what it enforces", () => {
  test("/api/scenarios reports the registry's assessors, not a compiled constant", async () => {
    const { createHandler } = await import("../src/demoServer.js");
    const handler = createHandler({
      cbRepoRoot: "/unused",
      uiaRoot: "/unused",
      auditLedgerPath: path.join(mkdtempSync(path.join(tmpdir(), "tagw-tb-")), "ledger.jsonl"),
    });
    const response = await handler(new Request("http://localhost:8080/api/scenarios"));
    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      trustBasis: { trustedAssessors: readonly string[]; assessorRegistry: string; note: string };
    };
    const registry = loadAssessorRegistry(REPO_ROOT);
    expect(body.trustBasis.trustedAssessors).toEqual(trustedAssessorIds(registry));
    expect(body.trustBasis.assessorRegistry).toBe("fixtures/assessors.json");
    expect(body.trustBasis.note).toContain("not a protocol or global trust decision");
  });
});
