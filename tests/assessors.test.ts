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
  assessorRegistryIdentity,
  canonicalDomainId,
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
    // Issue #57 added a second, signed assessor: a decision must be able to show
    // WHICH assessor vouched, which one anchor cannot demonstrate.
    expect(trustedAssessorIds(registry)).toEqual([
      "domain:demo.assessor",
      "domain:assessor.a",
      "domain:assessor.b",
    ]);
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
    ).toThrow(/neither a keyId into the trust root nor a publicKey/);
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
      expect(accepted.reproducibility.trustedAssessors).toEqual([
        "domain:demo.assessor",
        "domain:assessor.a",
        "domain:assessor.b",
      ]);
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

// ---- audit round 1: F-01 (case bypass) and F-02 (digest not bound) --------

describe("assessor registry: F-01 self-attestation cannot be bypassed by spelling", () => {
  const GATEWAY_SPELLINGS = [
    "domain:DEMO.GATEWAY",
    "domain:Demo.Gateway",
    "domain:demo.Gateway",
    "domain:DEMO.gateway",
    "  domain:demo.gateway  ",
  ];

  test("every casing of the gateway's own domain is refused", () => {
    for (const id of GATEWAY_SPELLINGS) {
      // Refused either as a malformed id (padding) or as self-attestation —
      // never accepted.
      expect(() => parseAssessorRegistry(registryWith([entry({ id })])), id).toThrow(
        /its own assessor|not a domain id/,
      );
    }
  });

  test("a canonicalisation-stable spelling is refused specifically as self-attestation", () => {
    // These pass the format check, so canonical comparison is the only thing
    // standing between them and a registered gateway.
    for (const id of ["domain:DEMO.GATEWAY", "domain:Demo.Gateway", "domain:demo.Gateway"]) {
      const problems = validateAssessorEntry(entry({ id }), "assessors[0]");
      expect(problems.join(" "), id).toContain("its own assessor");
      expect(problems.join(" "), id).not.toContain("not a domain id");
    }
  });

  test("every casing of a target's participant id is refused", () => {
    for (const id of [
      "participant:DEMO.ANALYSIS-AGENT",
      "Participant:demo.analysis-agent",
      "participant:Demo.Analysis-Agent",
    ]) {
      expect(() => parseAssessorRegistry(registryWith([entry({ id })])), id).toThrow(
        /target must never attest itself|not a domain id/,
      );
    }
  });

  test("the canonical form is what the registry and evaluation expose", () => {
    const registry = parseAssessorRegistry(registryWith([entry({ id: "domain:Reviewer.Example" })]));
    // One identity for one domain: what UIA is given is canonical.
    expect(trustedAssessorIds(registry)).toEqual(["domain:reviewer.example"]);
    expect(canonicalDomainId("Domain:Reviewer.Example")).toBe("domain:reviewer.example");
  });

  test("two spellings of one domain are one assessor, not two", () => {
    expect(() =>
      parseAssessorRegistry(
        registryWith([entry({ id: "domain:dup.example" }), entry({ id: "domain:DUP.example" })]),
      ),
    ).toThrow(/declared twice/);
  });

  test("the forbidden set is canonical too, so its own comparisons cannot drift", () => {
    for (const id of forbiddenAssessorIds()) {
      expect(id).toBe(canonicalDomainId(id));
    }
  });

  test("a legitimately different domain is still accepted", () => {
    // Guards against over-correction: canonicalisation must not reject
    // neighbours of the gateway's domain.
    const registry = parseAssessorRegistry(
      registryWith([entry({ id: "domain:demo.gateway-other" }), entry({ id: "domain:demo.assessors" })]),
    );
    expect(trustedAssessorIds(registry)).toEqual(["domain:demo.gateway-other", "domain:demo.assessors"]);
  });
});

describe("assessor registry: F-02 the decision is bound to the registry's content", () => {
  integrationTest("the registry carries a content digest that changes with any entry field", async () => {
    const base = loadAssessorRegistry(REPO_ROOT);
    expect(base.digest).toMatch(/^sha256:[0-9a-f]{64}$/);

    // Same ids, different trust basis: the id list cannot tell these apart.
    const rewritten = parseAssessorRegistry(
      registryWith([entry({ id: "domain:demo.assessor", trustBasis: "A different, longer trust story." })]),
    );
    expect(trustedAssessorIds(rewritten)).toEqual(["domain:demo.assessor"]);
    expect(rewritten.digest).not.toBe(base.digest);

    // A key appearing changes it too.
    const keyed = parseAssessorRegistry(
      registryWith([
        entry({ id: "domain:demo.assessor", attestation: "detached-signature", publicKey: "ed25519:abc" }),
      ]),
    );
    expect(keyed.digest).not.toBe(base.digest);
    expect(keyed.digest).not.toBe(rewritten.digest);
  });

  integrationTest("the same registry always yields the same digest, whatever the field order", async () => {
    const first = parseAssessorRegistry(registryWith([entry({ id: "domain:x.example" })]));
    const second = parseAssessorRegistry(registryWith([entry({ id: "domain:x.example" })]));
    expect(first.digest).toBe(second.digest);
    // Key order inside an entry must not matter: build the same entry with its
    // keys in reverse order.
    const reversedEntry = Object.fromEntries(Object.entries(entry({ id: "domain:x.example" })).reverse());
    expect(parseAssessorRegistry(registryWith([reversedEntry])).digest).toBe(first.digest);
  });

  integrationTest(
    "changing the registry changes the decision id, with request and checks identical",
    async () => {
      const request = {
        taskRef: "task:demo.analysis",
        targetRef: "target:demo.analysis-agent",
        invocations: VALID,
        policyProfile: "demo.strict",
      };
      const base = {
        now: DEMO_NOW,
        ...(CB_ROOT === null ? {} : { cbRepoRoot: CB_ROOT }),
        ...(UIA_ROOT === null ? {} : { uiaRoot: UIA_ROOT }),
      };

      // Decision A under the checked-in registry.
      const first = await evaluateDelegation(request, base);
      expect(first.decision).toBe("accepted");

      // Decision B: the SAME ids, so the same checks and the same verdict, but the
      // registry's content differs (a rewritten trust basis).
      const rewritten = writeRegistry(
        registryWith([
          entry({
            id: "domain:demo.assessor",
            kind: "demo-anchor",
            trustBasis: "Rewritten trust basis: same id, different story about why it counts.",
            addedBy: "test",
          }),
        ]),
      );
      const second = await evaluateDelegation(request, { ...base, assessorRegistryPath: rewritten });
      expect(second.decision).toBe(first.decision);

      // Proof that nothing else changed: same checks, same verdict.
      expect(JSON.stringify(second.checks)).toBe(JSON.stringify(first.checks));
      expect(second.reproducibility.assessorRegistryDigest).not.toBe(
        first.reproducibility.assessorRegistryDigest,
      );
      // ...and the ids still differ. This is the finding, inverted.
      expect(second.decisionId).not.toBe(first.decisionId);
    },
    120_000,
  );

  integrationTest(
    "a decision made without a readable registry is bound to 'no registry'",
    async () => {
      const broken = writeRegistry("{ not json");
      const result = await evaluateDelegation(
        {
          taskRef: "task:demo.analysis",
          targetRef: "target:demo.analysis-agent",
          invocations: VALID,
          policyProfile: "demo.strict",
        },
        {
          now: DEMO_NOW,
          ...(CB_ROOT === null ? {} : { cbRepoRoot: CB_ROOT }),
          ...(UIA_ROOT === null ? {} : { uiaRoot: UIA_ROOT }),
          assessorRegistryPath: broken,
        },
      );
      expect(result.reproducibility.assessorRegistryDigest).toBeNull();
      // A full registry and a missing one can never produce the same id.
      const healthy = await evaluateDelegation(
        {
          taskRef: "task:demo.analysis",
          targetRef: "target:demo.analysis-agent",
          invocations: VALID,
          policyProfile: "demo.strict",
        },
        {
          now: DEMO_NOW,
          ...(CB_ROOT === null ? {} : { cbRepoRoot: CB_ROOT }),
          ...(UIA_ROOT === null ? {} : { uiaRoot: UIA_ROOT }),
        },
      );
      expect(healthy.decisionId).not.toBe(result.decisionId);
    },
    120_000,
  );

  test("the decision id material is explicit about the trust basis it binds", async () => {
    const { decisionIdFromMaterial } = await import("../src/orchestrator.js");
    const base = {
      checks: [],
      decision: "accepted" as const,
      evaluatedAt: "2023-11-14T22:13:20.000Z",
      request: {
        taskRef: "task:demo.analysis",
        targetRef: "target:demo.analysis-agent",
        invocations: VALID,
        policyProfile: "demo.strict",
      },
      targetRegistry: "sha256:tttt",
      // Issue #23: no signed evidence in this fixture — `null` is a value.
      signedEvidence: null,
      assessorVerdicts: null,
      // Issue #62: no trust snapshot in this unit fixture; the orchestrator
      // always supplies one.
      trustSnapshot: null,
      policyContract: null,
    };
    const withA = decisionIdFromMaterial({ ...base, trustBasis: "sha256:aaaa" });
    const withB = decisionIdFromMaterial({ ...base, trustBasis: "sha256:bbbb" });
    const without = decisionIdFromMaterial({ ...base, trustBasis: null });
    expect(new Set([withA, withB, without]).size).toBe(3);
    // Deterministic: same material, same id.
    expect(decisionIdFromMaterial({ ...base, trustBasis: "sha256:aaaa" })).toBe(withA);
    // Issue #23: the signed-evidence context is part of the identity, so two
    // decisions made under different bundles or trust roots cannot collide.
    const bundleA = decisionIdFromMaterial({
      ...base,
      trustBasis: "sha256:aaaa",
      signedEvidence: '{"bundleDigest":"sha256:one","keyId":"k1"}',
    });
    const bundleB = decisionIdFromMaterial({
      ...base,
      trustBasis: "sha256:aaaa",
      signedEvidence: '{"bundleDigest":"sha256:two","keyId":"k1"}',
    });
    expect(bundleA).not.toBe(withA);
    expect(bundleA).not.toBe(bundleB);
  });
});

describe("assessor registry: schema precision (audit notes)", () => {
  test("attestation modes have explicit, enforced semantics", () => {
    // none: an unsigned assessor cannot publish a key.
    expect(() =>
      parseAssessorRegistry(registryWith([entry({ attestation: "none", publicKey: "k" })])),
    ).toThrow(/no key to publish/);
    // detached-signature: a key is mandatory.
    expect(() =>
      parseAssessorRegistry(registryWith([entry({ attestation: "detached-signature", publicKey: null })])),
    ).toThrow(/neither a keyId into the trust root nor a publicKey/);
    // credential: the key may live in the credential, so null is allowed.
    expect(() =>
      parseAssessorRegistry(registryWith([entry({ attestation: "credential", publicKey: null })])),
    ).not.toThrow();
    expect(() =>
      parseAssessorRegistry(registryWith([entry({ attestation: "credential", publicKey: "ed25519:abc" })])),
    ).not.toThrow();
  });

  test("unknown fields are refused, so a typo cannot silently drop a guarantee", () => {
    // `trustBasiss` looks like a trust basis and is not one.
    expect(() => parseAssessorRegistry(registryWith([entry({ trustBasiss: "oops" })]))).toThrow(
      /unknown field "trustBasiss"/,
    );
    // A field a future schema might add is refused until this code knows it.
    expect(() => parseAssessorRegistry(registryWith([entry({ revokedAt: "2026-01-01" })]))).toThrow(
      /unknown field "revokedAt"/,
    );
  });

  test("the checked-in registry passes the stricter schema", () => {
    expect(() => loadAssessorRegistry(REPO_ROOT)).not.toThrow();
  });
});

// ---- audit P3 on #40: the schema version is part of the registry identity ---

describe("assessor registry: P3 — registryVersion is part of the digest", () => {
  test("identical entries under a different registryVersion produce a different digest", () => {
    const entries = [entry({ id: "domain:x.example" })];
    const v1 = assessorRegistryIdentity(
      "assessors:local:v1",
      parseAssessorRegistry(registryWith(entries)).assessors,
    );
    const v2 = assessorRegistryIdentity(
      "assessors:local:v2",
      parseAssessorRegistry(registryWith(entries)).assessors,
    );
    // The entries are byte-identical; only the interpretation of the schema
    // differs, and that must be visible in the identity.
    expect(v2).not.toBe(v1);
  });

  test("the same version and entries are stable, whatever the entry key order", () => {
    const forward = parseAssessorRegistry(registryWith([entry({ id: "domain:x.example" })])).assessors;
    const reversedEntry = Object.fromEntries(Object.entries(entry({ id: "domain:x.example" })).reverse());
    const reversed = parseAssessorRegistry(registryWith([reversedEntry])).assessors;
    expect(assessorRegistryIdentity(ASSESSOR_REGISTRY_VERSION, reversed)).toBe(
      assessorRegistryIdentity(ASSESSOR_REGISTRY_VERSION, forward),
    );
  });

  test("the parsed registry's digest is the version-bound identity, not just its entries", () => {
    const registry = parseAssessorRegistry(registryWith([entry({ id: "domain:x.example" })]));
    const expected = `sha256:${assessorRegistryIdentity(registry.version, registry.assessors)}`;
    expect(registry.digest).toBe(expected);
    // Sanity: without the version in the hash this would differ, which is
    // exactly the property the finding asked for.
    expect(registry.digest).not.toBe(
      `sha256:${assessorRegistryIdentity("assessors:local:v0", registry.assessors)}`,
    );
  });

  test("the checked-in registry still loads and has a stable digest", () => {
    const first = loadAssessorRegistry(REPO_ROOT);
    const second = loadAssessorRegistry(REPO_ROOT);
    expect(first.digest).toBe(second.digest);
    expect(first.digest).toMatch(/^sha256:[0-9a-f]{64}$/);
  });
});
