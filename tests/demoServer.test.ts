// Hosted demo server tests (Issue #20 acceptance).
//
// Two halves:
// - route/transport behaviour, driven through plain Request objects with an
//   injected evaluator, so they never need a CB/UIA checkout;
// - end-to-end: the three scenario buttons' requests through the real
//   orchestrator (real CB, real UIA), plus the audit chain the page shows.
//
// The end-to-end half runs whenever the pinned checkouts are resolvable, which
// is how CI provides them (GATEWAY_CB_ROOT / GATEWAY_UIA_ROOT); without them it
// skips instead of passing on stubs.

import { afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { defaultCbRepoRoot } from "../src/adapters/cbAdapter.js";
import { defaultUiaRoot } from "../src/adapters/uiaAdapter.js";
import { FileAuditLedger, MemoryAuditLedger, verifyChain } from "../src/audit.js";
import {
  createHandler,
  DEMO_NOW,
  DEMO_SCENARIOS,
  type DemoServerDeps,
  type DemoServerOptions,
  demoEnvironmentProblems,
  exceptionDetail,
  MAX_REQUEST_BYTES,
  parseEvaluateRequest,
  readAuditView,
  resolveAdapterRoots,
} from "../src/demoServer.js";
import type { DelegationDecision, DelegationRequest } from "../src/orchestrator.js";
import { evaluateDelegation } from "../src/orchestrator.js";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const TMP = mkdtempSync(path.join(tmpdir(), "tagw-demo-server-"));

const temporaryDirs: string[] = [];
afterEach(() => {
  while (temporaryDirs.length > 0) {
    const dir = temporaryDirs.pop();
    if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
  }
});

function tempLedgerPath(): string {
  const dir = mkdtempSync(path.join(TMP, "ledger-"));
  temporaryDirs.push(dir);
  return path.join(dir, "audit-demo.jsonl");
}

const OPTIONS: DemoServerOptions & { cbRepoRoot: string; uiaRoot: string } = {
  cbRepoRoot: "/pins/contract-builder",
  uiaRoot: "/pins/uia",
  auditLedgerPath: "", // replaced per test
};

function handlerWith(overrides: Partial<typeof OPTIONS> = {}, deps: DemoServerDeps = {}) {
  const options = { ...OPTIONS, auditLedgerPath: tempLedgerPath(), ...overrides };
  return { handler: createHandler(options, deps), options };
}

function request(pathname: string, init: RequestInit = {}): Request {
  return new Request(`http://localhost:8080${pathname}`, init);
}

function evaluateBody(payload: unknown): Request {
  return request("/api/evaluate", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload),
  });
}

/** Minimal decision stand-in for transport tests: the handler must not reshape it. */
function stubDecision(overrides: Partial<DelegationDecision> = {}): DelegationDecision {
  return {
    decision: "needs_review",
    decisionId: "decision:sha256:0123456789abcdef",
    evaluatedAt: "2023-11-14T22:13:20.000Z",
    taskRef: "task:demo.analysis",
    targetRef: "target:demo.analysis-agent",
    policyProfile: "demo.strict",
    policyRevision: "v0.1",
    checks: [
      {
        check: "provenance",
        status: "insufficient",
        source: "uia-refimpl",
        diagnostics: ["Required proof not satisfied"],
        evidenceRefs: ["fixtures/targets/demo-analysis-agent-insufficient.json"],
      },
    ],
    policy: {
      decision: "needs_review",
      profile: "demo.strict",
      policyRevision: "v0.1",
      matchedRules: [{ rule: "contract", required: true, status: "ok", matched: true }],
      unmetRules: [
        {
          rule: "provenance",
          required: true,
          status: "insufficient",
          matched: false,
          reason: 'Required check "provenance" could not be established (insufficient).',
        },
      ],
      reasons: ["Required check provenance cannot be established."],
      limitations: [],
    },
    resolutionErrors: [],
    reasons: ["Required check provenance cannot be established."],
    limitations: ["Local demo anchor, not a global trust decision."],
    reproducibility: {
      gatewaySource: "gateway checkout",
      cbSource: "contract-builder pinned",
      uiaSource: "uia pinned",
      wellknownSource: "wellknown-fixture (no network in this MVP)",
      trustedAssessor: "domain:demo.assessor",
      trustedAssessors: ["domain:demo.assessor"],
      assessorRegistry: "fixtures/assessors.json",
      assessorRegistryDigest: "sha256:test-fixture",
      targetRegistry: "built-in (src/targetRegistry.ts, reviewed demo fixtures)",
      targetRegistryDigest: "sha256:test-fixture",
      keyAuthorizationPolicy: "keyauth:v1",
      trustedKeyIds: "demo:evidence-key-2026-12",
      trustSnapshotSource: "fixtures/trust-snapshot.json",
      trustSnapshotStatus: "active",
      trustSnapshotDigest: "sha256:test-fixture",
      trustSnapshotEpoch: 1,
      trustSnapshotError: null,
      environment: "demo",
      gatewayDomain: "domain:demo.gateway",
      note: "Trust in the demo assessor is a local demo anchor, not a protocol or global trust decision.",
    },
    ...overrides,
  };
}

describe("demo server: request validation", () => {
  test("accepts exactly the documented request shape", () => {
    const parsed = parseEvaluateRequest(DEMO_SCENARIOS[0].request);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.request.taskRef).toBe("task:demo.analysis");
    expect(parsed.request.invocations).toHaveLength(1);
  });

  test("rejects unknown fields instead of ignoring them (no path/env override)", () => {
    const parsed = parseEvaluateRequest({
      ...DEMO_SCENARIOS[0].request,
      cbRepoRoot: "/etc",
      command: "rm -rf /",
    });
    expect(parsed.ok).toBe(false);
    if (parsed.ok) return;
    expect(parsed.problems.join(" ")).toContain("cbRepoRoot");
    expect(parsed.problems.join(" ")).toContain("command");
  });

  test("invocations must be objects with the declared fields", () => {
    expect(parseEvaluateRequest({ ...DEMO_SCENARIOS[0].request, invocations: "INVOKE-001" }).ok).toBe(false);
    expect(parseEvaluateRequest({ ...DEMO_SCENARIOS[0].request, invocations: [6] }).ok).toBe(false);
    expect(
      parseEvaluateRequest({
        ...DEMO_SCENARIOS[0].request,
        invocations: [{ id: "I", payload_kind: "dataset-ref", relations: {}, extra: 1 }],
      }).ok,
    ).toBe(false);
    expect(parseEvaluateRequest({ ...DEMO_SCENARIOS[0].request, invocations: [] }).ok).toBe(false);
  });

  test("registry IDs are not validated here: the orchestrator owns them and fails closed", () => {
    const parsed = parseEvaluateRequest({ ...DEMO_SCENARIOS[0].request, taskRef: "task:unknown" });
    expect(parsed.ok).toBe(true);
  });

  test("rejects non-object bodies", () => {
    expect(parseEvaluateRequest([]).ok).toBe(false);
    expect(parseEvaluateRequest("text").ok).toBe(false);
    expect(parseEvaluateRequest(null).ok).toBe(false);
  });

  test("rejects an over-long ref instead of forwarding it", () => {
    expect(parseEvaluateRequest({ ...DEMO_SCENARIOS[0].request, policyProfile: "x".repeat(200) }).ok).toBe(
      false,
    );
  });
});

describe("demo server: routes", () => {
  test("GET / serves the page with a strict content security policy", async () => {
    const { handler } = handlerWith();
    const response = await handler(request("/"));
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toContain("text/html");
    const html = await response.text();
    expect(html).toContain("Trust-aware Agent Gateway");
    expect(html).toContain("Audit trail");
    expect(html).toContain("local demo anchor");
    // No inline script or style: scripts are same-origin plus the analytics origin.
    expect(html).not.toContain("<script>");
    const csp = response.headers.get("content-security-policy") ?? "";
    expect(csp).toContain("default-src 'none'");
    expect(csp).toContain("script-src 'self' https://analytics.zae.life");
    expect(csp).toContain("connect-src 'self' https://analytics.zae.life");
  });

  test("GET / includes the analytics snippet for gateway.zae.life (Issue #105)", async () => {
    const { handler } = handlerWith();
    const response = await handler(request("/"));
    const html = await response.text();
    expect(html).toContain('src="https://analytics.zae.life/script.js"');
    expect(html).toContain('data-website-id="9ce01583-a802-4264-9704-b40b1112623e"');
    expect(html).toContain("defer");
  });

  test("GET /app.js and /styles.css are served from public/", async () => {
    const { handler } = handlerWith();
    const script = await handler(request("/app.js"));
    expect(script.status).toBe(200);
    expect(script.headers.get("content-type")).toContain("javascript");
    expect(await script.text()).toContain("/api/evaluate");
    const css = await handler(request("/styles.css"));
    expect(css.status).toBe(200);
    expect(css.headers.get("content-type")).toContain("text/css");
  });

  test("GET /api/scenarios publishes the three outcomes the page offers", async () => {
    const { handler } = handlerWith();
    const response = await handler(request("/api/scenarios"));
    expect(response.status).toBe(200);
    const body = (await response.json()) as { scenarios: { expected: string }[] };
    expect(body.scenarios.map((scenario) => scenario.expected)).toEqual([
      "accepted",
      "rejected",
      "needs_review",
    ]);
  });

  test("GET /.well-known/agent-card.json serves the checked-in card", async () => {
    const { handler } = handlerWith();
    const response = await handler(request("/.well-known/agent-card.json"));
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("application/json");
    const card = (await response.json()) as { name: string; skills: { id: string }[] };
    expect(card.name).toBe("Trust-aware Agent Gateway");
    expect(card.skills.map((skill) => skill.id)).toContain("evaluate_delegation");
  });

  test("unknown routes are 404 and wrong methods are 405", async () => {
    const { handler } = handlerWith();
    expect((await handler(request("/nope"))).status).toBe(404);
    expect((await handler(request("/../package.json"))).status).toBe(404);
    expect((await handler(request("/%2e%2e/package.json"))).status).toBe(404);
    expect((await handler(request("/api/evaluate"))).status).toBe(405);
    expect((await handler(request("/api/audit", { method: "POST" }))).status).toBe(405);
  });

  test("cross-origin API calls are refused", async () => {
    const { handler } = handlerWith();
    const response = await handler(
      new Request("http://localhost:8080/api/evaluate", {
        method: "POST",
        headers: { "content-type": "application/json", origin: "https://attacker.example" },
        body: JSON.stringify(DEMO_SCENARIOS[0].request),
      }),
    );
    expect(response.status).toBe(403);
    // Same-origin with the same host is served normally.
    const sameOrigin = await handler(
      new Request("http://localhost:8080/api/audit", { headers: { origin: "http://localhost:8080" } }),
    );
    expect(sameOrigin.status).toBe(200);
  });
});

describe("demo server: POST /api/evaluate transport", () => {
  test("returns the orchestrator decision verbatim and appends it to the ledger", async () => {
    const decision = stubDecision();
    const { handler, options } = handlerWith({}, { evaluate: async () => decision });
    const response = await handler(evaluateBody(DEMO_SCENARIOS[0].request));
    expect(response.status).toBe(200);
    const body = (await response.json()) as { decision: DelegationDecision };
    expect(body.decision).toEqual(JSON.parse(JSON.stringify(decision)));
    // The injected evaluator replaced the orchestrator, so the ledger is the
    // real one only when the real orchestrator runs (covered end-to-end below).
    expect(options.auditLedgerPath).toBeString();
  });

  test("passes the injected clock and paths, never client values", async () => {
    type EvalConfig = Parameters<NonNullable<DemoServerDeps["evaluate"]>>[1];
    // Assigned inside an async callback, so TS would narrow it to null.
    const capture: { value: EvalConfig | null } = { value: null };
    const { handler, options } = handlerWith(
      { now: DEMO_NOW },
      {
        evaluate: async (_request: DelegationRequest, config: EvalConfig) => {
          capture.value = config;
          return stubDecision();
        },
      },
    );
    await handler(evaluateBody(DEMO_SCENARIOS[0].request));
    // Persistence is not passed to the evaluator: the server appends the
    // decision itself, after it has proven the decision returnable (finding F-02).
    expect("auditLedgerPath" in (capture.value ?? {})).toBe(false);
    // An EXPLICIT clock injection is honoured verbatim (deterministic tests).
    expect(capture.value?.now).toBe(DEMO_NOW);
    expect(capture.value?.cbRepoRoot).toBe(OPTIONS.cbRepoRoot);
    expect(capture.value?.uiaRoot).toBe(OPTIONS.uiaRoot);
    expect(options.auditLedgerPath).toBeString();
  });

  test("the runtime clock is the real clock when no clock is injected", async () => {
    // The demo's pinned instant is a SCENARIO time, not a runtime default: a
    // 2026-issued trust snapshot must not be judged against November 2023.
    type EvalConfig = Parameters<NonNullable<DemoServerDeps["evaluate"]>>[1];
    const capture: { value: EvalConfig | null } = { value: null };
    const before = Date.now();
    const { handler } = handlerWith(
      {},
      {
        evaluate: async (_request: DelegationRequest, config: EvalConfig) => {
          capture.value = config;
          return stubDecision();
        },
      },
    );
    await handler(evaluateBody(DEMO_SCENARIOS[0].request));
    const captured = capture.value?.now ?? 0;
    expect(captured).toBeGreaterThanOrEqual(before);
    expect(captured).toBeLessThanOrEqual(Date.now());
    expect(captured).not.toBe(DEMO_NOW);
  });

  test("refuses bodies over the cap without reading them all", async () => {
    const { handler } = handlerWith();
    const huge = JSON.stringify({ taskRef: "a".repeat(MAX_REQUEST_BYTES + 1000) });
    const response = await handler(
      request("/api/evaluate", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: huge,
      }),
    );
    expect(response.status).toBe(413);
  });

  test("415 for a non-JSON content type, 400 for malformed JSON and unknown fields", async () => {
    const { handler } = handlerWith();
    const wrongType = await handler(request("/api/evaluate", { method: "POST", body: "{}" }));
    expect(wrongType.status).toBe(415);
    const malformed = await handler(
      request("/api/evaluate", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{oops",
      }),
    );
    expect(malformed.status).toBe(400);
    const unknown = await handler(evaluateBody({ ...DEMO_SCENARIOS[0].request, extra: 1 }));
    expect(unknown.status).toBe(400);
    const body = (await unknown.json()) as { error: { problems: string[] } };
    expect(body.error.problems.join(" ")).toContain("extra");
  });

  test("an evaluator that throws yields 503 and appends nothing, never an accept", async () => {
    const ledgerPath = tempLedgerPath();
    const { handler } = handlerWith(
      { auditLedgerPath: ledgerPath },
      {
        evaluate: async () => {
          throw new Error("CB workspace exhausted");
        },
      },
    );
    const response = await handler(evaluateBody(DEMO_SCENARIOS[0].request));
    expect(response.status).toBe(503);
    const body = (await response.json()) as { error: { code: string; message: string } };
    expect(body.error.code).toBe("evaluation_failed");
    // The internal message can carry absolute paths; the client gets a category.
    expect(body.error.message).not.toContain("CB workspace exhausted");
    expect(body.error.message).not.toContain("/");
    expect(readAuditView(ledgerPath, 5).records).toBe(0);
  });

  test("an evaluator that hangs is time-boxed", async () => {
    const { handler } = handlerWith(
      { evaluationTimeoutMs: 50 },
      {
        evaluate: () => new Promise<DelegationDecision>(() => {}),
      },
    );
    const response = await handler(evaluateBody(DEMO_SCENARIOS[0].request));
    expect(response.status).toBe(503);
  });
});

describe("demo server: audit view", () => {
  test("an absent ledger is an empty, valid chain rather than an error", () => {
    const view = readAuditView(tempLedgerPath(), 5);
    expect(view.chain).toBe("VERIFIED");
    expect(view.records).toBe(0);
  });

  test("tampering with a record turns the chain BROKEN", () => {
    const ledgerPath = tempLedgerPath();
    const ledger = new FileAuditLedger(ledgerPath);
    ledger.append(stubDecision());
    ledger.append(stubDecision({ decisionId: "decision:sha256:fedcba9876543210" }));
    expect(readAuditView(ledgerPath, 5).chain).toBe("VERIFIED");

    const lines = readFileSync(ledgerPath, "utf8").trim().split("\n");
    const first = JSON.parse(lines[0] ?? "{}") as Record<string, unknown>;
    first.decision = "accepted";
    writeFileSync(ledgerPath, `${[JSON.stringify(first), lines[1]].join("\n")}\n`);

    const view = readAuditView(ledgerPath, 5);
    expect(view.chain).toBe("BROKEN");
    expect(view.verified).toBe(false);
    expect(view.chainDetail).toContain("record-digest-mismatch");
  });

  test("records are newest first and capped by limit", () => {
    const ledgerPath = tempLedgerPath();
    const ledger = new FileAuditLedger(ledgerPath);
    for (let index = 0; index < 4; index += 1) {
      ledger.append(stubDecision({ decisionId: `decision:sha256:${String(index).padStart(16, "0")}` }));
    }
    const view = readAuditView(ledgerPath, 2);
    expect(view.records).toBe(4);
    expect((view.records_shown as { seq: number }[]).map((record) => record.seq)).toEqual([3, 2]);
  });

  test("GET /api/audit validates its limit", async () => {
    const { handler } = handlerWith();
    expect((await handler(request("/api/audit?limit=0"))).status).toBe(400);
    expect((await handler(request("/api/audit?limit=101"))).status).toBe(400);
    expect((await handler(request("/api/audit?limit=abc"))).status).toBe(400);
    expect((await handler(request("/api/audit?limit=5"))).status).toBe(200);
  });

  test("the memory ledger also verifies, so the view is not file-specific", () => {
    const ledger = new MemoryAuditLedger();
    ledger.append(stubDecision());
    expect(verifyChain(ledger.list()).valid).toBe(true);
  });
});

describe("demo server: startup contract", () => {
  test("adapter roots must be explicit and must contain the pinned entrypoints", () => {
    expect(() => resolveAdapterRoots({})).toThrow(/GATEWAY_CB_ROOT is not set/);
    expect(() =>
      resolveAdapterRoots({ GATEWAY_CB_ROOT: "/nonexistent", GATEWAY_UIA_ROOT: REPO_ROOT }),
    ).toThrow(/GATEWAY_CB_ROOT=\/nonexistent/);
    const cbDir = mkdtempSync(path.join(TMP, "cb-root-"));
    const uiaDir = mkdtempSync(path.join(TMP, "uia-root-"));
    temporaryDirs.push(cbDir, uiaDir);
    mkdirSync(path.join(cbDir, "spec"), { recursive: true });
    writeFileSync(path.join(cbDir, "spec", "build.ts"), "export {};\n");
    mkdirSync(path.join(uiaDir, "src"), { recursive: true });
    writeFileSync(path.join(uiaDir, "src", "index.ts"), "export {};\n");
    const roots = resolveAdapterRoots({ GATEWAY_CB_ROOT: cbDir, GATEWAY_UIA_ROOT: uiaDir });
    expect(roots.cbRepoRoot).toBe(cbDir);
    expect(roots.uiaRoot).toBe(uiaDir);
  });

  test("a pinned checkout that exists but lacks the entrypoint fails closed", () => {
    const dir = mkdtempSync(path.join(TMP, "empty-cb-"));
    temporaryDirs.push(dir);
    expect(() => resolveAdapterRoots({ GATEWAY_CB_ROOT: dir, GATEWAY_UIA_ROOT: dir })).toThrow(
      /spec\/build\.ts/,
    );
  });

  test("live Wellknown is refused, not silently ignored", () => {
    expect(demoEnvironmentProblems({ GATEWAY_WELLKNOWN_LIVE: "1" })).toHaveLength(1);
    expect(demoEnvironmentProblems({})).toHaveLength(0);
    expect(demoEnvironmentProblems({ GATEWAY_WELLKNOWN_LIVE: "0" })).toHaveLength(0);
  });
});

// ---- end-to-end against the real orchestrator ------------------------------

const CB_ROOT = process.env.GATEWAY_CB_ROOT ?? defaultCbRepoRoot(REPO_ROOT);
const UIA_ROOT = process.env.GATEWAY_UIA_ROOT ?? defaultUiaRoot(REPO_ROOT);
const INTEGRATION = CB_ROOT !== null && UIA_ROOT !== null;
const integrationTest = INTEGRATION ? test : test.skip;

describe("demo server: end-to-end with the real orchestrator", () => {
  integrationTest(
    "all three scenario buttons produce the expected decisions through the API",
    async () => {
      const ledgerPath = tempLedgerPath();
      const handler = createHandler(
        { cbRepoRoot: CB_ROOT ?? "", uiaRoot: UIA_ROOT ?? "", auditLedgerPath: ledgerPath },
        {},
      );
      const outcomes: string[] = [];
      for (const scenario of DEMO_SCENARIOS) {
        const response = await handler(evaluateBody(scenario.request));
        expect(response.status).toBe(200);
        const body = (await response.json()) as { decision: DelegationDecision };
        expect(body.decision.decisionId).toStartWith("decision:sha256:");
        outcomes.push(body.decision.decision);
      }
      expect(outcomes).toEqual(["accepted", "rejected", "needs_review"]);

      const audit = await handler(request("/api/audit?limit=10"));
      const view = (await audit.json()) as { chain: string; records: number };
      expect(view.chain).toBe("VERIFIED");
      expect(view.records).toBe(3);
    },
    120_000,
  );

  integrationTest(
    "needs_review explains the human review requirement",
    async () => {
      const handler = createHandler({
        cbRepoRoot: CB_ROOT ?? "",
        uiaRoot: UIA_ROOT ?? "",
        auditLedgerPath: tempLedgerPath(),
      });
      const scenario = DEMO_SCENARIOS.find((candidate) => candidate.expected === "needs_review");
      expect(scenario).toBeDefined();
      if (scenario === undefined) return;
      const response = await handler(evaluateBody(scenario.request));
      const body = (await response.json()) as { decision: DelegationDecision };
      expect(body.decision.decision).toBe("needs_review");
      const provenance = body.decision.checks.find((check) => check.check === "provenance");
      expect(provenance?.status).toBe("insufficient");
      expect(body.decision.policy?.unmetRules.map((rule) => rule.rule)).toEqual(["provenance"]);
      expect(body.decision.reasons.join(" ")).toContain("Human review is required");
      // The Wellknown observation is supplementary and never flips the decision.
      const wellknown = body.decision.checks.find((check) => check.check === "discovery_observation");
      expect(wellknown?.source).toBe("wellknown-fixture");
    },
    120_000,
  );

  integrationTest(
    "unknown registry refs over HTTP are needs_review, never an accept",
    async () => {
      const handler = createHandler({
        cbRepoRoot: CB_ROOT ?? "",
        uiaRoot: UIA_ROOT ?? "",
        auditLedgerPath: tempLedgerPath(),
      });
      const response = await handler(
        evaluateBody({ ...DEMO_SCENARIOS[0].request, targetRef: "target:not.registered" }),
      );
      expect(response.status).toBe(200);
      const body = (await response.json()) as { decision: DelegationDecision };
      expect(body.decision.decision).toBe("needs_review");
      expect(body.decision.resolutionErrors.join(" ")).toContain("target:not.registered");
    },
    60_000,
  );
});

describe("hosted demo: published links", () => {
  test("README links the hosted demo and the agent card names it as its url", async () => {
    const readme = await Bun.file(path.join(REPO_ROOT, "README.md")).text();
    const card = JSON.parse(
      await Bun.file(path.join(REPO_ROOT, ".well-known", "agent-card.json")).text(),
    ) as { url: string };
    expect(card.url).toMatch(/^https:\/\//);
    expect(card.url).not.toContain("github.com");
    const host = new URL(card.url).host;
    expect(readme).toContain(host);
  });
});

// ---- audit follow-up: F-01, F-02, F-03 ------------------------------------

describe("demo server: F-01 concurrent evaluation bound", () => {
  /**
   * An evaluator that blocks until the test releases it, tracking how many ran
   * at once. Releases are queued: with more than one evaluation in flight a
   * single `release` slot would drop one of the waiters and hang the test.
   */
  function controlledEvaluator() {
    const waiters: (() => void)[] = [];
    const gate = { concurrent: 0, started: 0, maxSeen: 0 };
    const evaluate = async (): Promise<DelegationDecision> => {
      gate.started += 1;
      gate.concurrent += 1;
      gate.maxSeen = Math.max(gate.maxSeen, gate.concurrent);
      try {
        await new Promise<void>((resolve) => {
          waiters.push(resolve);
        });
        return stubDecision();
      } finally {
        gate.concurrent -= 1;
      }
    };
    /** Releases every waiting evaluation and returns how many were waiting. */
    const releaseAll = (): number => {
      const pending = waiters.splice(0, waiters.length);
      for (const resolve of pending) resolve();
      return pending.length;
    };
    return { gate, evaluate, releaseAll };
  }

  test("a request over the limit is refused with 429 + Retry-After and never starts work", async () => {
    const { gate, evaluate, releaseAll } = controlledEvaluator();
    const { handler } = handlerWith({ maxConcurrentEvaluations: 1 }, { evaluate });

    const first = handler(evaluateBody(DEMO_SCENARIOS[0].request));
    // Let the first request take its slot.
    await Bun.sleep(5);

    const refused = await handler(evaluateBody(DEMO_SCENARIOS[0].request));
    expect(refused.status).toBe(429);
    expect(refused.headers.get("retry-after")).toBeString();
    const body = (await refused.json()) as { error: { code: string; limit: number; in_flight: number } };
    expect(body.error.code).toBe("too_many_requests");
    expect(body.error.limit).toBe(1);
    expect(body.error.in_flight).toBe(1);
    // The refused request started no evaluation: the resource limit, not a counter.
    expect(gate.started).toBe(1);

    releaseAll();
    expect((await first).status).toBe(200);
    // With the slot free again, the next request is served.
    const after = handler(evaluateBody(DEMO_SCENARIOS[0].request));
    await Bun.sleep(5);
    releaseAll();
    expect((await after).status).toBe(200);
    expect(gate.maxSeen).toBe(1);
  });

  test("the bound holds under a burst: no more than N evaluations ever run together", async () => {
    const { gate, evaluate, releaseAll } = controlledEvaluator();
    const { handler } = handlerWith({ maxConcurrentEvaluations: 2 }, { evaluate });
    const requests = Array.from({ length: 6 }, () => handler(evaluateBody(DEMO_SCENARIOS[0].request)));
    await Bun.sleep(10);
    expect(gate.started).toBe(2);
    // Release the two that hold slots; the refused requests never reach the
    // evaluator, so exactly two evaluations ever start.
    expect(releaseAll()).toBe(2);
    const statuses = (await Promise.all(requests)).map((response) => response.status);
    expect(statuses.filter((status) => status === 200)).toHaveLength(2);
    expect(statuses.filter((status) => status === 429)).toHaveLength(4);
    expect(gate.maxSeen).toBeLessThanOrEqual(2);
    // A 429 is a refusal, never a decision: nothing was persisted for it.
    expect(readAuditView(tempLedgerPath(), 5).records).toBe(0);
  });

  test("the slot is released even when the evaluation throws", async () => {
    let calls = 0;
    const { handler } = handlerWith(
      { maxConcurrentEvaluations: 1 },
      {
        evaluate: async () => {
          calls += 1;
          if (calls === 1) throw new Error("boom");
          return stubDecision();
        },
      },
    );
    expect((await handler(evaluateBody(DEMO_SCENARIOS[0].request))).status).toBe(503);
    expect((await handler(evaluateBody(DEMO_SCENARIOS[0].request))).status).toBe(200);
    expect(calls).toBe(2);
  });
});

describe("demo server: F-02 timeout and persistence semantics", () => {
  test("an evaluation that completes after the HTTP timeout appends nothing", async () => {
    // Assigned inside the evaluator, so TS would narrow a plain `let` to null.
    const box: { release: (() => void) | null } = { release: null };
    let completed = false;
    const persisted: string[] = [];
    const { handler, options } = handlerWith(
      { evaluationTimeoutMs: 30 },
      {
        // Completes long after the server has answered 503.
        evaluate: async () => {
          await new Promise<void>((resolve) => {
            box.release = resolve;
          });
          completed = true;
          return stubDecision();
        },
        persist: (decision) => persisted.push(decision.decisionId),
      },
    );

    const response = await handler(evaluateBody(DEMO_SCENARIOS[0].request));
    expect(response.status).toBe(503);
    expect(((await response.json()) as { error: { code: string } }).error.code).toBe("evaluation_failed");

    // The late completion now happens; it must not reach the ledger.
    box.release?.();
    await Bun.sleep(20);
    expect(completed).toBe(true);
    expect(persisted).toHaveLength(0);
    expect(readAuditView(options.auditLedgerPath, 5).records).toBe(0);
  });

  test("a returned decision is persisted exactly once, by the server", async () => {
    const persisted: string[] = [];
    const { handler } = handlerWith(
      {},
      {
        evaluate: async () => stubDecision(),
        persist: (decision) => persisted.push(decision.decisionId),
      },
    );
    const response = await handler(evaluateBody(DEMO_SCENARIOS[0].request));
    expect(response.status).toBe(200);
    expect(persisted).toEqual([stubDecision().decisionId]);
  });

  test("the evaluator is never handed a ledger path it could write to", async () => {
    let sawLedger = true;
    const { handler } = handlerWith(
      {},
      {
        evaluate: async (_request, config) => {
          sawLedger = "auditLedgerPath" in config || "auditLedger" in config;
          return stubDecision();
        },
      },
    );
    expect((await handler(evaluateBody(DEMO_SCENARIOS[0].request))).status).toBe(200);
    expect(sawLedger).toBe(false);
  });

  test("a persistence failure fails the request closed instead of reporting an unrecorded decision", async () => {
    const { handler } = handlerWith(
      {},
      {
        evaluate: async () => stubDecision(),
        persist: () => {
          throw new Error("disk full");
        },
      },
    );
    const response = await handler(evaluateBody(DEMO_SCENARIOS[0].request));
    expect(response.status).toBe(503);
    const body = (await response.json()) as { error: { code: string; message: string } };
    expect(body.error.code).toBe("persistence_failed");
    // Still fails closed, but without echoing the internal error (an OS error
    // here names the ledger's absolute path).
    expect(body.error.message).not.toContain("disk full");
    expect(body.error.message).not.toContain("/");
  });

  test("a decision that cannot be returned (too large) is not recorded either", async () => {
    const persisted: string[] = [];
    const { handler } = handlerWith(
      {},
      {
        evaluate: async () => stubDecision({ limitations: ["x".repeat(700_000)] }),
        persist: (decision) => persisted.push(decision.decisionId),
      },
    );
    const response = await handler(evaluateBody(DEMO_SCENARIOS[0].request));
    expect(response.status).toBe(500);
    expect(persisted).toHaveLength(0);
  });
});

describe("demo server: F-03 unresolved references reach the audit ledger", () => {
  test("a resolution-failure decision appears in the ledger and the chain stays VERIFIED", async () => {
    const ledgerPath = tempLedgerPath();
    const handler = createHandler(
      {
        // Resolution fails before any adapter is consulted, so no CB/UIA
        // checkout is needed for this path.
        cbRepoRoot: "/pins/contract-builder",
        uiaRoot: "/pins/uia",
        auditLedgerPath: ledgerPath,
      },
      {},
    );
    const response = await handler(
      evaluateBody({ ...DEMO_SCENARIOS[0].request, taskRef: "task:not.registered" }),
    );
    expect(response.status).toBe(200);
    const body = (await response.json()) as { decision: DelegationDecision };
    // Still needs_review, not an error.
    expect(body.decision.decision).toBe("needs_review");
    expect(body.decision.resolutionErrors.join(" ")).toContain("task:not.registered");

    const audit = (await (await handler(request("/api/audit"))).json()) as {
      chain: string;
      records: number;
      records_shown: { decision: string; taskRef: string; decisionId: string }[];
    };
    expect(audit.chain).toBe("VERIFIED");
    expect(audit.records).toBe(1);
    expect(audit.records_shown[0]?.decision).toBe("needs_review");
    expect(audit.records_shown[0]?.taskRef).toBe("task:not.registered");
    expect(audit.records_shown[0]?.decisionId).toBe(body.decision.decisionId);

    // A second unresolved reference chains onto the first: the ledger stays one
    // append-only history across all outcomes.
    const second = await handler(
      evaluateBody({ ...DEMO_SCENARIOS[0].request, policyProfile: "demo.unknown-policy" }),
    );
    expect(second.status).toBe(200);
    const after = (await (await handler(request("/api/audit"))).json()) as { chain: string; records: number };
    expect(after.records).toBe(2);
    expect(after.chain).toBe("VERIFIED");
  });

  test("orchestrator: an unresolved-reference decision is audited, with the same digest chain", async () => {
    const ledgerPath = tempLedgerPath();
    const decision = await evaluateDelegation(
      {
        taskRef: "task:nope",
        targetRef: "target:demo.analysis-agent",
        invocations: [],
        policyProfile: "demo.strict",
      },
      { now: DEMO_NOW, auditLedgerPath: ledgerPath },
    );
    expect(decision.decision).toBe("needs_review");
    expect(decision.policy).toBeNull();
    const records = new FileAuditLedger(ledgerPath).list();
    expect(records).toHaveLength(1);
    expect(records[0]?.decision).toBe("needs_review");
    expect(records[0]?.resolutionErrors[0]).toContain("Unknown task_ref");
    expect(verifyChain(records).valid).toBe(true);
  });
});

describe("demo server: F-01 timeout interaction — a slot outlives the HTTP request", () => {
  /**
   * An evaluator that knows how many evaluations are actually running at once
   * *inside the evaluator* — the ground truth the bound must hold against,
   * independent of any server-side counter and independently of the HTTP
   * response having been sent.
   */
  function slowEvaluator(msPerEvaluation: number) {
    const state = { running: 0, maxRunning: 0, started: 0, finished: 0 };
    const pending: (() => void)[] = [];
    const evaluate = async (): Promise<DelegationDecision> => {
      state.started += 1;
      state.running += 1;
      state.maxRunning = Math.max(state.maxRunning, state.running);
      try {
        await new Promise<void>((resolve) => {
          const timer = setTimeout(resolve, msPerEvaluation);
          pending.push(() => {
            clearTimeout(timer);
            resolve();
          });
        });
        return stubDecision();
      } finally {
        state.running -= 1;
        state.finished += 1;
      }
    };
    /** Lets every evaluation still running finish immediately. */
    const releaseAll = (): number => {
      const waiting = pending.splice(0, pending.length);
      for (const release of waiting) release();
      return waiting.length;
    };
    return { state, evaluate, releaseAll };
  }

  test("evaluations that outlive the HTTP timeout keep their slots: the bound still holds", async () => {
    // Every evaluation takes far longer than the budget, so every request times
    // out while its evaluation keeps running in the background.
    const { state, evaluate, releaseAll } = slowEvaluator(10_000);
    const { handler } = handlerWith({ maxConcurrentEvaluations: 2, evaluationTimeoutMs: 25 }, { evaluate });

    const first = await handler(evaluateBody(DEMO_SCENARIOS[0].request));
    const second = await handler(evaluateBody(DEMO_SCENARIOS[0].request));
    expect(first.status).toBe(503);
    expect(second.status).toBe(503);
    // Both timed out, but both evaluations are STILL running and hold their slots.
    expect(state.running).toBe(2);

    // The old bug: the slots were freed on timeout, so this third request would
    // start a third evaluation. Now it must be refused without starting one.
    const third = await handler(evaluateBody(DEMO_SCENARIOS[0].request));
    expect(third.status).toBe(429);
    expect(state.started).toBe(2);
    expect(state.running).toBe(2);
    expect(state.maxRunning).toBe(2);

    // Releasing the background work frees the slots; the bound never moved.
    expect(releaseAll()).toBe(2);
    await Bun.sleep(20);
    expect(state.running).toBe(0);
    expect(state.finished).toBe(2);
    expect(state.maxRunning).toBeLessThanOrEqual(2);
  });

  test("a burst of timeouts never pushes live evaluations past the limit", async () => {
    const { state, evaluate, releaseAll } = slowEvaluator(10_000);
    const { handler } = handlerWith({ maxConcurrentEvaluations: 3, evaluationTimeoutMs: 20 }, { evaluate });

    // 10 concurrent requests against a limit of 3, all timing out.
    const responses = await Promise.all(
      Array.from({ length: 10 }, () => handler(evaluateBody(DEMO_SCENARIOS[0].request))),
    );
    const statuses = responses.map((response) => response.status);
    expect(statuses.filter((status) => status === 503)).toHaveLength(3);
    expect(statuses.filter((status) => status === 429)).toHaveLength(7);
    // The invariant the finding is about: at no point did more than 3
    // evaluations actually run.
    expect(state.started).toBe(3);
    expect(state.running).toBe(3);
    expect(state.maxRunning).toBe(3);

    // And while they finish, further requests stay refused until slots free up.
    const during = await handler(evaluateBody(DEMO_SCENARIOS[0].request));
    expect(during.status).toBe(429);
    releaseAll();
    await Bun.sleep(20);
    expect(state.running).toBe(0);
    expect(state.maxRunning).toBe(3);
  });

  test("nothing a timed-out evaluation eventually returns reaches the ledger", async () => {
    const ledgerPath = tempLedgerPath();
    const slow = async (): Promise<DelegationDecision> => {
      await Bun.sleep(80);
      return stubDecision();
    };
    const { handler } = handlerWith(
      { auditLedgerPath: ledgerPath, evaluationTimeoutMs: 10 },
      { evaluate: slow },
    );
    const response = await handler(evaluateBody(DEMO_SCENARIOS[0].request));
    expect(response.status).toBe(503);
    const body = (await response.json()) as { error: { message: string; note: string } };
    expect(body.error.message).not.toContain("/");
    expect(body.error.note).toContain("nothing was appended");

    await Bun.sleep(150); // the evaluation has now completed
    expect(readAuditView(ledgerPath, 5).records).toBe(0);
  });

  test("the timeout response tells the client the slot is still occupied", async () => {
    const { evaluate, releaseAll } = slowEvaluator(10_000);
    const { handler } = handlerWith({ maxConcurrentEvaluations: 2, evaluationTimeoutMs: 20 }, { evaluate });
    const response = await handler(evaluateBody(DEMO_SCENARIOS[0].request));
    expect(response.status).toBe(503);
    const body = (await response.json()) as { error: { code: string; in_flight: number } };
    expect(body.error.code).toBe("evaluation_failed");
    expect(body.error.in_flight).toBe(1);
    releaseAll();
    await Bun.sleep(10);
  });
});

describe("demo server: no host internals in responses", () => {
  test("the audit response names the ledger logically, never by path", async () => {
    const ledgerPath = tempLedgerPath();
    const { handler } = handlerWith({ auditLedgerPath: ledgerPath });
    const response = await handler(request("/api/audit"));
    const text = await response.text();
    expect(text).not.toContain(ledgerPath);
    expect(text).not.toContain("/tmp/");
    const body = JSON.parse(text) as { ledger: string; path?: string };
    expect(body.path).toBeUndefined();
    expect(body.ledger).toBeString();

    // Driven end-to-end through the real evaluator too: one decision, then the view.
    const real = createHandler({
      cbRepoRoot: "/nonexistent",
      uiaRoot: "/nonexistent",
      auditLedgerPath: ledgerPath,
    });
    await real(evaluateBody({ ...DEMO_SCENARIOS[0].request, taskRef: "task:unknown" }));
    const realText = await (await real(request("/api/audit"))).text();
    expect(realText).not.toContain(ledgerPath);
    expect(realText).toContain('"chain":"VERIFIED"');
  });

  test("error responses never carry a stack or a host path", async () => {
    const ledgerPath = tempLedgerPath();
    const { handler } = handlerWith(
      { auditLedgerPath: ledgerPath },
      {
        evaluate: async () => {
          throw new Error(`ENOENT: open '${ledgerPath}' failed`);
        },
        persist: () => {
          throw new Error(`EACCES: open '${ledgerPath}' failed`);
        },
      },
    );
    // An arbitrary unknown route, a malformed encoding and a failing evaluation
    // all answer with a category and no internals.
    const bodies: string[] = [];
    for (const target of ["/%E0%A4%A", "/no/such/route", "/../etc/passwd"]) {
      const response = await handler(request(target));
      bodies.push(await response.text());
    }
    const evaluate = await handler(evaluateBody(DEMO_SCENARIOS[0].request));
    bodies.push(await evaluate.text());
    for (const text of bodies) {
      expect(text).not.toContain(ledgerPath);
      expect(text).not.toContain("/tmp/");
      expect(text).not.toContain("ENOENT");
      expect(text).not.toContain("EACCES");
    }
  });
});

// ---- Issue #38: server-side logging with correlation IDs -------------------

describe("demo server: Issue #38 structured logging and correlation ids", () => {
  function captureLogger(): {
    entries: Record<string, unknown>[];
    logger: NonNullable<DemoServerDeps["logger"]>;
  } {
    const entries: Record<string, unknown>[] = [];
    return { entries, logger: (entry: Record<string, unknown>): void => void entries.push(entry) };
  }

  function evaluateOutcome(
    entries: Record<string, unknown>[],
    outcome: string,
  ): Record<string, unknown> | null {
    return entries.find((entry) => entry.outcome === outcome) ?? null;
  }

  test("every response carries an opaque x-request-id, 200s log nothing", async () => {
    const { entries, logger } = captureLogger();
    const { handler } = handlerWith({}, { evaluate: async () => stubDecision(), logger });
    const ok = await handler(evaluateBody(DEMO_SCENARIOS[0].request));
    expect(ok.status).toBe(200);
    expect(ok.headers.get("x-request-id")).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
    );
    expect(entries).toHaveLength(0);

    const audit = await handler(request("/api/audit"));
    expect(audit.headers.get("x-request-id")).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
    );
    expect(entries).toHaveLength(0);
  });

  test("a failing evaluation logs the exception to the sink while the body stays sanitised", async () => {
    const ledgerPath = tempLedgerPath();
    const { entries, logger } = captureLogger();
    const { handler } = handlerWith(
      { auditLedgerPath: ledgerPath },
      {
        evaluate: async () => {
          throw new Error(`ENOENT: open '${ledgerPath}' failed`);
        },
        logger,
      },
    );
    const response = await handler(evaluateBody(DEMO_SCENARIOS[0].request));
    expect(response.status).toBe(503);
    const body = (await response.json()) as { error: { code: string; message: string } };
    expect(body.error.code).toBe("evaluation_failed");

    // The log line has what the operator needs; the body must not.
    const entry = evaluateOutcome(entries, "evaluation_failed");
    expect(entry).not.toBeNull();
    expect(typeof entry?.requestId).toBe("string");
    expect(entry?.route).toBe("/api/evaluate");
    expect(entry?.timed_out).toBe(false);
    expect(JSON.stringify(entry)).toContain("ENOENT");
    expect(JSON.stringify(entry)).toContain(ledgerPath);
    // The correlation id on the wire matches the one in the log.
    expect(body.error.message).not.toContain("ENOENT");
    expect(body.error.message).not.toContain("/");
    expect(response.headers.get("x-request-id")).toBe(String(entry?.requestId));
    // And the standard non-200 line is present too, tied to the same request.
    const generic = entries.find((candidate) => candidate.status === 503);
    expect(generic?.requestId).toBe(entry?.requestId);
    expect(generic?.code).toBe("evaluation_failed");
    expect(readAuditView(ledgerPath, 5).records).toBe(0);
  });

  test("a timed-out evaluation is distinguishable from a crash in the log", async () => {
    const { entries, logger } = captureLogger();
    const { handler } = handlerWith(
      { evaluationTimeoutMs: 30 },
      { evaluate: () => new Promise<DelegationDecision>(() => {}), logger },
    );
    const response = await handler(evaluateBody(DEMO_SCENARIOS[0].request));
    expect(response.status).toBe(503);
    const entry = evaluateOutcome(entries, "evaluation_failed");
    expect(entry?.timed_out).toBe(true);
    expect(entry?.exception).toBeInstanceOf(Object);
  });

  test("a persistence failure logs the ledger error without leaking it to the client", async () => {
    const { entries, logger } = captureLogger();
    const { handler } = handlerWith(
      {},
      {
        evaluate: async () => stubDecision(),
        persist: () => {
          throw new Error("disk full at /var/lib/ledger");
        },
        logger,
      },
    );
    const response = await handler(evaluateBody(DEMO_SCENARIOS[0].request));
    expect(response.status).toBe(503);
    const entry = evaluateOutcome(entries, "persistence_failed");
    expect(JSON.stringify(entry)).toContain("disk full");
    expect(JSON.stringify(entry)).toContain("/var/lib/ledger");
    const bodyText = await response.text();
    expect(bodyText).not.toContain("disk full");
    expect(bodyText).not.toContain("/var/lib/ledger");
  });

  test("a result too large to return is logged, not silently lost", async () => {
    const persisted: string[] = [];
    const { entries, logger } = captureLogger();
    const { handler } = handlerWith(
      {},
      {
        evaluate: async () => stubDecision({ limitations: ["x".repeat(700_000)] }),
        persist: (decision) => persisted.push(decision.decisionId),
        logger,
      },
    );
    const response = await handler(evaluateBody(DEMO_SCENARIOS[0].request));
    expect(response.status).toBe(500);
    expect(persisted).toHaveLength(0);
    const entry = evaluateOutcome(entries, "result_too_large");
    expect(entry?.bytes).toBeNumber();
    expect((entry?.bytes as number) > 512 * 1024).toBe(true);
    expect(entry?.decisionId).toBe(stubDecision().decisionId);
  });

  test("an unhandled route error is logged with its correlation id", async () => {
    const { entries, logger } = captureLogger();
    // Force an internal error through an auditView that throws.
    const { handler } = handlerWith(
      {},
      {
        auditView: () => {
          throw new Error("audit view exploded");
        },
        logger,
      },
    );
    const response = await handler(request("/api/audit"));
    expect(response.status).toBe(500);
    expect(response.headers.get("x-request-id")).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
    );
    const entry = evaluateOutcome(entries, "unhandled_route_error");
    expect(entry?.requestId).toBe(response.headers.get("x-request-id"));
    expect(JSON.stringify(entry)).toContain("audit view exploded");
  });

  test("any other non-200 gets its own structured line with the public code", async () => {
    const { entries, logger } = captureLogger();
    const { handler } = handlerWith({}, { logger });
    const notFound = await handler(request("/no/such/route"));
    expect(notFound.status).toBe(404);
    const entry = entries[0];
    expect(entry?.status).toBe(404);
    expect(entry?.code).toBe("not_found");
    expect(entry?.route).toBe("/no/such/route");
    expect(entry?.method).toBe("GET");
    expect(entry?.duration_ms).toBeNumber();
    // Client errors carry no exception detail at all.
    expect(entry?.exception).toBeUndefined();
  });

  test("a throwing logger never affects the HTTP response (F-01)", async () => {
    const boom = (): void => {
      throw new Error("sink exploded");
    };
    // Evaluation-failure path.
    const failing = handlerWith(
      {},
      {
        evaluate: async () => {
          throw new Error("CB crashed");
        },
        logger: boom,
      },
    );
    const evaluated = await failing.handler(evaluateBody(DEMO_SCENARIOS[0].request));
    expect(evaluated.status).toBe(503);
    expect(((await evaluated.json()) as { error: { code: string } }).error.code).toBe("evaluation_failed");

    // Persistence-failure path.
    const persisting = handlerWith(
      {},
      {
        evaluate: async () => stubDecision(),
        persist: () => {
          throw new Error("disk full");
        },
        logger: boom,
      },
    );
    const persisted = await persisting.handler(evaluateBody(DEMO_SCENARIOS[0].request));
    expect(persisted.status).toBe(503);
    expect(((await persisted.json()) as { error: { code: string } }).error.code).toBe("persistence_failed");

    // Generic non-200 path.
    const generic = handlerWith({}, { logger: boom });
    const notFound = await generic.handler(request("/no/such/route"));
    expect(notFound.status).toBe(404);
    expect(notFound.headers.get("x-request-id")).toBeString();
  });

  test("credential-shaped substrings in exception detail are redacted (F-03)", async () => {
    const { entries, logger } = captureLogger();
    const { handler } = handlerWith(
      {},
      {
        evaluate: async () => {
          throw new Error(`upstream refused: bearer sk-secret-token-123, api_key=abcd1234`);
        },
        logger,
      },
    );
    await handler(evaluateBody(DEMO_SCENARIOS[0].request));
    const logged = JSON.stringify(evaluateOutcome(entries, "evaluation_failed"));
    expect(logged).toContain("bearer");
    expect(logged).toContain("api_key");
    expect(logged).not.toContain("sk-secret-token-123");
    expect(logged).not.toContain("abcd1234");
    // The HTTP body never saw any of it either way.
    expect((await handler(evaluateBody(DEMO_SCENARIOS[0].request))).status).toBe(503);
  });

  test("result_too_large reports UTF-8 bytes, consistent with the cap (F-04)", async () => {
    const { entries, logger } = captureLogger();
    // A decision whose JSON is under the cap in UTF-16 code units only
    // cannot be smaller in bytes; use a multi-byte payload to force the gap.
    const multiByte = "тест".repeat(140_000); // 560_000 code units, 1_120_000 bytes
    const { handler } = handlerWith(
      {},
      {
        evaluate: async () => stubDecision({ limitations: [multiByte] }),
        logger,
      },
    );
    const response = await handler(evaluateBody(DEMO_SCENARIOS[0].request));
    expect(response.status).toBe(500);
    const entry = evaluateOutcome(entries, "result_too_large");
    const bytes = entry?.bytes as number;
    expect(bytes).toBeGreaterThan(512 * 1024);
    // The size is what the client would have received, not a code-unit count.
    expect(bytes).not.toBe(560_000 + 20); // the UTF-16 length would be far lower
    const logged = JSON.stringify(evaluateOutcome(entries, "evaluation_failed") ?? "");
    expect(logged).not.toContain("тест");
  });

  test("authorization/bearer credentials never appear in serialized log entries", async () => {
    const { entries, logger } = captureLogger();
    const { handler } = handlerWith(
      {},
      {
        evaluate: async () => {
          throw new Error(
            "Authorization: Bearer sk-live-aaa111 | authorization=Bearer sk-live-bbb222 | Bearer sk-live-ccc333 | Authorization: Basic dXNlcjpwYXNzd29yZA==",
          );
        },
        logger,
      },
    );
    const response = await handler(evaluateBody(DEMO_SCENARIOS[0].request));
    expect(response.status).toBe(503);
    const logged = JSON.stringify(entries);
    expect(logged).toContain("authorization=[REDACTED]");
    expect(logged).not.toContain("sk-live-aaa111");
    expect(logged).not.toContain("sk-live-bbb222");
    expect(logged).not.toContain("sk-live-ccc333");
    // Basic credentials are redacted whole, not just the scheme name.
    expect(logged).not.toContain("dXNlcjpwYXNzd29yZA==");
    expect(logged).not.toContain("Basic dXNlcjpwYXNzd29yZA==");
    // The scheme stays readable; the whole credential value is gone.
    expect(logged).toContain("[REDACTED]");
  });

  test("the complete Authorization value never survives redaction, scheme-independent", () => {
    const digest =
      'Authorization: Digest username="ops-user", realm="gateway-realm-777", nonce="NTk0ZjJhZT", uri="/api/evaluate", response="9f86d081884c7d65", qop=auth, nc=00000001, cnonce="c0ffee42", opaque="deadbeef"';
    const aws4 =
      "authorization=AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7/20261212/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=5f7b1a4c9e2d8b6a0f3e7c1d9a8b2c4e6f0d3a5b7c9e1f2a4b6d8f0a2c4e6b8";
    const cases: [string, string[], string][] = [
      ["Authorization: Bearer tok-1", ["tok-1"], "[REDACTED]"],
      ["Authorization: Basic dXNlcjpwYXNz", ["dXNlcjpwYXNz"], "[REDACTED]"],
      ["authorization=Bearer tok-2", ["tok-2"], "[REDACTED]"],
      [
        digest,
        [
          "ops-user",
          "NTk0ZjJhZT",
          "9f86d081884c7d65",
          "c0ffee42",
          "deadbeef",
          "username=",
          'nonce="',
          'response="',
          "gateway-realm-777",
        ],
        "authorization=[REDACTED]",
      ],
      [
        aws4,
        ["AKIAIOSFODNN7", "Signature=", "5f7b1a4c9e2d8b6a", "SignedHeaders", "aws4_request"],
        "authorization=[REDACTED]",
      ],
      ["authorization=CustomScheme my-secret-value", ["my-secret-value"], "[REDACTED]"],
    ];
    for (const [input, secrets, expected] of cases) {
      const logged = JSON.stringify({ exception: exceptionDetail(new Error(input)) });
      expect(logged).toContain(expected);
      for (const secret of secrets) {
        expect(logged).not.toContain(secret);
      }
    }
    // Multi-line diagnostics survive: only the credential's line is redacted.
    const multiline = exceptionDetail(
      new Error(`upstream 401\n${digest}\nretry scheduled in 5s; workspace /tmp/x cleaned`),
    );
    const text = JSON.stringify({ exception: multiline });
    expect(text).toContain("upstream 401");
    expect(text).toContain("retry scheduled in 5s; workspace /tmp/x cleaned");
    expect(text).not.toContain("NTk0ZjJhZT");
    // JSON-serialized headers: the credential value goes, sibling keys stay.
    const jsonHeaders = exceptionDetail(
      new Error(
        'upstream 401; headers {"authorization": "Bearer sk-json-444", "x-trace-id": "trace-42", "accept": "text/html"}',
      ),
    );
    const jsonLogged = JSON.stringify({ exception: jsonHeaders });
    expect(jsonLogged).not.toContain("sk-json-444");
    // Sibling headers stay readable, in the message itself and serialized.
    expect(jsonHeaders.message).toContain('"x-trace-id": "trace-42"');
    expect(jsonHeaders.message).toContain('"accept": "text/html"');
    expect(jsonHeaders.message).toContain('"authorization":"[REDACTED]"');

    const jsonBasic = exceptionDetail(
      new Error('{"Authorization": "Basic dXNlcjpwYXNz", "x-request-id": "rid-9"}'),
    );
    const basicLogged = JSON.stringify({ exception: jsonBasic });
    expect(basicLogged).not.toContain("dXNlcjpwYXNz");
    expect(jsonBasic.message).toContain('"x-request-id": "rid-9"');
    expect(jsonBasic.message).toContain('"authorization":"[REDACTED]"');

    // A JSON object holding several headers: every authorization is redacted,
    // everything else survives; escaped quotes inside the value are consumed.
    const headerJson = JSON.stringify({
      accept: "text/html",
      Authorization: 'Digest username="ops-user", nonce="NTk0ZjJhZT", response="9f86d081"',
      authorization: "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7/20261212/us-east-1, Signature=5f7b1a4c",
    });
    const jsonMulti = exceptionDetail(new Error(`upstream rejected; body ${String(headerJson)}`));
    const multiMessage = String(jsonMulti.message);
    const multiLogged = JSON.stringify({ exception: jsonMulti });
    expect(multiLogged).not.toContain("ops-user");
    expect(multiLogged).not.toContain("NTk0ZjJhZT");
    expect(multiLogged).not.toContain("9f86d081");
    expect(multiLogged).not.toContain("AKIAIOSFODNN7");
    expect(multiLogged).not.toContain("5f7b1a4c");
    expect(multiMessage).toContain("text/html");
    expect((multiMessage.match(/\[REDACTED\]/g) ?? []).length).toBe(2);
    // Double-escaped JSON (a JSON string embedded in a JSON string): the key
    // carries backslash-escaped quotes and so does the value; the credential
    // is still removed whole and siblings survive.
    const escaped = exceptionDetail(
      new Error(String.raw`body {\"a\":\"1\", \"authorization\": \"Bearer sk-escaped-777\", \"b\":\"2\"}`),
    );
    const escapedLogged = JSON.stringify({ exception: escaped });
    expect(escapedLogged).not.toContain("sk-escaped-777");
    expect(escaped.message).toContain(String.raw`\"a\":\"1\"`);
    expect(escaped.message).toContain(String.raw`\"b\":\"2\"`);
    expect(escaped.message).toContain("[REDACTED]");

    const escapedAws = exceptionDetail(
      new Error(
        String.raw`{\"authorization\": \"AWS4-HMAC-SHA256 Credential=AKID/x, Signature=sig9\", \"c\":\"3\"}`,
      ),
    );
    const escapedAwsLogged = JSON.stringify({ exception: escapedAws });
    expect(escapedAwsLogged).not.toContain("AKID/x");
    expect(escapedAwsLogged).not.toContain("sig9");
    expect(escapedAws.message).toContain(String.raw`\"c\":\"3\"`);

    // API keys / tokens / passwords / secrets keep their existing behaviour.
    const mixed = exceptionDetail(new Error("api_key=abc123 token=tok-9 password=pw-7 secret=s-5"));
    expect(JSON.stringify(mixed)).toContain("api_key=[REDACTED]");
    expect(JSON.stringify(mixed)).toContain("token=[REDACTED]");
    expect(JSON.stringify(mixed)).toContain("password=[REDACTED]");
    expect(JSON.stringify(mixed)).toContain("secret=[REDACTED]");
  });

  test("secrets do not leak through the safeLog fallback when the logger throws", async () => {
    const stderr: string[] = [];
    const original = console.error;
    console.error = (line: string): void => void stderr.push(line);
    try {
      const { handler } = handlerWith(
        {},
        {
          evaluate: async () => stubDecision(),
          persist: () => {
            throw new Error("EACCES on /ledger with token=sk-fallback-999");
          },
          // The sink itself throws, carrying a secret into the fallback path.
          logger: (): void => {
            throw new Error("sink exploded with bearer sk-sink-888");
          },
        },
      );
      const response = await handler(evaluateBody(DEMO_SCENARIOS[0].request));
      expect(response.status).toBe(503); // the response is unharmed
    } finally {
      console.error = original;
    }
    const logged = stderr.join("\n");
    expect(logged).toContain("log_sink_failed");
    expect(logged).not.toContain("sk-sink-888");
    expect(logged).not.toContain("sk-fallback-999");
  });

  test("request payloads and headers never enter structured log entries", async () => {
    const { entries, logger } = captureLogger();
    const { handler } = handlerWith(
      {},
      {
        evaluate: async () => {
          throw new Error("an ordinary failure that names none of the request");
        },
        logger,
      },
    );
    const response = await handler(
      request("/api/evaluate", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-client-secret": "header-secret-4242",
        },
        body: JSON.stringify({
          ...DEMO_SCENARIOS[0].request,
          taskRef: "task:payload-marker-777",
          invocations: [
            { id: "INVOKE-secret-919", payload_kind: "dataset-ref", relations: { target_task: "TASK-X" } },
          ],
        }),
      }),
    );
    expect(response.status).toBe(503);
    const logged = JSON.stringify(entries);
    for (const marker of ["header-secret-4242", "payload-marker-777", "INVOKE-secret-919", "TASK-X"]) {
      expect(logged).not.toContain(marker);
    }
    // Yet the entry stays useful: the failure detail and correlation id are there.
    const entry = evaluateOutcome(entries, "evaluation_failed");
    expect(JSON.stringify(entry)).toContain("an ordinary failure");
    expect(entry?.requestId).toBe(response.headers.get("x-request-id"));
  });

  test("request ids do not encode host or caller", async () => {
    const seen = new Set<string>();
    const { handler } = handlerWith();
    for (let index = 0; index < 20; index += 1) {
      const response = await handler(request("/healthz"));
      const id = response.headers.get("x-request-id");
      expect(id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
      expect(seen.has(id ?? "")).toBe(false);
      seen.add(id ?? "");
    }
  });
});
