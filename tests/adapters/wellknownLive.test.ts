// Wellknown live adapter tests (Issue #9 follow-up).
//
// Offline tests cover the mapper, the bounded-fetch contract (timeouts,
// non-200, oversized, malformed, empty results) and the frozen policy
// invariants with every live outcome class. The real live run is gated behind
// GATEWAY_WELLKNOWN_LIVE=1.

import { describe, expect, test } from "bun:test";
import {
  evaluateLiveObservation,
  LIVE_MAX_RESPONSE_BYTES,
  mapLiveStatusToFixture,
  WELLKNOWN_LIVE_SOURCE,
} from "../../src/adapters/wellknownLive.js";
import { makeCheck } from "../../src/evidence.js";
import { evaluatePolicy } from "../../src/policy.js";
import type { EvidenceCheck } from "../../src/types.js";

const LIVE_ENABLED = process.env.GATEWAY_WELLKNOWN_LIVE === "1";

type FetchStub = (input: URL) => Promise<Response>;

function stubOf(fetchImpl: FetchStub): { fetchImpl: typeof fetch } {
  return { fetchImpl: fetchImpl as unknown as typeof fetch };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status });
}

function searchDocument(handle: string): Record<string, unknown> {
  return { results: [{ id: "ag_test", handle, status: "live" }] };
}

function statusDocument(handle: string): Record<string, unknown> {
  return {
    id: "ag_test",
    handle,
    status: "live",
    statusReason: "Responded 6h ago.",
    lastProbedAt: new Date().toISOString(),
    computedAt: new Date().toISOString(),
    reliability: { windowDays: 30, probes: 62, okCount: 62, successRate: 1, p50Ms: 92, days: [] },
  };
}

describe("mapLiveStatusToFixture", () => {
  test("live status maps to a fixture with endpointResponded", () => {
    const fixture = mapLiveStatusToFixture(statusDocument("h"), "h", 0);
    expect(fixture).not.toBeNull();
    expect(fixture?.fixtureStatus).toBe("live");
    expect(fixture?.observed.endpointResponded).toBe(true);
    expect(fixture?.recordControl.recordControlVerified).toBe(false);
  });

  test("unknown status maps to unreachable (not positive)", () => {
    const doc = { ...statusDocument("h"), status: "unknown" };
    const fixture = mapLiveStatusToFixture(doc, "h", 0);
    expect(fixture?.fixtureStatus).toBe("unreachable");
    expect(fixture?.observed.endpointResponded).toBe(false);
  });

  test("undocumented status or missing field -> null (error path)", () => {
    expect(mapLiveStatusToFixture({ status: "warp" }, "h", 0)).toBeNull();
    expect(mapLiveStatusToFixture({}, "h", 0)).toBeNull();
  });
});

describe("evaluateLiveObservation (bounded fetch contract)", () => {
  test("happy path: search + status -> ok attributed to the live adapter", async () => {
    let calls = 0;
    const check = await evaluateLiveObservation(
      true,
      "mcp",
      stubOf(async (url) => {
        calls += 1;
        return url.pathname.includes("/status")
          ? jsonResponse(statusDocument("demo-agent"))
          : jsonResponse(searchDocument("demo-agent"));
      }),
    );
    expect(check.status).toBe("ok");
    expect(check.source).toBe(WELLKNOWN_LIVE_SOURCE);
    expect(calls).toBe(2);
    expect(check.diagnostics.some((line) => line.includes("control of record, not runtime identity"))).toBe(
      true,
    );
  });

  test("aborted request (hang/timeout) -> unavailable, not positive", async () => {
    const check = await evaluateLiveObservation(
      true,
      "mcp",
      stubOf(async () => {
        const abort = new AbortController();
        abort.abort();
        return fetch("https://wellknown.network/api/v1/search", { signal: abort.signal });
      }),
    );
    expect(check.status).toBe("unavailable");
    expect(check.diagnostics.some((line) => line.includes("Not positive evidence"))).toBe(true);
  });

  test("non-200 status response -> unavailable", async () => {
    const check = await evaluateLiveObservation(
      true,
      "mcp",
      stubOf(async (url) =>
        url.pathname.includes("/status")
          ? new Response("", { status: 503 })
          : jsonResponse(searchDocument("demo-agent")),
      ),
    );
    expect(check.status).toBe("unavailable");
    expect(check.diagnostics[0]).toContain("HTTP 503");
  });

  test("oversized response -> error, discarded", async () => {
    const big = "x".repeat(LIVE_MAX_RESPONSE_BYTES + 1);
    const check = await evaluateLiveObservation(
      true,
      "mcp",
      stubOf(async () => new Response(big, { status: 200 })),
    );
    expect(check.status).toBe("error");
    expect(check.diagnostics[0]).toContain("byte cap");
  });

  test("search without usable candidates -> unavailable", async () => {
    const check = await evaluateLiveObservation(
      true,
      "mcp",
      stubOf(async () => jsonResponse({ results: [] })),
    );
    expect(check.status).toBe("unavailable");
    expect(check.diagnostics[0]).toContain("no usable live candidate");
  });

  test("not requested -> not_requested without any fetch", async () => {
    let called = false;
    const check = await evaluateLiveObservation(
      false,
      "mcp",
      stubOf(async () => {
        called = true;
        return jsonResponse({});
      }),
    );
    expect(check.status).toBe("not_requested");
    expect(called).toBe(false);
  });
});

describe("frozen policy invariants with live outcomes", () => {
  const outcomes: EvidenceCheck["status"][] = ["ok", "unavailable", "error", "unknown"];

  test("any live outcome keeps needs_review for missing provenance and rejected for failed", () => {
    for (const status of outcomes) {
      const observation = makeCheck({
        check: "discovery_observation",
        status,
        source: WELLKNOWN_LIVE_SOURCE,
      });
      const missing = evaluatePolicy([
        makeCheck({ check: "contract", status: "ok", source: "t" }),
        makeCheck({ check: "identity", status: "ok", source: "t" }),
        observation,
      ]);
      const failed = evaluatePolicy([
        makeCheck({ check: "contract", status: "ok", source: "t" }),
        makeCheck({ check: "identity", status: "ok", source: "t" }),
        makeCheck({ check: "provenance", status: "failed", source: "t", diagnostics: ["v"] }),
        observation,
      ]);
      expect(missing.decision).toBe("needs_review");
      expect(failed.decision).toBe("rejected");
    }
  });
});

describe("live smoke against the real service", () => {
  test.skipIf(!LIVE_ENABLED)(
    "real bounded live read yields a well-formed check and never affects decisions",
    async () => {
      const check = await evaluateLiveObservation(true, "mcp");
      expect(["ok", "unavailable", "error", "unknown"]).toContain(check.status);
      expect(check.source).toBe(WELLKNOWN_LIVE_SOURCE);
      const missing = evaluatePolicy([
        makeCheck({ check: "contract", status: "ok", source: "t" }),
        makeCheck({ check: "identity", status: "ok", source: "t" }),
        check,
      ]);
      expect(missing.decision).toBe("needs_review");
    },
    30_000,
  );
});
