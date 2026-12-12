// Wellknown fixture adapter tests (Issue #9, Slice 4 acceptance).

import { describe, expect, test } from "bun:test";
import {
  evaluateWellknownObservation,
  FRESHNESS_WINDOW_MS,
  RECORD_CONTROL_NOTE,
  type WellknownEvaluationInput,
  type WellknownFixtureSource,
} from "../../src/adapters/wellknownAdapter.js";
import { evaluatePolicy } from "../../src/index.js";

const NOW = 1_700_000_000_000;
const HANDLE = "@demo/analysis-agent";

function liveFixture(observedAt: number = NOW): Record<string, unknown> {
  return {
    handle: HANDLE,
    fixtureStatus: "live",
    declared: { capabilities: ["analysis.report"] },
    derived: { confidence: 0.42 },
    observed: { endpointResponded: true, latencyMs: 120, observedAt },
    recordControl: { recordControlVerified: true, method: "dns-challenge" },
  };
}

function sourceWith(fixture: unknown, options: { unavailable?: boolean } = {}): WellknownFixtureSource {
  return {
    fetch: (handle: string) => (handle === HANDLE ? (fixture as never) : null),
    ...(options.unavailable === undefined ? {} : { unavailable: options.unavailable }),
  };
}

function input(
  fixture: unknown,
  overrides: Partial<WellknownEvaluationInput> = {},
): WellknownEvaluationInput {
  return {
    requested: true,
    handle: HANDLE,
    source: sourceWith(fixture),
    evaluatedAt: NOW,
    ...overrides,
  };
}

describe("evaluateWellknownObservation (fixture states)", () => {
  test("fresh live observation -> ok, supplementary only", () => {
    const check = evaluateWellknownObservation(input(liveFixture()));
    expect(check.status).toBe("ok");
    expect(check.diagnostics.some((line) => line.includes(RECORD_CONTROL_NOTE))).toBe(true);
    expect(check.diagnostics.some((line) => line.includes("untrusted metadata"))).toBe(true);
    expect(check.diagnostics.some((line) => line.includes("record_control_verified=true"))).toBe(true);
  });

  test("stale observation -> unknown, never positive evidence", () => {
    const check = evaluateWellknownObservation(input(liveFixture(NOW - FRESHNESS_WINDOW_MS - 1)));
    expect(check.status).toBe("unknown");
    expect(check.diagnostics.some((line) => line.includes("stale"))).toBe(true);
  });

  test("malformed fixture -> error", () => {
    const check = evaluateWellknownObservation(input({ handle: HANDLE, broken: true }));
    expect(check.status).toBe("error");
  });

  test("explicitly malformed fixtureStatus -> error", () => {
    const malformed = { ...liveFixture(), fixtureStatus: "malformed" };
    const check = evaluateWellknownObservation(input(malformed));
    expect(check.status).toBe("error");
  });

  test("rate-limited fixture -> unavailable", () => {
    const base = liveFixture();
    const rateLimited = {
      ...base,
      fixtureStatus: "rate_limited",
      observed: { endpointResponded: false, observedAt: NOW },
    };
    const check = evaluateWellknownObservation(input(rateLimited));
    expect(check.status).toBe("unavailable");
  });

  test("unreachable fixture source -> unavailable", () => {
    const check = evaluateWellknownObservation(
      input(liveFixture(), { source: sourceWith(null, { unavailable: true }) }),
    );
    expect(check.status).toBe("unavailable");
    expect(check.diagnostics.some((line) => line.includes("not positive evidence"))).toBe(true);
  });

  test("unknown handle -> unknown state, explicit", () => {
    const check = evaluateWellknownObservation(input(null, { handle: "@demo/missing" }));
    expect(check.status).toBe("unknown");
    expect(check.diagnostics.some((line) => line.includes("No fixture record"))).toBe(true);
  });

  test("not requested -> not_requested", () => {
    const check = evaluateWellknownObservation(input(liveFixture(), { requested: false }));
    expect(check.status).toBe("not_requested");
  });

  test("requested but no handle -> not_requested", () => {
    const check = evaluateWellknownObservation({
      requested: true,
      source: sourceWith(liveFixture()),
      evaluatedAt: NOW,
    });
    expect(check.status).toBe("not_requested");
  });
});

describe("Wellknown invariants at policy level", () => {
  test("a live Wellknown observation never satisfies a missing required check", () => {
    const observation = evaluateWellknownObservation(input(liveFixture()));
    const result = evaluatePolicy([
      makeOk("contract"),
      makeOk("identity"),
      // provenance intentionally missing
      observation,
    ]);
    expect(result.decision).toBe("needs_review");
    expect(result.unmetRules.map((rule) => rule.rule)).toEqual(["provenance"]);
  });

  test("a live Wellknown observation never upgrades a failed required check", () => {
    const observation = evaluateWellknownObservation(input(liveFixture()));
    const result = evaluatePolicy([
      makeOk("contract"),
      makeOk("identity"),
      makeStatus("provenance", "failed"),
      observation,
    ]);
    expect(result.decision).toBe("rejected");
  });
});

import { makeCheck } from "../../src/index.js";

function makeOk(check: "contract" | "identity" | "provenance") {
  return makeCheck({ check, status: "ok", source: "test" });
}

function makeStatus(check: "contract" | "identity" | "provenance", status: "ok" | "failed") {
  return makeCheck({ check, status, source: "test", diagnostics: ["demonstrable test violation"] });
}
