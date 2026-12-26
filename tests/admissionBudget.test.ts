// Admission request-budget configuration and gateway-side limiter tests
// (Issue #161; decisions in Issue #159).

import { describe, expect, test } from "bun:test";
import { AdmissionRegistry, MemoryAdmissionStore } from "../src/admission.js";
import {
  ADMISSION_PER_PARTICIPANT_DEFAULT,
  ADMISSION_PER_PARTICIPANT_LIMIT_ENV,
  ADMISSION_PER_PARTICIPANT_WINDOW_SECONDS_ENV,
  ADMISSION_PER_SOURCE_DEFAULT,
  ADMISSION_PER_SOURCE_LIMIT_ENV,
  ADMISSION_PER_SOURCE_WINDOW_SECONDS_ENV,
  AdmissionBudgetConfigError,
  resolveAdmissionBudgetConfig,
} from "../src/admissionBudget.js";
import { createHandler, demoEnvironmentProblems } from "../src/demoServer.js";
import { createFixedWindowRateLimiter, createJoinRateLimiter } from "../src/joinRateLimit.js";
import { createNoTouchTestServer, createTestDemoServer } from "./support/demoServer.js";

const NOW = 1_800_000_000_000;
const CHALLENGE_URL = "http://localhost:8080/federation/challenge";
const REGISTER_URL = "http://localhost:8080/federation/register";
const JOIN_VALIDATE_URL = "http://localhost:8080/join/validate";

function challenge(handler: (request: Request) => Promise<Response>, source?: string): Promise<Response> {
  return handler(
    new Request(CHALLENGE_URL, {
      ...(source === undefined ? {} : { headers: { "x-forwarded-for": source } }),
    }),
  );
}

function joinValidate(handler: (request: Request) => Promise<Response>, source?: string): Promise<Response> {
  return handler(
    new Request(JOIN_VALIDATE_URL, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...(source === undefined ? {} : { "x-forwarded-for": source }),
      },
      body: "{}",
    }),
  );
}

describe("admission budget configuration (Issue #161)", () => {
  test("defaults match the #159 decisions", () => {
    expect(resolveAdmissionBudgetConfig()).toEqual({
      version: "admission-quota/v0",
      perSource: { windowSeconds: 60, limit: 30 },
      perParticipant: { windowSeconds: 3600, limit: 10 },
    });
    expect(ADMISSION_PER_SOURCE_DEFAULT).toEqual({ windowSeconds: 60, limit: 30 });
    expect(ADMISSION_PER_PARTICIPANT_DEFAULT).toEqual({ windowSeconds: 3600, limit: 10 });
  });

  test("validated env overrides and explicit options apply, with options winning", () => {
    const env = {
      [ADMISSION_PER_SOURCE_LIMIT_ENV]: "5",
      [ADMISSION_PER_SOURCE_WINDOW_SECONDS_ENV]: "10",
      [ADMISSION_PER_PARTICIPANT_LIMIT_ENV]: "2",
      [ADMISSION_PER_PARTICIPANT_WINDOW_SECONDS_ENV]: "120",
    };
    expect(resolveAdmissionBudgetConfig(undefined, env)).toEqual({
      version: "admission-quota/v0",
      perSource: { windowSeconds: 10, limit: 5 },
      perParticipant: { windowSeconds: 120, limit: 2 },
    });
    expect(
      resolveAdmissionBudgetConfig(
        {
          version: "admission-quota/v0",
          perSource: { limit: 7 },
          perParticipant: { windowSeconds: 30 },
        },
        env,
      ),
    ).toEqual({
      version: "admission-quota/v0",
      perSource: { windowSeconds: 10, limit: 7 },
      perParticipant: { windowSeconds: 30, limit: 2 },
    });
  });

  test("malformed env and config values fail closed", () => {
    const badEnvs: readonly string[] = ["0", "-1", "1.5", "abc", "", "  ", "1e3", "999999999999999999999999"];
    for (const value of badEnvs) {
      expect(
        () => resolveAdmissionBudgetConfig(undefined, { [ADMISSION_PER_SOURCE_LIMIT_ENV]: value }),
        `source limit ${JSON.stringify(value)}`,
      ).toThrow(AdmissionBudgetConfigError);
      expect(
        () =>
          resolveAdmissionBudgetConfig(undefined, {
            [ADMISSION_PER_SOURCE_WINDOW_SECONDS_ENV]: value,
          }),
        `source window ${JSON.stringify(value)}`,
      ).toThrow(AdmissionBudgetConfigError);
      expect(
        () =>
          resolveAdmissionBudgetConfig(undefined, {
            [ADMISSION_PER_PARTICIPANT_LIMIT_ENV]: value,
          }),
        `participant limit ${JSON.stringify(value)}`,
      ).toThrow(AdmissionBudgetConfigError);
      expect(
        () =>
          resolveAdmissionBudgetConfig(undefined, {
            [ADMISSION_PER_PARTICIPANT_WINDOW_SECONDS_ENV]: value,
          }),
        `participant window ${JSON.stringify(value)}`,
      ).toThrow(AdmissionBudgetConfigError);
    }

    const badInputs: readonly unknown[] = [
      null,
      [],
      "config",
      { unknown: 1 },
      { version: "admission-quota/v1" },
      { version: 1 },
      { perSource: null },
      { perSource: { limit: 0 } },
      { perSource: { limit: 1.5 } },
      { perSource: { windowSeconds: -1 } },
      { perSource: { extra: 1 } },
      { perParticipant: { limit: "10" } },
      { perParticipant: { windowSeconds: 0 } },
      { perParticipant: { unknown: true } },
    ];
    for (const input of badInputs) {
      expect(() => resolveAdmissionBudgetConfig(input), JSON.stringify(input)).toThrow(
        AdmissionBudgetConfigError,
      );
    }
  });

  test("malformed budget config stops startup (environment and options)", () => {
    expect(
      demoEnvironmentProblems({
        GATEWAY_ENVIRONMENT: "demo",
        [ADMISSION_PER_SOURCE_LIMIT_ENV]: "0",
      }).some((problem) => problem.includes("Invalid admission budget configuration")),
    ).toBe(true);
    expect(demoEnvironmentProblems({ GATEWAY_ENVIRONMENT: "demo" })).toEqual([]);

    const baseOptions = {
      cbRepoRoot: "/pins/contract-builder",
      uiaRoot: "/pins/uia",
      auditLedgerPath: "/tmp/tagw-budget-never-audit.jsonl",
      admissionStoreDir: "/tmp/tagw-budget-never-admission",
    };
    expect(() =>
      createHandler(
        { ...baseOptions, admissionBudget: { perSource: { limit: 0 } } },
        { env: {}, logger: () => undefined },
      ),
    ).toThrow(AdmissionBudgetConfigError);
    expect(() =>
      createHandler(baseOptions, {
        env: { [ADMISSION_PER_SOURCE_LIMIT_ENV]: "not-a-number" },
        logger: () => undefined,
      }),
    ).toThrow(AdmissionBudgetConfigError);
    expect(
      () =>
        new AdmissionRegistry({
          store: new MemoryAdmissionStore(),
          admissionBudget: { perParticipant: { limit: 0 } },
        }),
    ).toThrow(AdmissionBudgetConfigError);
  });
});

describe("shared fixed-window limiter for admission budgets", () => {
  test("keeps long participant ids distinct and preserves bounded LRU/expiry", () => {
    let now = 1_000;
    const limiter = createFixedWindowRateLimiter({
      capacity: 1,
      windowMs: 10_000,
      maxSources: 2,
      keyMaxLength: 512,
      now: () => now,
    });
    const longA = `participant:${"a".repeat(200)}`;
    const longB = `participant:${"a".repeat(199)}b`;
    expect(limiter.take(longA)).toMatchObject({ allowed: true, remaining: 0 });
    // A key longer than the join source limit is not truncated into longA's bucket.
    expect(limiter.take(longB)).toMatchObject({ allowed: true, remaining: 0 });
    expect(limiter.size).toBe(2);

    // LRU: touching longA again (even denied) keeps it over longB for eviction.
    expect(limiter.take(longA).allowed).toBe(false);
    const third = `participant:${"c".repeat(200)}`;
    expect(limiter.take(third)).toMatchObject({ allowed: true, remaining: 0 });
    expect(limiter.size).toBe(2);
    expect(limiter.take(longA).allowed).toBe(false);

    now += 10_000;
    expect(limiter.take(longA)).toMatchObject({ allowed: true, remaining: 0 });
  });
});

describe("admission per-source budget over HTTP", () => {
  test("defaults enforce 30 challenges per 60 s per source", async () => {
    const { handler, cleanUp } = createTestDemoServer(
      {},
      { logger: () => undefined, admissionNow: () => NOW },
    );
    try {
      for (let index = 0; index < 30; index += 1) {
        const response = await handler(new Request(CHALLENGE_URL));
        expect(response.status, String(index)).toBe(200);
      }
      const refused = await handler(new Request(CHALLENGE_URL));
      expect(refused.status).toBe(429);
      expect(refused.headers.get("retry-after")).toBe("60");
      expect(refused.headers.get("cache-control")).toBe("no-store");
      expect(await refused.json()).toMatchObject({
        error: {
          code: "too_many_requests",
          message: "Too many admission challenge requests from this source; retry later.",
        },
      });
    } finally {
      cleanUp();
    }
  });

  test("env overrides apply at server startup and refusals run before body parsing/nonce work", async () => {
    let now = 5_000;
    const { handler, cleanUp } = createTestDemoServer(
      {},
      {
        logger: () => undefined,
        admissionNow: () => now,
        env: {
          [ADMISSION_PER_SOURCE_LIMIT_ENV]: "2",
          [ADMISSION_PER_SOURCE_WINDOW_SECONDS_ENV]: "10",
        },
      },
    );
    try {
      expect((await challenge(handler, "198.51.100.7")).status).toBe(200);
      // The second slot is consumed by a malformed register body; the route
      // refuses with the static transport/gate shape, not a quota failure.
      const malformed = await handler(
        new Request(REGISTER_URL, {
          method: "POST",
          headers: { "content-type": "application/json", "x-forwarded-for": "198.51.100.7" },
          body: "{not json",
        }),
      );
      expect(malformed.status).not.toBe(429);
      const refused = await challenge(handler, "198.51.100.7");
      expect(refused.status).toBe(429);
      expect(refused.headers.get("retry-after")).toBe("10");
      expect(await refused.json()).toMatchObject({
        error: { code: "too_many_requests" },
      });
      // Before body/content-type parsing on register: an otherwise invalid
      // content type still gets the per-source 429 once the budget is spent.
      const registerRefused = await handler(
        new Request(REGISTER_URL, {
          method: "POST",
          headers: { "content-type": "text/plain", "x-forwarded-for": "198.51.100.7" },
          body: "{}",
        }),
      );
      expect(registerRefused.status).toBe(429);
      // Other sources keep their own buckets.
      expect((await challenge(handler, "198.51.100.8")).status).toBe(200);
      now += 10_000;
      expect((await challenge(handler, "198.51.100.7")).status).toBe(200);
    } finally {
      cleanUp();
    }
  });

  test("per-source refusal touches no store, fetch, evaluation or persistence path", async () => {
    const { handler, cleanUp, calls } = createNoTouchTestServer({
      admissionBudget: { perSource: { limit: 2, windowSeconds: 60 } },
    });
    try {
      expect((await challenge(handler)).status).toBe(200);
      expect((await challenge(handler)).status).toBe(200);
      const refused = await handler(
        new Request(REGISTER_URL, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: "{}",
        }),
      );
      expect(refused.status).toBe(429);
      expect(((await refused.json()) as { error: { code: string } }).error.code).toBe("too_many_requests");
      expect(calls).toEqual({ store: 0, profileFetch: 0, identityFetch: 0, evaluate: 0, persist: 0 });
    } finally {
      cleanUp();
    }
  });

  test("the /federation/* and /join/* budgets are separate in both directions", async () => {
    const { handler, cleanUp } = createTestDemoServer(
      { admissionBudget: { perSource: { limit: 2, windowSeconds: 60 } } },
      {
        logger: () => undefined,
        admissionNow: () => NOW,
        joinRateLimiter: createJoinRateLimiter({
          capacity: 2,
          windowMs: 60_000,
          now: () => NOW,
        }),
      },
    );
    try {
      // Source A exhausts its join budget; its admission budget is untouched.
      expect((await joinValidate(handler, "203.0.113.1")).status).toBe(400);
      expect((await joinValidate(handler, "203.0.113.1")).status).toBe(400);
      expect((await joinValidate(handler, "203.0.113.1")).status).toBe(429);
      expect((await challenge(handler, "203.0.113.1")).status).toBe(200);
      expect((await challenge(handler, "203.0.113.1")).status).toBe(200);
      expect((await challenge(handler, "203.0.113.1")).status).toBe(429);

      // Source B exhausts its admission budget; its join budget is untouched.
      expect((await challenge(handler, "203.0.113.2")).status).toBe(200);
      expect((await challenge(handler, "203.0.113.2")).status).toBe(200);
      expect((await challenge(handler, "203.0.113.2")).status).toBe(429);
      const joinStillAllowed = await joinValidate(handler, "203.0.113.2");
      expect(joinStillAllowed.status).toBe(400);
    } finally {
      cleanUp();
    }
  });
});
