// Admission request budget and verified-participant quota (Issue #161).
//
// Configuration parsing/validation, bounded limiter reuse and the per-source
// `/federation/*` budget over HTTP. Verified-participant quota semantics are
// exercised end to end against the real admission path in
// tests/admission.test.ts.

import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import {
  ADMISSION_QUOTA_CONFIG_ENV,
  ADMISSION_QUOTA_CONFIG_MAX_BYTES,
  ADMISSION_QUOTA_MAX_LIMIT,
  ADMISSION_QUOTA_MAX_WINDOW_SECONDS,
  ADMISSION_QUOTA_VERSION,
  type AdmissionQuotaConfig,
  AdmissionQuotaConfigError,
  createAdmissionParticipantQuotaLimiter,
  createAdmissionSourceLimiter,
  DEFAULT_ADMISSION_QUOTA_CONFIG,
  parseAdmissionQuotaConfig,
  resolveAdmissionQuotaConfig,
} from "../src/admissionQuota.js";
import { createHandler, demoEnvironmentProblems } from "../src/demoServer.js";
import { createJoinRateLimiter } from "../src/joinRateLimit.js";

function validConfig(
  perSource: { windowSeconds: number; limit: number } = { windowSeconds: 60, limit: 30 },
  perParticipant: { windowSeconds: number; limit: number } = { windowSeconds: 3600, limit: 10 },
): AdmissionQuotaConfig {
  return { version: ADMISSION_QUOTA_VERSION, perSource, perParticipant };
}

describe("admission quota configuration", () => {
  test("documented defaults are 30/60 s per source and 10/3600 s per participant", () => {
    expect(DEFAULT_ADMISSION_QUOTA_CONFIG).toEqual({
      version: "admission-quota/v0",
      perSource: { windowSeconds: 60, limit: 30 },
      perParticipant: { windowSeconds: 3600, limit: 10 },
    });
    expect(resolveAdmissionQuotaConfig()).toEqual(DEFAULT_ADMISSION_QUOTA_CONFIG);
    expect(resolveAdmissionQuotaConfig({ env: {} })).toEqual(DEFAULT_ADMISSION_QUOTA_CONFIG);
    expect(parseAdmissionQuotaConfig(validConfig())).toEqual({
      ok: true,
      config: {
        version: ADMISSION_QUOTA_VERSION,
        perSource: { windowSeconds: 60, limit: 30 },
        perParticipant: { windowSeconds: 3600, limit: 10 },
      },
    });
  });

  test("accepts explicit values at every supported bound", () => {
    const config = validConfig(
      { windowSeconds: 1, limit: 1 },
      { windowSeconds: ADMISSION_QUOTA_MAX_WINDOW_SECONDS, limit: ADMISSION_QUOTA_MAX_LIMIT },
    );
    const parsed = parseAdmissionQuotaConfig(config);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) expect(parsed.config).toEqual(config);
    expect(resolveAdmissionQuotaConfig({ config })).toEqual(config);
  });

  test("rejects malformed, unknown, non-positive, non-finite and out-of-range values", () => {
    const malformed: readonly unknown[] = [
      null,
      undefined,
      "admission-quota/v0",
      1,
      [],
      {},
      { ...validConfig(), version: "admission-quota/v1" },
      { ...validConfig(), version: 0 },
      { ...validConfig(), extra: true },
      { version: ADMISSION_QUOTA_VERSION, perSource: { windowSeconds: 60, limit: 30 } },
      { version: ADMISSION_QUOTA_VERSION, perParticipant: { windowSeconds: 3600, limit: 10 } },
      { ...validConfig(), perSource: null },
      { ...validConfig(), perSource: [] },
      { ...validConfig(), perParticipant: "10/3600" },
      { ...validConfig(), perSource: { windowSeconds: 60, limit: 30, extra: 1 } },
      { ...validConfig(), perParticipant: { windowSeconds: 3600 } },
      { ...validConfig(), perParticipant: { limit: 10 } },
      { ...validConfig(), perSource: { windowSeconds: 0, limit: 30 } },
      { ...validConfig(), perSource: { windowSeconds: -1, limit: 30 } },
      { ...validConfig(), perSource: { windowSeconds: 1.5, limit: 30 } },
      { ...validConfig(), perSource: { windowSeconds: Number.NaN, limit: 30 } },
      { ...validConfig(), perSource: { windowSeconds: Number.POSITIVE_INFINITY, limit: 30 } },
      { ...validConfig(), perSource: { windowSeconds: ADMISSION_QUOTA_MAX_WINDOW_SECONDS + 1, limit: 30 } },
      { ...validConfig(), perSource: { windowSeconds: 60, limit: 0 } },
      { ...validConfig(), perSource: { windowSeconds: 60, limit: -5 } },
      { ...validConfig(), perSource: { windowSeconds: 60, limit: 2.5 } },
      { ...validConfig(), perSource: { windowSeconds: 60, limit: Number.NaN } },
      { ...validConfig(), perSource: { windowSeconds: 60, limit: Number.POSITIVE_INFINITY } },
      { ...validConfig(), perSource: { windowSeconds: 60, limit: String(30) } },
      { ...validConfig(), perSource: { windowSeconds: 60, limit: ADMISSION_QUOTA_MAX_LIMIT + 1 } },
      { ...validConfig(), perParticipant: { windowSeconds: 0, limit: 10 } },
      { ...validConfig(), perParticipant: { windowSeconds: 3600, limit: 0 } },
      { ...validConfig(), perParticipant: { windowSeconds: 3600, limit: -1 } },
      { ...validConfig(), perParticipant: { windowSeconds: 3600, limit: 1.5 } },
      {
        ...validConfig(),
        perParticipant: { windowSeconds: ADMISSION_QUOTA_MAX_WINDOW_SECONDS + 1, limit: 10 },
      },
      {
        ...validConfig(),
        perParticipant: { windowSeconds: 3600, limit: ADMISSION_QUOTA_MAX_LIMIT + 1 },
      },
    ];
    for (const raw of malformed) {
      const parsed = parseAdmissionQuotaConfig(raw);
      expect(parsed.ok, JSON.stringify(raw)).toBe(false);
      if (!parsed.ok) expect(parsed.problems.length).toBeGreaterThan(0);
    }
  });

  test("environment file resolves strict JSON; malformed or missing files fail closed", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "tagw-quota-config-"));
    try {
      const goodPath = path.join(dir, "good.json");
      const custom = validConfig({ windowSeconds: 5, limit: 2 }, { windowSeconds: 10, limit: 1 });
      writeFileSync(goodPath, JSON.stringify(custom));
      expect(resolveAdmissionQuotaConfig({ env: { [ADMISSION_QUOTA_CONFIG_ENV]: goodPath } })).toEqual(
        custom,
      );
      // An explicit option (including a valid one) takes precedence over the env path.
      const explicit = validConfig({ windowSeconds: 7, limit: 3 }, { windowSeconds: 11, limit: 4 });
      expect(
        resolveAdmissionQuotaConfig({
          config: explicit,
          env: { [ADMISSION_QUOTA_CONFIG_ENV]: path.join(dir, "missing.json") },
        }),
      ).toEqual(explicit);

      const badJsonPath = path.join(dir, "bad.json");
      writeFileSync(badJsonPath, "{not json");
      const badSchemaPath = path.join(dir, "bad-schema.json");
      writeFileSync(badSchemaPath, JSON.stringify({ ...validConfig(), extra: true }));
      const oversizedPath = path.join(dir, "oversized.json");
      writeFileSync(oversizedPath, JSON.stringify({ pad: "x".repeat(ADMISSION_QUOTA_CONFIG_MAX_BYTES) }));
      const invalidOption = { ...validConfig(), perSource: { windowSeconds: 0, limit: 30 } };

      for (const input of [
        { env: { [ADMISSION_QUOTA_CONFIG_ENV]: path.join(dir, "missing.json") } },
        { env: { [ADMISSION_QUOTA_CONFIG_ENV]: badJsonPath } },
        { env: { [ADMISSION_QUOTA_CONFIG_ENV]: badSchemaPath } },
        { env: { [ADMISSION_QUOTA_CONFIG_ENV]: oversizedPath } },
        { config: invalidOption },
      ]) {
        expect(() => resolveAdmissionQuotaConfig(input)).toThrow(AdmissionQuotaConfigError);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("handler/server construction fails closed on malformed configuration", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "tagw-quota-startup-"));
    try {
      const baseOptions = {
        cbRepoRoot: "/pins/contract-builder",
        uiaRoot: "/pins/uia",
        auditLedgerPath: path.join(dir, "audit.jsonl"),
        admissionStoreDir: path.join(dir, "admission"),
      };
      const invalidOption = { ...validConfig(), perParticipant: { windowSeconds: 3600, limit: 0 } };
      expect(() => createHandler({ ...baseOptions, admissionQuotaConfig: invalidOption })).toThrow(
        /Admission quota configuration is invalid/,
      );
      const badPath = path.join(dir, "bad.json");
      writeFileSync(badPath, "{");
      expect(() => createHandler(baseOptions, { env: { [ADMISSION_QUOTA_CONFIG_ENV]: badPath } })).toThrow(
        /GATEWAY_ADMISSION_QUOTA_CONFIG/,
      );

      const goodPath = path.join(dir, "good.json");
      writeFileSync(goodPath, JSON.stringify(validConfig({ windowSeconds: 60, limit: 30 })));
      expect(
        demoEnvironmentProblems({
          GATEWAY_ENVIRONMENT: "demo",
          [ADMISSION_QUOTA_CONFIG_ENV]: badPath,
        }),
      ).toHaveLength(1);
      expect(
        demoEnvironmentProblems({
          GATEWAY_ENVIRONMENT: "demo",
          [ADMISSION_QUOTA_CONFIG_ENV]: goodPath,
        }),
      ).toHaveLength(0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("admission quota limiters", () => {
  test("per-source limiter enforces window, Retry-After and reset", () => {
    let now = 1_000;
    const config = parseAdmissionQuotaConfig(
      validConfig({ windowSeconds: 5, limit: 2 }, { windowSeconds: 60, limit: 1 }),
    );
    if (!config.ok) throw new Error("fixture config invalid");
    const limiter = createAdmissionSourceLimiter(config.config, { now: () => now });
    expect(limiter.take("198.51.100.1")).toMatchObject({ allowed: true, remaining: 1 });
    expect(limiter.take("198.51.100.1")).toMatchObject({ allowed: true, remaining: 0 });
    expect(limiter.take("198.51.100.1")).toEqual({
      allowed: false,
      limit: 2,
      remaining: 0,
      retryAfterSeconds: 5,
    });
    expect(limiter.take("198.51.100.2")).toMatchObject({ allowed: true, remaining: 1 });
    now += 5_000;
    expect(limiter.take("198.51.100.1")).toMatchObject({ allowed: true, remaining: 1 });
  });

  test("quota limiters keep bounded buckets with LRU eviction", () => {
    const parsed = parseAdmissionQuotaConfig(
      validConfig({ windowSeconds: 60, limit: 1 }, { windowSeconds: 3600, limit: 1 }),
    );
    if (!parsed.ok) throw new Error("fixture config invalid");
    const now = () => 1_000;
    const sourceLimiter = createAdmissionSourceLimiter(parsed.config, { maxSources: 2, now });
    expect(sourceLimiter.take("a").allowed).toBe(true);
    expect(sourceLimiter.take("b").allowed).toBe(true);
    // A denied access refreshes "a" so LRU eviction keeps it over inactive "b".
    expect(sourceLimiter.take("a").allowed).toBe(false);
    expect(sourceLimiter.take("c").allowed).toBe(true);
    expect(sourceLimiter.size).toBe(2);
    expect(sourceLimiter.take("a").allowed).toBe(false);
    expect(sourceLimiter.take("b").allowed).toBe(true);

    const participantLimiter = createAdmissionParticipantQuotaLimiter(parsed.config, {
      maxSources: 2,
      now,
    });
    const longA = `participant:${"a".repeat(140)}1.example`;
    const longB = `participant:${"a".repeat(140)}2.example`;
    // Participant keys are retained up to the participant bound, not truncated
    // to the 128-char source-key default (which would collide distinct ids).
    expect(participantLimiter.take(longA).allowed).toBe(true);
    expect(participantLimiter.take(longA).allowed).toBe(false);
    expect(participantLimiter.take(longB).allowed).toBe(true);
    expect(participantLimiter.take(longB).allowed).toBe(false);
    expect(participantLimiter.size).toBe(2);
  });
});

describe("admission per-source request budget over HTTP", () => {
  function createBudgetServer(
    quotaConfig: unknown,
    deps: {
      readonly joinRateLimiter?: ReturnType<typeof createJoinRateLimiter>;
      readonly federationRateLimiter?: ReturnType<typeof createJoinRateLimiter>;
    } = {},
  ) {
    const dir = mkdtempSync(path.join(tmpdir(), "tagw-quota-http-"));
    const clock = { value: 1_800_000_000_000 };
    const handler = createHandler(
      {
        cbRepoRoot: "/pins/contract-builder",
        uiaRoot: "/pins/uia",
        auditLedgerPath: path.join(dir, "audit.jsonl"),
        admissionStoreDir: path.join(dir, "admission"),
        admissionQuotaConfig: quotaConfig,
      },
      {
        env: {},
        logger: () => undefined,
        admissionNow: () => clock.value,
        ...(deps.joinRateLimiter === undefined ? {} : { joinRateLimiter: deps.joinRateLimiter }),
        ...(deps.federationRateLimiter === undefined
          ? {}
          : { federationRateLimiter: deps.federationRateLimiter }),
      },
    );
    return {
      handler,
      clock,
      cleanup: () => rmSync(dir, { recursive: true, force: true }),
    };
  }

  test("challenge and register share one per-source budget with static 429 + Retry-After", async () => {
    const config = validConfig({ windowSeconds: 60, limit: 2 }, { windowSeconds: 3600, limit: 10 });
    const server = createBudgetServer(config);
    try {
      const source = { "x-forwarded-for": "198.51.100.10" };
      const challenge = await server.handler(
        new Request("http://localhost:8080/federation/challenge", { headers: source }),
      );
      expect(challenge.status).toBe(200);

      // The second slot is consumed by a register request that fails content
      // type before any body work.
      const wrongType = await server.handler(
        new Request("http://localhost:8080/federation/register", {
          method: "POST",
          headers: { ...source, "content-type": "text/plain" },
          body: "x",
        }),
      );
      expect(wrongType.status).toBe(415);

      const refusedChallenge = await server.handler(
        new Request("http://localhost:8080/federation/challenge", { headers: source }),
      );
      expect(refusedChallenge.status).toBe(429);
      expect(refusedChallenge.headers.get("retry-after")).toBe("60");
      expect(refusedChallenge.headers.get("cache-control")).toBe("no-store");
      const challengeText = await refusedChallenge.text();
      expect(challengeText).not.toContain("198.51.100.10");
      expect(JSON.parse(challengeText)).toEqual({
        error: {
          code: "too_many_requests",
          message: "Too many admission requests from this source; retry later.",
        },
      });
      expect("nonce" in (JSON.parse(challengeText) as Record<string, unknown>)).toBe(false);

      // Refusal runs before body parsing: malformed JSON gets 429, not 400.
      const refusedRegister = await server.handler(
        new Request("http://localhost:8080/federation/register", {
          method: "POST",
          headers: { ...source, "content-type": "application/json" },
          body: "{not json",
        }),
      );
      expect(refusedRegister.status).toBe(429);
      expect(refusedRegister.headers.get("retry-after")).toBe("60");
      expect(JSON.parse(await refusedRegister.text())).toEqual({
        error: {
          code: "too_many_requests",
          message: "Too many admission requests from this source; retry later.",
        },
      });

      // Another source is unaffected while the first is exhausted.
      const otherSource = await server.handler(
        new Request("http://localhost:8080/federation/challenge", {
          headers: { "x-forwarded-for": "198.51.100.11" },
        }),
      );
      expect(otherSource.status).toBe(200);

      // Window reset (60 s) re-opens the first source's budget.
      server.clock.value += 60_000;
      const reset = await server.handler(
        new Request("http://localhost:8080/federation/challenge", { headers: source }),
      );
      expect(reset.status).toBe(200);
      const resetRegister = await server.handler(
        new Request("http://localhost:8080/federation/register", {
          method: "POST",
          headers: { ...source, "content-type": "application/json" },
          body: "{}",
        }),
      );
      expect(resetRegister.status).toBe(400);
      expect(((await resetRegister.json()) as { error: { code: string } }).error.code).toBe(
        "invalid_request",
      );
    } finally {
      server.cleanup();
    }
  });

  test("the /federation/* budget is separate from the /join/* budget in both directions", async () => {
    const config = validConfig({ windowSeconds: 60, limit: 1 }, { windowSeconds: 3600, limit: 10 });
    const server = createBudgetServer(config, {
      joinRateLimiter: createJoinRateLimiter({
        capacity: 1,
        windowMs: 60_000,
        now: () => 1_800_000_000_000,
      }),
    });
    try {
      const sourceA = { "x-forwarded-for": "198.51.100.20" };
      expect(
        (
          await server.handler(
            new Request("http://localhost:8080/federation/challenge", { headers: sourceA }),
          )
        ).status,
      ).toBe(200);
      const federationExhausted = await server.handler(
        new Request("http://localhost:8080/federation/challenge", { headers: sourceA }),
      );
      expect(federationExhausted.status).toBe(429);
      const joinStillAllowed = await server.handler(
        new Request("http://localhost:8080/join/validate", {
          method: "POST",
          headers: { ...sourceA, "content-type": "text/plain" },
          body: "x",
        }),
      );
      expect(joinStillAllowed.status).toBe(415);

      const sourceB = { "x-forwarded-for": "198.51.100.21" };
      const firstJoin = await server.handler(
        new Request("http://localhost:8080/join/validate", {
          method: "POST",
          headers: { ...sourceB, "content-type": "text/plain" },
          body: "x",
        }),
      );
      expect(firstJoin.status).toBe(415);
      const joinExhausted = await server.handler(
        new Request("http://localhost:8080/join/validate", {
          method: "POST",
          headers: { ...sourceB, "content-type": "text/plain" },
          body: "x",
        }),
      );
      expect(joinExhausted.status).toBe(429);
      expect(((await joinExhausted.json()) as { error: { code: string } }).error.code).toBe(
        "too_many_requests",
      );
      const federationStillAllowed = await server.handler(
        new Request("http://localhost:8080/federation/challenge", { headers: sourceB }),
      );
      expect(federationStillAllowed.status).toBe(200);
    } finally {
      server.cleanup();
    }
  });

  test("the per-source bucket table is bounded and evicts least-recently-used sources", async () => {
    const parsed = parseAdmissionQuotaConfig(
      validConfig({ windowSeconds: 60, limit: 1 }, { windowSeconds: 3600, limit: 10 }),
    );
    if (!parsed.ok) throw new Error("fixture config invalid");
    const clock = { value: 1_800_000_000_000 };
    const server = createBudgetServer(validConfig({ windowSeconds: 60, limit: 1 }), {
      federationRateLimiter: createAdmissionSourceLimiter(parsed.config, {
        maxSources: 2,
        now: () => clock.value,
      }),
    });
    try {
      const challenge = (source: string) =>
        server.handler(
          new Request("http://localhost:8080/federation/challenge", {
            headers: { "x-forwarded-for": source },
          }),
        );
      expect((await challenge("a")).status).toBe(200);
      expect((await challenge("b")).status).toBe(200);
      expect((await challenge("a")).status).toBe(429); // refreshes a
      expect((await challenge("c")).status).toBe(200); // evicts inactive b
      expect((await challenge("a")).status).toBe(429);
      expect((await challenge("b")).status).toBe(200);
    } finally {
      server.cleanup();
    }
  });
});
