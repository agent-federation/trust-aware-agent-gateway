// Admission request budget and verified-participant quota (Issue #161).
//
// A resource guard only: it grants no authority, identity or trust verdict and
// never becomes a field on a UIA acceptance record. Two separate bounded
// fixed-window budgets are configured here:
//
// - perSource: applied before body work and nonce reservation on
//   GET /federation/challenge and POST /federation/register, keyed by the
//   trusted-proxy source key (same shape as the /join/* limiter, but a
//   separate limiter instance so the two route families cannot exhaust each
//   other);
// - perParticipant: applied only on the v2 resolved registration path, after
//   identity binding and proof-of-possession verification succeed and before
//   profile resolution/fetch/commit, keyed by the verified `participant_id`
//   only. The v1 inline operator path is excluded.
//
// Configuration is strict JSON: unknown fields, a wrong version and
// missing/non-positive/non-finite/out-of-range values are rejected so a
// malformed configuration fails closed instead of silently running unbounded.
// Missing configuration uses the documented defaults. Buckets are in-process
// only and reset on restart; durable quota state is deliberately out of scope.

import { readFileSync } from "node:fs";
import path from "node:path";
import { createJoinRateLimiter, type JoinRateLimiter } from "./joinRateLimit.js";

export const ADMISSION_QUOTA_VERSION = "admission-quota/v0";
export const ADMISSION_QUOTA_CONFIG_ENV = "GATEWAY_ADMISSION_QUOTA_CONFIG";
export const ADMISSION_QUOTA_MAX_WINDOW_SECONDS = 86_400;
export const ADMISSION_QUOTA_MAX_LIMIT = 100_000;
export const ADMISSION_QUOTA_CONFIG_MAX_BYTES = 16 * 1024;
/** Longest participant_id key retained verbatim (participant:<home_domain>). */
export const ADMISSION_QUOTA_PARTICIPANT_KEY_MAX_LENGTH = 512;

export interface AdmissionQuotaWindow {
  /** Fixed window length in seconds. */
  readonly windowSeconds: number;
  /** Allowed requests inside one window. */
  readonly limit: number;
}

export interface AdmissionQuotaConfig {
  readonly version: typeof ADMISSION_QUOTA_VERSION;
  readonly perSource: AdmissionQuotaWindow;
  readonly perParticipant: AdmissionQuotaWindow;
}

export const DEFAULT_ADMISSION_QUOTA_CONFIG: AdmissionQuotaConfig = Object.freeze({
  version: ADMISSION_QUOTA_VERSION,
  perSource: Object.freeze({ windowSeconds: 60, limit: 30 }),
  perParticipant: Object.freeze({ windowSeconds: 3600, limit: 10 }),
});

export class AdmissionQuotaConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AdmissionQuotaConfigError";
  }
}

export type AdmissionQuotaConfigParseResult =
  | { readonly ok: true; readonly config: AdmissionQuotaConfig }
  | { readonly ok: false; readonly problems: readonly string[] };

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)
  );
}

function rejectUnknownFields(
  record: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  label: string,
  problems: string[],
): void {
  for (const key of Object.keys(record)) {
    if (!allowed.has(key)) problems.push(`${label} has unknown field "${key}".`);
  }
}

function readPositiveInteger(
  value: unknown,
  label: string,
  maximum: number,
  problems: string[],
): number | null {
  if (
    typeof value !== "number" ||
    !Number.isFinite(value) ||
    !Number.isInteger(value) ||
    value < 1 ||
    value > maximum
  ) {
    problems.push(`${label} must be an integer between 1 and ${String(maximum)}.`);
    return null;
  }
  return value;
}

function parseWindow(raw: unknown, label: string, problems: string[]): AdmissionQuotaWindow | null {
  if (!isPlainObject(raw)) {
    problems.push(`${label} must be an object.`);
    return null;
  }
  rejectUnknownFields(raw, new Set(["windowSeconds", "limit"]), label, problems);
  const windowSeconds = readPositiveInteger(
    raw.windowSeconds,
    `${label}.windowSeconds`,
    ADMISSION_QUOTA_MAX_WINDOW_SECONDS,
    problems,
  );
  const limit = readPositiveInteger(raw.limit, `${label}.limit`, ADMISSION_QUOTA_MAX_LIMIT, problems);
  if (windowSeconds === null || limit === null) return null;
  return Object.freeze({ windowSeconds, limit });
}

/** Strictly validates a quota configuration object. */
export function parseAdmissionQuotaConfig(raw: unknown): AdmissionQuotaConfigParseResult {
  const problems: string[] = [];
  if (!isPlainObject(raw)) {
    return { ok: false, problems: ["Admission quota configuration must be a JSON object."] };
  }
  rejectUnknownFields(
    raw,
    new Set(["version", "perSource", "perParticipant"]),
    "Admission quota configuration",
    problems,
  );
  if (raw.version !== ADMISSION_QUOTA_VERSION) {
    problems.push(`"version" must be "${ADMISSION_QUOTA_VERSION}".`);
  }
  const perSource = parseWindow(raw.perSource, '"perSource"', problems);
  const perParticipant = parseWindow(raw.perParticipant, '"perParticipant"', problems);
  if (problems.length > 0 || perSource === null || perParticipant === null) {
    return { ok: false, problems };
  }
  return {
    ok: true,
    config: Object.freeze({
      version: ADMISSION_QUOTA_VERSION,
      perSource,
      perParticipant,
    }),
  };
}

function requireValidQuotaConfig(raw: unknown): AdmissionQuotaConfig {
  const parsed = parseAdmissionQuotaConfig(raw);
  if (!parsed.ok) {
    throw new AdmissionQuotaConfigError(
      `Admission quota configuration is invalid: ${parsed.problems.join(" ")}`,
    );
  }
  return parsed.config;
}

export interface ResolveAdmissionQuotaConfigOptions {
  /**
   * Explicit configuration object (server/registry option). When present it is
   * validated and takes precedence over the environment file.
   */
  readonly config?: unknown;
  /** Startup environment to read `GATEWAY_ADMISSION_QUOTA_CONFIG` from. */
  readonly env?: Record<string, string | undefined>;
  /** File reader injection for tests. */
  readonly readFile?: (filePath: string) => string;
}

/**
 * Resolves the effective quota configuration, failing closed on malformed
 * configuration: explicit option > env file path > documented defaults.
 * A missing option/file variable uses the defaults; a configured but unreadable
 * or invalid file throws instead of running unbounded.
 */
export function resolveAdmissionQuotaConfig(
  options: ResolveAdmissionQuotaConfigOptions = {},
): AdmissionQuotaConfig {
  if (options.config !== undefined) return requireValidQuotaConfig(options.config);
  const rawPath = options.env?.[ADMISSION_QUOTA_CONFIG_ENV]?.trim();
  if (rawPath === undefined || rawPath.length === 0) return DEFAULT_ADMISSION_QUOTA_CONFIG;
  const filePath = path.resolve(rawPath);
  let text: string;
  try {
    const readFile = options.readFile ?? ((target: string) => readFileSync(target, "utf8"));
    text = readFile(filePath);
  } catch {
    throw new AdmissionQuotaConfigError(`${ADMISSION_QUOTA_CONFIG_ENV} could not be read.`);
  }
  if (Buffer.byteLength(text, "utf8") > ADMISSION_QUOTA_CONFIG_MAX_BYTES) {
    throw new AdmissionQuotaConfigError(
      `${ADMISSION_QUOTA_CONFIG_ENV} exceeds ${String(ADMISSION_QUOTA_CONFIG_MAX_BYTES)} bytes.`,
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new AdmissionQuotaConfigError(`${ADMISSION_QUOTA_CONFIG_ENV} must contain valid JSON.`);
  }
  return requireValidQuotaConfig(parsed);
}

export interface AdmissionQuotaLimiterOptions {
  /** Clock injection for deterministic tests. */
  readonly now?: () => number;
  /** TEST SEAM: override the bounded bucket-table size (default 1,024). */
  readonly maxSources?: number;
}

/** Bounded per-source pre-verification budget for `/federation/*`. */
export function createAdmissionSourceLimiter(
  config: AdmissionQuotaConfig,
  options: AdmissionQuotaLimiterOptions = {},
): JoinRateLimiter {
  return createJoinRateLimiter({
    capacity: config.perSource.limit,
    windowMs: config.perSource.windowSeconds * 1000,
    ...(options.maxSources === undefined ? {} : { maxSources: options.maxSources }),
    ...(options.now === undefined ? {} : { now: options.now }),
  });
}

/** Bounded per-participant quota for verified v2 registration attempts. */
export function createAdmissionParticipantQuotaLimiter(
  config: AdmissionQuotaConfig,
  options: AdmissionQuotaLimiterOptions = {},
): JoinRateLimiter {
  return createJoinRateLimiter({
    capacity: config.perParticipant.limit,
    windowMs: config.perParticipant.windowSeconds * 1000,
    maxKeyLength: ADMISSION_QUOTA_PARTICIPANT_KEY_MAX_LENGTH,
    ...(options.maxSources === undefined ? {} : { maxSources: options.maxSources }),
    ...(options.now === undefined ? {} : { now: options.now }),
  });
}
