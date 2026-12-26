// Admission request-budget configuration (Issue #161; decisions recorded in
// Issue #159).
//
// The budget is a gateway-local resource guard, never identity, authority or a
// trust verdict. Defaults are initial policy and can be overridden through
// validated server options or environment variables. Malformed configuration
// fails closed by throwing at startup rather than silently disabling the bound.

export const ADMISSION_BUDGET_VERSION = "admission-quota/v0" as const;
export const ADMISSION_BUDGET_MAX_KEYS = 1024;
export const ADMISSION_PER_SOURCE_DEFAULT = { windowSeconds: 60, limit: 30 } as const;
export const ADMISSION_PER_PARTICIPANT_DEFAULT = { windowSeconds: 3600, limit: 10 } as const;

export const ADMISSION_PER_SOURCE_LIMIT_ENV = "GATEWAY_ADMISSION_PER_SOURCE_LIMIT";
export const ADMISSION_PER_SOURCE_WINDOW_SECONDS_ENV = "GATEWAY_ADMISSION_PER_SOURCE_WINDOW_SECONDS";
export const ADMISSION_PER_PARTICIPANT_LIMIT_ENV = "GATEWAY_ADMISSION_PER_PARTICIPANT_LIMIT";
export const ADMISSION_PER_PARTICIPANT_WINDOW_SECONDS_ENV =
  "GATEWAY_ADMISSION_PER_PARTICIPANT_WINDOW_SECONDS";

const MAX_WINDOW_SECONDS = Math.floor(Number.MAX_SAFE_INTEGER / 1000);

export interface AdmissionBudgetWindow {
  readonly windowSeconds: number;
  readonly limit: number;
}

export interface AdmissionBudgetConfig {
  readonly version: typeof ADMISSION_BUDGET_VERSION;
  readonly perSource: AdmissionBudgetWindow;
  readonly perParticipant: AdmissionBudgetWindow;
}

export interface AdmissionBudgetWindowInput {
  readonly windowSeconds?: number;
  readonly limit?: number;
}

/** Partial/overriding input accepted from server options or tests. */
export interface AdmissionBudgetInput {
  readonly version?: string;
  readonly perSource?: AdmissionBudgetWindowInput;
  readonly perParticipant?: AdmissionBudgetWindowInput;
}

export class AdmissionBudgetConfigError extends Error {
  constructor(message: string) {
    super(`Invalid admission budget configuration: ${message}`);
    this.name = "AdmissionBudgetConfigError";
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function positiveInteger(value: unknown, path: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1) {
    throw new AdmissionBudgetConfigError(`${path} must be a positive integer.`);
  }
  return value;
}

function windowSecondsValue(value: unknown, path: string): number {
  const seconds = positiveInteger(value, path);
  if (seconds > MAX_WINDOW_SECONDS) {
    throw new AdmissionBudgetConfigError(`${path} is too large.`);
  }
  return seconds;
}

function envInteger(
  env: Record<string, string | undefined>,
  name: string,
  kind: "limit" | "windowSeconds",
): number | undefined {
  const raw = env[name];
  if (raw === undefined) return undefined;
  const trimmed = raw.trim();
  if (!/^[0-9]+$/.test(trimmed)) {
    throw new AdmissionBudgetConfigError(`${name} must be a positive integer.`);
  }
  const value = Number(trimmed);
  return kind === "windowSeconds" ? windowSecondsValue(value, name) : positiveInteger(value, name);
}

function applyWindowInput(base: AdmissionBudgetWindow, input: unknown, path: string): AdmissionBudgetWindow {
  if (input === undefined) return base;
  if (!isPlainObject(input)) {
    throw new AdmissionBudgetConfigError(`${path} must be an object.`);
  }
  for (const key of Object.keys(input)) {
    if (key !== "windowSeconds" && key !== "limit") {
      throw new AdmissionBudgetConfigError(`${path}.${key} is not a known field.`);
    }
  }
  const windowSeconds =
    input.windowSeconds === undefined
      ? base.windowSeconds
      : windowSecondsValue(input.windowSeconds, `${path}.windowSeconds`);
  const limit = input.limit === undefined ? base.limit : positiveInteger(input.limit, `${path}.limit`);
  return { windowSeconds, limit };
}

/**
 * Resolves defaults, validated environment overrides and validated explicit
 * options (options win over env) into the effective admission budget.
 * Throws {@link AdmissionBudgetConfigError} on any malformed value.
 */
export function resolveAdmissionBudgetConfig(
  input?: unknown,
  env: Record<string, string | undefined> = {},
): AdmissionBudgetConfig {
  let perSource: AdmissionBudgetWindow = { ...ADMISSION_PER_SOURCE_DEFAULT };
  let perParticipant: AdmissionBudgetWindow = { ...ADMISSION_PER_PARTICIPANT_DEFAULT };

  const envSourceLimit = envInteger(env, ADMISSION_PER_SOURCE_LIMIT_ENV, "limit");
  const envSourceWindow = envInteger(env, ADMISSION_PER_SOURCE_WINDOW_SECONDS_ENV, "windowSeconds");
  if (envSourceLimit !== undefined) perSource = { ...perSource, limit: envSourceLimit };
  if (envSourceWindow !== undefined) perSource = { ...perSource, windowSeconds: envSourceWindow };

  const envParticipantLimit = envInteger(env, ADMISSION_PER_PARTICIPANT_LIMIT_ENV, "limit");
  const envParticipantWindow = envInteger(env, ADMISSION_PER_PARTICIPANT_WINDOW_SECONDS_ENV, "windowSeconds");
  if (envParticipantLimit !== undefined) {
    perParticipant = { ...perParticipant, limit: envParticipantLimit };
  }
  if (envParticipantWindow !== undefined) {
    perParticipant = { ...perParticipant, windowSeconds: envParticipantWindow };
  }

  if (input !== undefined) {
    if (!isPlainObject(input)) {
      throw new AdmissionBudgetConfigError("configuration must be an object.");
    }
    for (const key of Object.keys(input)) {
      if (key !== "version" && key !== "perSource" && key !== "perParticipant") {
        throw new AdmissionBudgetConfigError(`${key} is not a known field.`);
      }
    }
    if (input.version !== undefined && input.version !== ADMISSION_BUDGET_VERSION) {
      throw new AdmissionBudgetConfigError(`version must be "${ADMISSION_BUDGET_VERSION}".`);
    }
    perSource = applyWindowInput(perSource, input.perSource, "perSource");
    perParticipant = applyWindowInput(perParticipant, input.perParticipant, "perParticipant");
  }

  return {
    version: ADMISSION_BUDGET_VERSION,
    perSource,
    perParticipant,
  };
}
