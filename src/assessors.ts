// Local assessor registry (Issue #22).
//
// "Who may vouch for a target's claims" is data, not a constant compiled into
// the policy. The file is `fixtures/assessors.json`; the evaluation path reads
// the ids it declares and hands them to UIA as `trusted_assessors`, which is
// exactly the switch UIA uses to decide whose assessments can carry a claim.
//
// Frozen rules (they make this a registry and not a config knob):
// - Only ids matter to evaluation. `trustBasis`, `notes`, `addedBy` are for the
//   human reviewing the file; the loader validates them but never interprets
//   them.
// - Self-attestation is refused. The gateway's own domain and any target's
//   domain are never assessors, whatever the file says: a party cannot be the
//   evidence for its own claim. Such an entry makes the registry fail closed
//   rather than being silently skipped — a registry that half-works is worse
//   than one that does not start.
// - A malformed, empty or unreadable registry fails closed: evaluation returns
//   `needs_review`, never an accept and never a silent fallback to the old
//   hard-coded anchor.

import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { GATEWAY_DOMAIN, listTargetRefs, resolveTargetRef } from "./registry.js";

export const ASSESSOR_REGISTRY_VERSION = "assessors:local:v1";

export type AssessorKind = "demo-anchor" | "operator" | "third-party";

export interface AssessorEntry {
  /** The domain id UIA matches against `assessed_by`. The only field evaluation reads. */
  readonly id: string;
  readonly kind: AssessorKind;
  /** Why this party is trusted here. Required, in words; never used by code. */
  readonly trustBasis: string;
  readonly addedBy: string;
  /**
   * Null for an assessor whose assessments are unsigned fixtures. A real
   * assessor must name a key, which is what `attestation` records.
   */
  readonly publicKey: string | null;
  readonly attestation: "none" | "detached-signature" | "credential";
  readonly notes?: string;
}

export interface AssessorRegistry {
  readonly version: typeof ASSESSOR_REGISTRY_VERSION;
  readonly assessors: readonly AssessorEntry[];
  /** Repo-relative path the registry was read from, for evidence and reproducibility. */
  readonly source: string;
}

export class AssessorRegistryError extends Error {
  constructor(
    message: string,
    public readonly problems: readonly string[] = [],
  ) {
    super(message);
    this.name = "AssessorRegistryError";
  }
}

const KINDS: readonly AssessorKind[] = ["demo-anchor", "operator", "third-party"];
const ATTESTATIONS: readonly AssessorEntry["attestation"][] = ["none", "detached-signature", "credential"];
const DOMAIN_ID = /^domain:[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/i;

/**
 * Domains that can never appear in the registry: the gateway must not be its
 * own evidence, and a target must not vouch for itself.
 */
export function forbiddenAssessorIds(): readonly string[] {
  // Several targets can share one participant id (the demo's insufficient and
  // partial variants are the same agent), so the list is de-duplicated: it is a
  // set of forbidden identities, not of registry rows.
  return [
    ...new Set([GATEWAY_DOMAIN, ...listTargetRefs().map((ref) => resolveTargetRef(ref).participantId)]),
  ];
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

/** Validates one entry. Problems are returned, never thrown per entry. */
export function validateAssessorEntry(value: unknown, at: string): string[] {
  const problems: string[] = [];
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return [`${at} must be an object`];
  }
  const entry = value as Record<string, unknown>;

  if (!isNonEmptyString(entry.id)) {
    problems.push(`${at}.id must be a non-empty string`);
  } else {
    if (!DOMAIN_ID.test(entry.id)) {
      problems.push(`${at}.id "${entry.id}" is not a domain id (domain:<name>)`);
    }
    if (entry.id === GATEWAY_DOMAIN) {
      problems.push(
        `${at}.id "${String(entry.id)}" is the gateway itself; the gateway must never be its own assessor`,
      );
    }
    const forbidden = forbiddenAssessorIds();
    if (entry.id !== GATEWAY_DOMAIN && forbidden.includes(entry.id)) {
      problems.push(
        `${at}.id "${String(entry.id)}" belongs to a registered target; a target must never attest itself`,
      );
    }
  }

  if (!KINDS.includes(entry.kind as AssessorKind)) {
    problems.push(`${at}.kind must be one of ${KINDS.join(", ")}`);
  }
  if (!isNonEmptyString(entry.trustBasis)) {
    problems.push(`${at}.trustBasis must state, in words, why this party is trusted here`);
  }
  if (!isNonEmptyString(entry.addedBy)) {
    problems.push(`${at}.addedBy must record who or what added the entry`);
  }
  if (!ATTESTATIONS.includes(entry.attestation as AssessorEntry["attestation"])) {
    problems.push(`${at}.attestation must be one of ${ATTESTATIONS.join(", ")}`);
  }
  const hasKey = isNonEmptyString(entry.publicKey);
  if (entry.publicKey !== null && typeof entry.publicKey !== "string") {
    problems.push(`${at}.publicKey must be a string or null`);
  }
  if (entry.attestation === "detached-signature" && !hasKey) {
    problems.push(`${at} claims detached-signature attestation but names no publicKey`);
  }
  if (entry.notes !== undefined && typeof entry.notes !== "string") {
    problems.push(`${at}.notes must be a string when present`);
  }
  return problems;
}

/**
 * Parses and validates a registry document. Pure: takes the parsed JSON, returns
 * a registry or throws `AssessorRegistryError` listing every problem at once.
 */
export function parseAssessorRegistry(
  document: unknown,
  source = "fixtures/assessors.json",
): AssessorRegistry {
  const problems: string[] = [];
  if (document === null || typeof document !== "object" || Array.isArray(document)) {
    throw new AssessorRegistryError("Assessor registry is not a JSON object", ["document must be an object"]);
  }
  const record = document as Record<string, unknown>;

  if (record.registryVersion !== ASSESSOR_REGISTRY_VERSION) {
    problems.push(
      `registryVersion must be "${ASSESSOR_REGISTRY_VERSION}" (got ${JSON.stringify(record.registryVersion)})`,
    );
  }
  if (!Array.isArray(record.assessors)) {
    throw new AssessorRegistryError("Assessor registry has no assessors array", [
      ...problems,
      "assessors must be an array",
    ]);
  }
  if ((record.assessors as unknown[]).length === 0) {
    // An empty registry would make every provenance rule unestablishable. That is
    // a legitimate configuration, but it must be an explicit refusal to load,
    // not an accident that silently degrades every decision.
    problems.push("assessors must not be empty: with no trusted assessor no claim can be established");
  }

  const seen = new Set<string>();
  (record.assessors as unknown[]).forEach((entry, index) => {
    const at = `assessors[${String(index)}]`;
    problems.push(...validateAssessorEntry(entry, at));
    const id = (entry as Record<string, unknown> | null)?.id;
    if (typeof id === "string") {
      if (seen.has(id)) {
        problems.push(`${at}.id "${id}" is declared twice`);
      }
      seen.add(id);
    }
  });

  if (problems.length > 0) {
    // The summary names the first problem too: an operator reading one log line
    // should not have to render `.problems` to know what is wrong.
    throw new AssessorRegistryError(
      `Assessor registry is invalid (${String(problems.length)} problem(s)): ${problems[0] ?? ""}`,
      problems,
    );
  }

  return {
    version: ASSESSOR_REGISTRY_VERSION,
    source,
    assessors: (record.assessors as AssessorEntry[]).map((entry) => ({
      ...entry,
      ...(entry.notes === undefined ? {} : { notes: entry.notes }),
    })),
  };
}

/** Reads and validates the checked-in registry. Throws `AssessorRegistryError`. */
export function loadAssessorRegistry(
  repoRoot: string,
  relativePath = "fixtures/assessors.json",
): AssessorRegistry {
  const filePath = path.resolve(repoRoot, relativePath);
  if (!existsSync(filePath)) {
    throw new AssessorRegistryError(`Assessor registry not found at ${relativePath}`, [relativePath]);
  }
  let document: unknown;
  try {
    document = JSON.parse(readFileSync(filePath, "utf8"));
  } catch (error) {
    throw new AssessorRegistryError(`Assessor registry at ${relativePath} is not valid JSON`, [
      error instanceof Error ? error.message : String(error),
    ]);
  }
  return parseAssessorRegistry(document, relativePath);
}

/**
 * The ids UIA is given as `trusted_assessors`, in registry order. Deterministic:
 * the same file always yields the same list.
 */
export function trustedAssessorIds(registry: AssessorRegistry): readonly string[] {
  return registry.assessors.map((assessor) => assessor.id);
}
