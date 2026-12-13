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

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { GATEWAY_DOMAIN, listTargetRefs, resolveTargetRef } from "./registry.js";

export const ASSESSOR_REGISTRY_VERSION = "assessors:local:v1";
/** Prefix on the registry content digest, so it reads as a digest at a glance. */
export const ASSESSOR_DIGEST_PREFIX = "sha256:";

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
  /**
   * The trust-root key that signs this assessor's verdicts (Issue #57).
   *
   * A REFERENCE into the active trust-config snapshot (Issue #62), never the key itself:
   * a registry that could supply its own public key could certify itself — the
   * bypass #45 and #23 both forbid. `null` for an unsigned assessor.
   */
  readonly keyId: string | null;
  readonly attestation: "none" | "detached-signature" | "credential";
  readonly notes?: string;
}

export interface AssessorRegistry {
  readonly version: typeof ASSESSOR_REGISTRY_VERSION;
  readonly assessors: readonly AssessorEntry[];
  /** Repo-relative path the registry was read from, for evidence and reproducibility. */
  readonly source: string;
  /**
   * sha256 over the registry's CONTENT (canonical JSON of the parsed document).
   *
   * Audit F-02: the path is not an identity — the same path holds different
   * content after an edit, and `trustBasis`/`publicKey` can change while the id
   * list stays identical. The digest is what binds a decision to the exact
   * trust configuration it was made under, and it feeds `decisionIdFor`.
   */
  readonly digest: string;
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
 * The canonical form of a domain id: lowercase, NFKC-normalised.
 *
 * Security-relevant, not cosmetic (audit F-01). The format check accepts mixed
 * case, while the self-attestation check compares identifiers — two different
 * comparisons. Without canonicalisation `domain:DEMO.GATEWAY` passes the format
 * check and fails to match the gateway's own `domain:demo.gateway`, which
 * registers the gateway as its own assessor under another spelling. Every
 * comparison in this module (forbidden ids, duplicates, the ids handed to UIA)
 * goes through this function, so there is one identity for one domain.
 */
export function canonicalDomainId(id: string): string {
  return id.normalize("NFKC").trim().toLowerCase();
}

/**
 * Domains that can never appear in the registry: the gateway must not be its
 * own evidence, and a target must not vouch for itself.
 */
export function forbiddenAssessorIds(): readonly string[] {
  // Several targets can share one participant id (the demo's insufficient and
  // partial variants are the same agent), so the list is de-duplicated: it is a
  // set of forbidden identities, not of registry rows.
  return [
    ...new Set(
      [GATEWAY_DOMAIN, ...listTargetRefs().map((ref) => resolveTargetRef(ref).participantId)].map(
        canonicalDomainId,
      ),
    ),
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
    // Compare CANONICAL ids on both sides: the format check above is
    // case-insensitive, so a case-sensitive comparison here would be a bypass
    // (audit F-01).
    const canonical = canonicalDomainId(entry.id);
    const forbidden = forbiddenAssessorIds().map(canonicalDomainId);
    if (canonical === canonicalDomainId(GATEWAY_DOMAIN)) {
      problems.push(
        `${at}.id "${String(entry.id)}" is the gateway itself (canonical "${canonical}"); the gateway must never be its own assessor`,
      );
    } else if (forbidden.includes(canonical)) {
      problems.push(
        `${at}.id "${String(entry.id)}" belongs to a registered target (canonical "${canonical}"); a target must never attest itself`,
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
  // Attestation modes, spelled out (audit note):
  //   none                — unsigned fixture/mock evidence; a claim with no
  //                         cryptographic strength, recorded so it cannot pass
  //                         for a verified one. publicKey must be null.
  //   detached-signature  — assessments carry a detached signature; the party's
  //                         key must be named here to verify it.
  //   credential          — assessments arrive as UIA credentials; the key may
  //                         be named (recommended) or live in the credential
  //                         itself, so null is allowed here and only here.
  // At v1 nothing verifies signatures yet (that is #23); these fields record
  // the intended strength, and the loader refuses contradictory combinations.
  const hasKey = isNonEmptyString(entry.publicKey);
  if (entry.publicKey !== null && typeof entry.publicKey !== "string") {
    problems.push(`${at}.publicKey must be a string or null`);
  }
  if (entry.attestation === "detached-signature" && !hasKey && !isNonEmptyString(entry.keyId)) {
    problems.push(
      `${at} claims detached-signature attestation but names neither a keyId into the trust root nor a publicKey`,
    );
  }
  if (entry.keyId !== undefined && entry.keyId !== null && !isNonEmptyString(entry.keyId)) {
    problems.push(`${at}.keyId must be a non-empty string or null`);
  }
  if (entry.attestation === "none" && isNonEmptyString(entry.keyId)) {
    problems.push(`${at} is attested "none" but names a keyId; an unsigned assessor has no key`);
  }
  if (entry.attestation === "none" && entry.publicKey !== null) {
    problems.push(
      `${at} is attested "none" but names a publicKey; an unsigned assessor has no key to publish`,
    );
  }

  // Unknown fields are refused: a misspelt `trustBasis` must not silently become
  // a missing trust basis, and a future schema addition must be a deliberate
  // change to this list rather than something older code quietly ignores.
  const KNOWN_FIELDS = new Set([
    "id",
    "kind",
    "trustBasis",
    "addedBy",
    "publicKey",
    "keyId",
    "attestation",
    "notes",
  ]);
  for (const key of Object.keys(entry)) {
    if (!KNOWN_FIELDS.has(key)) {
      problems.push(`${at} has unknown field "${key}"`);
    }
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
      // Duplicates are judged on the canonical id too: two spellings of one
      // domain are one assessor, not two.
      const canonical = canonicalDomainId(id);
      if (seen.has(canonical)) {
        problems.push(`${at}.id "${id}" is declared twice (canonical "${canonical}")`);
      }
      seen.add(canonical);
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

  const assessors = (record.assessors as AssessorEntry[]).map((entry) => ({
    ...entry,
    // What the rest of the system sees is the canonical id, whatever spelling
    // the file used.
    id: canonicalDomainId(entry.id),
    ...(entry.notes === undefined ? {} : { notes: entry.notes }),
  }));

  return {
    version: ASSESSOR_REGISTRY_VERSION,
    source,
    assessors,
    digest: `${ASSESSOR_DIGEST_PREFIX}${assessorRegistryIdentity(ASSESSOR_REGISTRY_VERSION, assessors)}`,
  };
}

/**
 * The registry's identity: its schema version AND its content.
 *
 * Deterministic: the canonicalised assessors (everything that can influence a
 * decision) and the schema version, hashed with sorted keys. A change to any
 * field of any entry changes it — including a `trustBasis` rewrite or a new
 * `publicKey` that leaves the id list identical.
 *
 * `keyId` is part of it (audit P2-1 on #57): it decides which PINNED key speaks
 * for an assessor. Re-binding assessor B to a different key changes what every
 * future verdict from B can establish, so it must change the registry's identity
 * even when the verdict being evaluated belongs to assessor A.
 *
 * The version is part of the hash on purpose (audit P3 on #40). Entries that
 * are byte-identical mean different things under different schema versions — a
 * v2 could add a defaulted field, narrow `attestation`, or relax the key rule —
 * so a digest over entries alone would let one decisionId describe two
 * different trust configurations. Today the loader accepts exactly one version,
 * which is why this was not a live hole; it must be in place before a v2
 * exists, not after.
 */
export function assessorRegistryIdentity(version: string, assessors: readonly AssessorEntry[]): string {
  const canonicalEntries = assessors.map((assessor) => ({
    id: canonicalDomainId(assessor.id),
    kind: assessor.kind,
    trustBasis: assessor.trustBasis,
    addedBy: assessor.addedBy,
    publicKey: assessor.publicKey,
    // The binding that makes attribution possible: without it the identity would
    // stay the same while the mapping from assessor to trusted key changed.
    keyId: assessor.keyId,
    attestation: assessor.attestation,
    ...(assessor.notes === undefined ? {} : { notes: assessor.notes }),
  }));
  return createHash("sha256")
    .update(canonicalJson({ registryVersion: version, assessors: canonicalEntries }))
    .digest("hex");
}

function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const record = value as Record<string, unknown>;
  return `{${Object.keys(record)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`)
    .join(",")}}`;
}

/** Reads and validates the checked-in registry. Throws `AssessorRegistryError`. */
export function loadAssessorRegistry(
  repoRoot: string,
  relativePath = "fixtures/assessors.json",
): AssessorRegistry {
  const filePath = path.resolve(repoRoot, relativePath);
  // One read, one classification: existsSync followed by readFileSync is a
  // check-then-act pair, and the file can vanish between the two.
  let text: string;
  try {
    text = readFileSync(filePath, "utf8");
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    const reason = code === "ENOENT" ? "not found" : `could not be read (${code ?? "unknown"})`;
    throw new AssessorRegistryError(`Assessor registry at ${relativePath} ${reason}`, [relativePath]);
  }
  let document: unknown;
  try {
    document = JSON.parse(text);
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
