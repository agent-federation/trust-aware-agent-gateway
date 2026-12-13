// Runtime task/target registry (Issue #45, Phase 1).
//
// The registries were compiled into `src/registry.ts`. This module reads them
// from a checked-in file, so that adding a task or a target is a reviewed data
// change — the last blocker between the gateway and evaluating anything it did
// not ship itself.
//
// The decision recorded in #45, and what this module enforces:
//
//   Registration is not trust. Declared evidence is not verified evidence.
//
// A target entry names evidence (`evidenceFixturePath`). Until #23 verifies
// signatures, that evidence is a declaration, so a runtime entry is allowed to
// say `attestation: "none"` and nothing stronger — and "none" carries a HARD
// verdict ceiling of `needs_review`. The ceiling itself lives in the policy
// layer (`evaluatePolicy`), not here and not in an adapter, so no future
// evaluator can lift it by simply not consulting this module.
//
// Fail closed, always: an unreadable, malformed or contradictory registry is an
// error, never a partial load and never a fallback to a built-in anchor.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { PathGuardError, readFileInsideRoot, resolveInsideRoot } from "./pathGuard.js";

export const TARGET_REGISTRY_VERSION = "targets:local:v1";
/**
 * Where an operator's runtime registry is expected to live when they use the
 * default. Nothing loads it implicitly: the runtime path is taken only when
 * `targetRegistryPath` is passed explicitly (Issue #45, option 3).
 */
export const TARGET_REGISTRY_PATH = "fixtures/registry/targets.example.json";

/**
 * How a target's evidence is *intended* to be substantiated.
 *
 * Phase 1 (#45) allows exactly one value. The others are declared here, and in
 * the schema, so that #23 can enable them without redefining the vocabulary —
 * but a registry naming one today is refused, because claiming cryptographic
 * attestation while nothing verifies it is precisely the false proof of trust
 * #45 forbids.
 */
export const ATTESTATION_MODES = [
  /** Unsigned evidence. Allowed. Verdict is capped at needs_review. */
  "none",
  /**
   * Evidence carried by a detached-signature bundle (Issue #23). Allowed only
   * when every pinned constraint holds: the bundle is well formed, its signature
   * verifies against a key in the trust root, AND that key is authorized for the
   * `target-evidence` scope. Any failure is fail-closed — never a silent
   * downgrade to "none".
   */
  "detached-signature",
] as const;

export type AttestationMode = (typeof ATTESTATION_MODES)[number];

/**
 * Modes that exist in the protocol but are not accepted by this build. Listing
 * them separately lets the loader say "not yet verifiable" instead of the
 * unhelpful "unknown mode".
 */
export const DECLARED_BUT_UNVERIFIED_MODES = ["credential"] as const;

export interface RuntimeTargetEntry {
  readonly targetRef: string;
  readonly participantId: string;
  readonly identityVersionId: string;
  readonly originVersionId: string;
  readonly evidenceFixturePath: string;
  /**
   * The signed bundle backing `evidenceFixturePath`, when
   * `attestation === "detached-signature"`.
   *
   * The bundle EMBEDS its evidence, so this is not a second source of truth: the
   * embedded document must be byte-identical to the one at `evidenceFixturePath`
   * (checked at evaluation, not load, where the digest pin lives). Required
   * exactly when the attestation mode is `detached-signature`.
   */
  readonly signedBundlePath?: string;
  /**
   * sha256 of the evidence document's bytes, when the entry pins content.
   *
   * Present on the BUILT-IN demo entries only (Issue #45, F-07): the built-in
   * registry is compiled into the artifact, but the evidence it names is a file,
   * and a path is not a guarantee about contents. The demo path is supposed to
   * evaluate the reviewed evidence, so the reviewed bytes are pinned here and
   * verified before the proof runs. Runtime entries omit it: their evidence is
   * external by definition and its authenticity is #23's problem, not a pin's.
   */
  readonly evidenceDigest?: string;
  readonly description: string;
  readonly wellknownHandle?: string;
  /** Phase 1: always "none". Anything else is refused until #23. */
  readonly attestation: AttestationMode;
}

/** sha256 of a buffer/string, in the same `sha256:<hex>` shape used elsewhere. */
export function evidenceDigestOf(content: string | Uint8Array): string {
  return `${TARGET_DIGEST_PREFIX}${createHash("sha256").update(content).digest("hex")}`;
}

export interface TargetRegistry {
  readonly version: typeof TARGET_REGISTRY_VERSION;
  readonly targets: readonly RuntimeTargetEntry[];
  readonly source: string;
  /**
   * Identity of the registry: schema version plus content, hashed with sorted
   * keys. Establishes WHICH registry decided, not who authorised it — the same
   * distinction the assessor registry makes (#22/#43).
   */
  readonly digest: string;
}

export class TargetRegistryError extends Error {
  constructor(
    message: string,
    public readonly problems: readonly string[] = [],
  ) {
    super(message);
    this.name = "TargetRegistryError";
  }
}

const TARGET_REF = /^target:[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$/i;
const DOMAIN_OR_PARTICIPANT = /^(?:domain|participant):[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$/i;
const VERSION_ID = /^[a-z0-9][a-z0-9._:@-]*$/i;

/** Canonical form used for every comparison (as in the assessor registry). */
export function canonicalId(id: string): string {
  return id.normalize("NFKC").trim().toLowerCase();
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

const KNOWN_FIELDS = new Set([
  "targetRef",
  "participantId",
  "identityVersionId",
  "originVersionId",
  "evidenceFixturePath",
  "description",
  "wellknownHandle",
  "attestation",
  "evidenceDigest",
  "signedBundlePath",
]);

/** Validates one entry; returns every problem rather than the first. */
export function validateTargetEntry(value: unknown, at: string): string[] {
  const problems: string[] = [];
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return [`${at} must be an object`];
  }
  const entry = value as Record<string, unknown>;

  for (const key of Object.keys(entry)) {
    if (!KNOWN_FIELDS.has(key)) {
      problems.push(`${at} has unknown field "${key}"`);
    }
  }

  const requirePattern = (field: string, pattern: RegExp, hint: string): void => {
    const raw = entry[field];
    if (!isNonEmptyString(raw)) {
      problems.push(`${at}.${field} must be a non-empty string`);
      return;
    }
    if (!pattern.test(raw)) {
      problems.push(`${at}.${field} "${raw}" is not ${hint}`);
    }
  };

  requirePattern("targetRef", TARGET_REF, "a target ref (target:<name>)");
  requirePattern("participantId", DOMAIN_OR_PARTICIPANT, "a participant id (participant:<name>)");
  requirePattern("identityVersionId", VERSION_ID, "a version id");
  requirePattern("originVersionId", VERSION_ID, "a version id");
  requirePattern("description", /[\s\S]/, "a string");

  // The evidence pointer: shape checks here, filesystem confinement in load.
  if (!isNonEmptyString(entry.evidenceFixturePath)) {
    problems.push(`${at}.evidenceFixturePath must be a non-empty string`);
  } else if (
    path.isAbsolute(entry.evidenceFixturePath) ||
    /^[A-Za-z]:[\\/]/.test(entry.evidenceFixturePath)
  ) {
    problems.push(`${at}.evidenceFixturePath must be repository-relative, not absolute`);
  } else if (entry.evidenceFixturePath.split(/[\\/]+/).includes("..")) {
    problems.push(`${at}.evidenceFixturePath must not contain ".."`);
  }

  if (entry.wellknownHandle !== undefined && !isNonEmptyString(entry.wellknownHandle)) {
    problems.push(`${at}.wellknownHandle must be a non-empty string when present`);
  }
  if (entry.evidenceDigest !== undefined && !/^sha256:[0-9a-f]{64}$/.test(String(entry.evidenceDigest))) {
    problems.push(`${at}.evidenceDigest must be "sha256:<64 lowercase hex>" when present`);
  }

  // The signed bundle pointer, required exactly when the mode needs one.
  if (entry.signedBundlePath !== undefined) {
    if (!isNonEmptyString(entry.signedBundlePath)) {
      problems.push(`${at}.signedBundlePath must be a non-empty string when present`);
    } else if (path.isAbsolute(entry.signedBundlePath) || /^[A-Za-z]:[\\/]/.test(entry.signedBundlePath)) {
      problems.push(`${at}.signedBundlePath must be repository-relative, not absolute`);
    } else if (entry.signedBundlePath.split(/[\\/]+/).includes("..")) {
      problems.push(`${at}.signedBundlePath must not contain ".."`);
    }
  }

  // Attestation: the #45 decision, enforced at load.
  const attestation = entry.attestation;
  if (attestation === undefined) {
    // Silence is not "none": an entry must say how its evidence is meant to be
    // substantiated, so that the ceiling is never applied by accident.
    problems.push(
      `${at}.attestation is required: name it explicitly (allowed today: ${ATTESTATION_MODES.join(", ")})`,
    );
  } else if (!(ATTESTATION_MODES as readonly unknown[]).includes(attestation)) {
    if ((DECLARED_BUT_UNVERIFIED_MODES as readonly unknown[]).includes(attestation)) {
      problems.push(
        `${at}.attestation "${String(attestation)}" is not verifiable in this build (no signature verification until #23); ` +
          `a claimed cryptographic attestation that nothing checks is false proof of trust — use "none"`,
      );
    } else {
      problems.push(`${at}.attestation "${String(attestation)}" is not a known mode`);
    }
  }

  // A session with detached-signature must name the bundle, and only it may.
  if (entry.attestation === "detached-signature" && !isNonEmptyString(entry.signedBundlePath)) {
    problems.push(
      `${at}.signedBundlePath is required when attestation is "detached-signature": the mode names a signature, so the signature must say where it is`,
    );
  }
  if (entry.attestation === "none" && entry.signedBundlePath !== undefined) {
    problems.push(
      `${at}.signedBundlePath is only meaningful with attestation "detached-signature"; an unsigned entry naming a bundle is ambiguous`,
    );
  }
  return problems;
}

export function parseTargetRegistry(document: unknown, source = TARGET_REGISTRY_PATH): TargetRegistry {
  const problems: string[] = [];
  if (document === null || typeof document !== "object" || Array.isArray(document)) {
    throw new TargetRegistryError("Target registry is not a JSON object", ["document must be an object"]);
  }
  const record = document as Record<string, unknown>;

  if (record.registryVersion !== TARGET_REGISTRY_VERSION) {
    problems.push(
      `registryVersion must be "${TARGET_REGISTRY_VERSION}" (got ${JSON.stringify(record.registryVersion)})`,
    );
  }
  if (!Array.isArray(record.targets)) {
    throw new TargetRegistryError("Target registry has no targets array", [
      ...problems,
      "targets must be an array",
    ]);
  }
  if ((record.targets as unknown[]).length === 0) {
    problems.push("targets must not be empty: an empty registry makes every delegation unresolvable");
  }

  const seenRefs = new Set<string>();
  (record.targets as unknown[]).forEach((entry, index) => {
    const at = `targets[${String(index)}]`;
    problems.push(...validateTargetEntry(entry, at));
    const ref = (entry as Record<string, unknown> | null)?.targetRef;
    if (typeof ref === "string") {
      const canonical = canonicalId(ref);
      if (seenRefs.has(canonical)) {
        problems.push(`${at}.targetRef "${ref}" is declared twice (canonical "${canonical}")`);
      }
      seenRefs.add(canonical);
    }
  });

  if (problems.length > 0) {
    throw new TargetRegistryError(
      `Target registry is invalid (${String(problems.length)} problem(s)): ${problems[0] ?? ""}`,
      problems,
    );
  }

  const targets = (record.targets as RuntimeTargetEntry[]).map((entry) => ({
    ...entry,
    targetRef: canonicalId(entry.targetRef),
    evidenceFixturePath: entry.evidenceFixturePath.trim(),
    ...(entry.wellknownHandle === undefined ? {} : { wellknownHandle: entry.wellknownHandle.trim() }),
  }));

  return {
    version: TARGET_REGISTRY_VERSION,
    targets,
    source,
    digest: `${TARGET_DIGEST_PREFIX}${targetRegistryIdentity(TARGET_REGISTRY_VERSION, targets)}`,
  };
}

export const TARGET_DIGEST_PREFIX = "sha256:";

/** Schema version plus content, sorted keys — the same identity rule as #22/#43. */
export function targetRegistryIdentity(version: string, targets: readonly RuntimeTargetEntry[]): string {
  const canonical = targets.map((target) => ({
    targetRef: canonicalId(target.targetRef),
    participantId: canonicalId(target.participantId),
    identityVersionId: target.identityVersionId,
    originVersionId: target.originVersionId,
    evidenceFixturePath: target.evidenceFixturePath,
    evidenceDigest: target.evidenceDigest ?? null,
    // Issue #23 / audit F-03: which bundle the entry pointed at is part of the
    // registry's identity. Two entries differing only by bundle are different
    // configurations, and their decisions must not share an id.
    signedBundlePath: target.signedBundlePath ?? null,
    description: target.description,
    wellknownHandle: target.wellknownHandle ?? null,
    attestation: target.attestation,
  }));
  return createHash("sha256")
    .update(canonicalJson({ registryVersion: version, targets: canonical }))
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

/**
 * The built-in registry: the reviewed demo fixtures, compiled from code.
 *
 * This is the DEMO path (Issue #45, option 3). It is deliberately not a file:
 * "this data came from the reviewed source" must be a fact about which loader
 * ran, not a claim inside the data. A file on disk could be replaced; this
 * constant is whatever shipped in the image.
 *
 * It carries a digest like any registry so decisions stay reproducible, but it
 * is NOT subject to the runtime verdict ceiling — the ceiling exists because
 * runtime data has no verification path, and these entries are the demo the
 * rules were written against.
 */
export const BUILT_IN_TARGETS: readonly RuntimeTargetEntry[] = Object.freeze([
  Object.freeze({
    targetRef: "target:demo.analysis-agent",
    participantId: "participant:demo.analysis-agent",
    identityVersionId: "idv:demo.analysis-agent@1",
    originVersionId: "idv:demo.analysis-agent@origin",
    evidenceFixturePath: "fixtures/targets/demo-analysis-agent.json",
    // Reviewed content, pinned: a path is not a guarantee about bytes (F-07).
    evidenceDigest: "sha256:608033f8b8f07b999938308cb789c0eb7ddd3cab3a7ba07922d2f96ed5f0facf",
    description: "Demo Analysis Agent target bound to one UIA identity version.",
    wellknownHandle: "@demo/analysis-agent",
    attestation: "none" as const,
  }),
  Object.freeze({
    targetRef: "target:demo.analysis-agent-insufficient",
    participantId: "participant:demo.analysis-agent",
    identityVersionId: "idv:demo.analysis-agent@1",
    originVersionId: "idv:demo.analysis-agent@origin",
    evidenceFixturePath: "fixtures/targets/demo-analysis-agent-insufficient.json",
    // Reviewed content, pinned: a path is not a guarantee about bytes (F-07).
    evidenceDigest: "sha256:5af14645d3766e5a23296b3dac60d2abe58099d067ae550b17b64920008b5312",
    description: "Same target with assessment evidence removed (needs_review case).",
    wellknownHandle: "@demo/analysis-agent",
    attestation: "none" as const,
  }),
  Object.freeze({
    targetRef: "target:demo.analysis-agent-partial",
    participantId: "participant:demo.analysis-agent",
    identityVersionId: "idv:demo.analysis-agent@1",
    originVersionId: "idv:demo.analysis-agent@origin",
    evidenceFixturePath: "fixtures/targets/demo-analysis-agent-partial.json",
    // Reviewed content, pinned: a path is not a guarantee about bytes (F-07).
    evidenceDigest: "sha256:6dc256f4d6a7ebaac256c38c587bb50e9d5bac45ff9ebe4ced6907c65a73e2f7",
    description: "Same target with partially verified claims (needs_review, human-review-upgradable).",
    wellknownHandle: "@demo/analysis-agent",
    attestation: "none" as const,
  }),
  Object.freeze({
    targetRef: "target:demo.mismatched-agent",
    participantId: "participant:demo.other-agent",
    identityVersionId: "idv:demo.other-agent@1",
    originVersionId: "idv:demo.other-agent@origin",
    evidenceFixturePath: "fixtures/targets/demo-mismatched-agent.json",
    // Reviewed content, pinned: a path is not a guarantee about bytes (F-07).
    evidenceDigest: "sha256:24114bf855f223a244e36abde335bb3dfb6880ea81c33e4c97fe9ae892f0ac0a",
    description: "Presented identity does not match the local binding (rejected case).",
    attestation: "none" as const,
  }),
]);

/** The built-in registry as a `TargetRegistry` value, with its identity. */
export const BUILT_IN_TARGET_REGISTRY: TargetRegistry = Object.freeze({
  version: TARGET_REGISTRY_VERSION,
  targets: BUILT_IN_TARGETS,
  source: "built-in (src/targetRegistry.ts, reviewed demo fixtures)",
  digest: `${TARGET_DIGEST_PREFIX}${targetRegistryIdentity(TARGET_REGISTRY_VERSION, BUILT_IN_TARGETS)}`,
});

/** Resolves a ref against the built-in registry only. */
export function findBuiltInTarget(targetRef: string): RuntimeTargetEntry | null {
  const wanted = canonicalId(targetRef);
  return BUILT_IN_TARGETS.find((entry) => entry.targetRef === wanted) ?? null;
}

/**
 * Reads and validates a RUNTIME registry, and confines every evidence pointer
 * to the repository root.
 *
 * Confinement happens at load, not at evaluation: a target whose evidence path
 * escapes the root must make the registry unloadable, so the failure is visible
 * at start-up instead of as one odd decision later.
 *
 * Reads on purpose:
 * - registry file: ordinary read, it is the operator's own file;
 * - evidence pointers: `resolveInsideRoot` only — confinement is a property of
 *   the PATH, so the preflight resolves and checks it without reading content;
 * - evidence content: read exactly once, by the evaluator through
 *   `readFileInsideRoot`, which is where the TOCTOU-safe open matters. A second
 *   read here would be wasted work and, worse, a second snapshot.
 */
export function loadTargetRegistry(repoRoot: string, relativePath = TARGET_REGISTRY_PATH): TargetRegistry {
  const filePath = path.resolve(repoRoot, relativePath);
  let text: string;
  try {
    text = readFileSync(filePath, "utf8");
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    throw new TargetRegistryError(
      `Target registry at ${relativePath} ${code === "ENOENT" ? "not found" : `could not be read (${code ?? "unknown"})`}`,
      [relativePath],
    );
  }

  let document: unknown;
  try {
    document = JSON.parse(text);
  } catch (error) {
    throw new TargetRegistryError(`Target registry at ${relativePath} is not valid JSON`, [
      error instanceof Error ? error.message : String(error),
    ]);
  }

  const registry = parseTargetRegistry(document, relativePath);

  // Every pointer must stay inside the repository: absolute paths, traversal
  // and symlink escapes are refused before the registry is considered loaded.
  const escapeProblems: string[] = [];
  registry.targets.forEach((target, index) => {
    try {
      // Path confinement only: no content read. The evaluator reads the file
      // once, and that read is the one the digest pin and the proof both use.
      resolveInsideRoot(repoRoot, target.evidenceFixturePath);
    } catch (error) {
      if (error instanceof PathGuardError) {
        escapeProblems.push(`targets[${String(index)}].evidenceFixturePath: ${error.message}`);
        return;
      }
      throw error;
    }
  });
  if (escapeProblems.length > 0) {
    throw new TargetRegistryError(
      `Target registry evidence pointers escape the repository root (${String(escapeProblems.length)} problem(s)): ${escapeProblems[0] ?? ""}`,
      escapeProblems,
    );
  }

  return registry;
}

/** Evidence documents, already confined, parsed. Trust is NOT implied. */
export interface TargetEvidence {
  readonly binding: { readonly participantId: string; readonly identityVersionId: string };
  readonly originVersionId: string;
  readonly descriptors: readonly unknown[];
  readonly assessments: readonly unknown[];
}

/**
 * Reads one target's evidence through the confinement guard. The content is
 * returned as untrusted data: structure is validated by UIA later, and its
 * authenticity is not established at all in Phase 1.
 */
export function readTargetEvidence(repoRoot: string, entry: RuntimeTargetEntry): TargetEvidence {
  const text = readFileInsideRoot(repoRoot, entry.evidenceFixturePath);
  // F-07: when the entry pins its evidence content, the bytes that were just
  // read are the bytes that were reviewed. A path is not a guarantee about
  // contents; a digest is. Read and digest happen on the SAME string, so this
  // cannot disagree with what is parsed below.
  if (entry.evidenceDigest !== undefined) {
    const actual = evidenceDigestOf(text);
    if (actual !== entry.evidenceDigest) {
      throw new TargetRegistryError(`Evidence for ${entry.targetRef} does not match the reviewed content`, [
        `pinned ${entry.evidenceDigest}, found ${actual} in ${entry.evidenceFixturePath}: the document is not the evidence this entry claims to use`,
      ]);
    }
  }
  let document: unknown;
  try {
    document = JSON.parse(text);
  } catch (error) {
    throw new TargetRegistryError(`Evidence for ${entry.targetRef} is not valid JSON`, [
      error instanceof Error ? error.message : String(error),
    ]);
  }
  const record = document as Partial<TargetEvidence> | null;
  if (
    record === null ||
    typeof record !== "object" ||
    typeof record.binding?.participantId !== "string" ||
    typeof record.binding.identityVersionId !== "string" ||
    typeof record.originVersionId !== "string" ||
    !Array.isArray(record.descriptors) ||
    !Array.isArray(record.assessments)
  ) {
    throw new TargetRegistryError(`Evidence for ${entry.targetRef} is not an evidence document`, [
      entry.evidenceFixturePath,
    ]);
  }
  return {
    binding: record.binding,
    originVersionId: record.originVersionId,
    descriptors: record.descriptors,
    assessments: record.assessments,
  };
}
