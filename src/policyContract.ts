// Policy-as-contract (Issue #26): the gateway checks its own policy.
//
// The claim of this project is "verify the input before you decide". Until this
// module existed, that stopped at the rulebook: `src/policy.ts` judged every
// delegation and nothing judged it.
//
// Two halves, each honest about what it can see:
//
//   CB build (fixtures/policies/demo-strict)  -> the declared document is
//       well-formed and internally coherent. The profile validator can only see
//       the document; it has no channel to code constants, and inventing one
//       would let the declaration agree with itself.
//
//   this module                              -> the declared document describes
//       the policy that is ACTUALLY enforced. Here both are visible, so the
//       comparison is real rather than decorative.
//
// What this is NOT: a second implementation of the decision. The decision stays
// in `src/policy.ts`; this only compares a declaration against it. Re-deriving
// the algorithm here would create two copies and no guarantee they agree, which
// is the trap the issue's own warning describes.

import { readFileSync } from "node:fs";
import path from "node:path";
import YAML from "yaml";
import type { z } from "zod";
import { canonicalizeToString } from "./canonical.js";
import { collectDefinitions, jsonSchemaToZod } from "./jsonSchema.js";

/** The declared policy document the gateway ships and checks. */
export const POLICY_FIXTURE = "fixtures/policies/demo-strict";
export const POLICY_DOCUMENT = "policy.yml";

/** One declared policy, as parsed from `policy.yml`. */
export interface DeclaredPolicy {
  readonly profile: string;
  readonly revision: string;
  readonly requiredRules: readonly string[];
  readonly statusVocabulary: readonly string[];
  readonly dominance: {
    readonly violated: string;
    readonly unestablishable: readonly string[];
    readonly satisfied: string;
  };
  readonly optionalEvidence: readonly string[];
  readonly ceiling: { readonly allowed: boolean; readonly mayRaise: boolean; readonly mayReject: boolean };
}

/** What the code actually enforces, as reported by the caller. */
export interface EnforcedPolicy {
  readonly profile: string;
  readonly revision: string;
  readonly requiredRules: readonly string[];
  readonly statusVocabulary: readonly string[];
  readonly dominance: {
    readonly violated: string;
    readonly unestablishable: readonly string[];
    readonly satisfied: string;
  };
  readonly optionalEvidence: readonly string[];
  /**
   * Whether the enforced policy permits a verdict ceiling at all.
   *
   * `src/policy.ts` applies a ceiling whenever one is passed (`VerdictCeiling`
   * exists and the pipeline uses it), and it never raises a verdict or rejects.
   * A declaration saying `allowed: false` describes a policy the gateway does
   * not implement, so it must be a mismatch — reading the field without
   * comparing it was an audit finding.
   */
  readonly ceiling: {
    readonly allowed: boolean;
    readonly mayRaise: boolean;
    readonly mayReject: boolean;
  };
}

export type PolicyContractOutcome =
  /** The declaration matches the enforcement. */
  | { readonly kind: "verified"; readonly digest: string; readonly revision: string }
  /** The declaration is readable but disagrees with the code. */
  | {
      readonly kind: "mismatched";
      readonly digest: string;
      readonly revision: string;
      readonly differences: readonly string[];
    }
  /** The declaration could not be read or understood at all. */
  | { readonly kind: "unreadable"; readonly reason: string };

/**
 * The policy document's grammar, in ONE place.
 *
 * Three audits found the same defect three times: unknown keys ignored at the top
 * level, then ignored inside `ceiling`/`dominance`, then ignored again when a
 * line did not match a per-branch regex. The cause was a hand-written parser whose
 * grammar lived in scattered `continue` branches — every branch could forget.
 *
 * This version makes that impossible by construction: a line inside a policy entry
 * is classified EXACTLY ONCE, and anything that matches no rule becomes a
 * problem. There is no branch that skips silently, so there is no branch that can
 * forget.
 *
 * The document is a fixed, tiny shape owned by this repository. It is not general
 * YAML on purpose: a general parser would accept constructs whose meaning nobody
 * reviewed, and the point here is that the file can only say what it is allowed
 * to say.
 */
/**
 * The document's grammar, owned by the SCHEMA — not by this file.
 *
 * Issue #63: this module used to carry a hand-written YAML subset parser. Four
 * audit rounds on #61 found six defects in it, every one a disagreement with the
 * Contract Builder schema about what a valid document is. They were patched one
 * by one, which is the wrong remedy for a class: the checks worked by vigilance,
 * and vigilance is what failed four times.
 *
 * The pinned Contract Builder already parses this file with `yaml` 2.x and
 * validates it against `policy.schema.json`. The gateway now does the same thing
 * with the same two tools, so a disagreement is not something to catch — it is
 * something that cannot happen.
 */

/** Where the gateway finds the schema: the CB profile's own file, not a copy. */
export const POLICY_SCHEMA_PATH = "fixtures/policies/demo-strict/profile/schemas/policy.schema.json";
export const POLICY_DOCUMENT_SCHEMA_PATH =
  "fixtures/policies/demo-strict/profile/schemas/policy-document.schema.json";

export interface PolicyDocumentSource {
  /** Raw bytes of the policy document. */
  readonly document: string;
  /** Raw text of the schema documents (`policy-document`, `policy-profile`). */
  readonly schemas: readonly string[];
}

/** Raised when the document or the schema cannot be used at all. */
export class PolicyDocumentError extends Error {
  constructor(
    message: string,
    public readonly problems: readonly string[] = [],
  ) {
    super(message);
    this.name = "PolicyDocumentError";
  }
}

/**
 * Parses YAML with the same library Contract Builder uses.
 *
 * Aliases are refused (`maxAliasCount: 0`): they let a small document expand into
 * a huge one, and this file has no legitimate use for them. A multi-document
 * stream is refused too — "which document is the policy?" must have one answer.
 */
function parseYamlDocument(text: string, label: string): unknown {
  let parsed: unknown;
  try {
    // `uniqueKeys: true` refuses a document that defines the same key twice —
    // YAML would silently keep the last one, and "which value did the author
    // mean?" must not have two answers.
    const docs = YAML.parseAllDocuments(text, { uniqueKeys: true });
    if (docs.length !== 1) {
      throw new PolicyDocumentError(`${label} must contain exactly one YAML document, found ${docs.length}`);
    }
    const only = docs[0];
    if (only === undefined) throw new PolicyDocumentError(`${label} is empty`);
    if (only.errors.length > 0) {
      throw new PolicyDocumentError(
        `${label} is not valid YAML: ${only.errors.map((error) => error.message).join("; ")}`,
      );
    }
    // Aliases are refused while converting to JS: they let a small document
    // expand into a huge one, and this file has no legitimate use for them.
    parsed = only.toJS({ maxAliasCount: 0 });
  } catch (error) {
    if (error instanceof PolicyDocumentError) throw error;
    throw new PolicyDocumentError(
      `${label} is not valid YAML: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  return parsed;
}

/** Compiles the schema files the repository ships into one zod schema. */
export function compilePolicySchema(schemas: readonly string[]): z.ZodTypeAny {
  const nodes: Record<string, unknown>[] = [];
  for (const text of schemas) {
    const parsed = parseYamlDocument(text, "policy schema");
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new PolicyDocumentError("a policy schema document must be a mapping");
    }
    nodes.push(parsed as Record<string, unknown>);
  }
  // `$ref` resolves across every schema file: the profile schema is referenced by
  // the document schema, which is how CB wires them together.
  const defs = new Map<string, Record<string, unknown>>();
  for (const node of nodes) for (const [id, def] of collectDefinitions(node)) defs.set(id, def);
  const root = nodes.find((node) => node.$id === "policy:document") ?? nodes[0];
  if (root === undefined) throw new PolicyDocumentError("no policy schema was supplied");
  try {
    return jsonSchemaToZod(root, defs);
  } catch (error) {
    throw new PolicyDocumentError(
      `the policy schema cannot be compiled: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
}

/**
 * Reads one declared profile out of a validated policy document.
 *
 * The document is `{ policies: [...] }`; the profile is selected by id. A
 * missing id is an error rather than a fallback to the first entry — checking the
 * wrong profile would verify the wrong policy.
 */
export function declaredPolicyFrom(value: unknown, profile?: string): DeclaredPolicy {
  const root = value as { policies?: unknown } | null;
  const policies = Array.isArray(root?.policies) ? (root.policies as Record<string, unknown>[]) : [];
  if (policies.length === 0) {
    throw new PolicyDocumentError("the policy document declares no profile");
  }

  const ids = policies.map((entry) => entry.profile);
  const duplicated = ids.filter((id, index) => typeof id === "string" && ids.indexOf(id) !== index);
  if (duplicated.length > 0) {
    throw new PolicyDocumentError(
      `the policy document declares the same profile more than once: ${[...new Set(duplicated)].join(", ")}`,
    );
  }

  const chosen = profile === undefined ? policies[0] : policies.find((entry) => entry.profile === profile);
  if (chosen === undefined) {
    throw new PolicyDocumentError(
      `the policy document does not declare profile "${profile}" (declares: ${ids.join(", ")})`,
    );
  }

  const dominance = chosen.dominance as Record<string, unknown>;
  const ceiling = chosen.ceiling as Record<string, unknown>;
  const list = (key: string): readonly string[] => {
    const value = chosen[key];
    return Array.isArray(value) ? (value as string[]) : [];
  };

  // The audit round-1 fence, still needed: an identifier must not be able to read
  // as two when a separator is used to join it. The schema constrains length and
  // uniqueness; it cannot know that `contract,identity,provenance` is a trick.
  const PLAIN_IDENTIFIER = /^[A-Za-z0-9_.:-]+$/;
  const problems: string[] = [];
  for (const [field, values] of [
    ["required_rules", list("required_rules")],
    ["status_vocabulary", list("status_vocabulary")],
    ["optional_evidence", list("optional_evidence")],
    ["dominance.unestablishable", dominance.unestablishable as string[]],
  ] as const) {
    const bad = values.filter((value) => !PLAIN_IDENTIFIER.test(value));
    if (bad.length > 0) {
      problems.push(
        `${field} contains values that are not plain identifiers: ${bad.map((v) => JSON.stringify(v)).join(", ")}`,
      );
    }
  }
  if (problems.length > 0) {
    throw new PolicyDocumentError(
      `the policy document is not understandable: ${problems.join("; ")}`,
      problems,
    );
  }

  return {
    profile: chosen.profile as string,
    revision: chosen.revision as string,
    requiredRules: list("required_rules"),
    statusVocabulary: list("status_vocabulary"),
    dominance: {
      violated: dominance.violated as string,
      unestablishable: dominance.unestablishable as readonly string[],
      satisfied: dominance.satisfied as string,
    },
    optionalEvidence: list("optional_evidence"),
    ceiling: {
      allowed: ceiling.allowed as boolean,
      mayRaise: ceiling.may_raise as boolean,
      mayReject: ceiling.may_reject as boolean,
    },
  };
}

/**
 * Parses and validates a policy document against the repository's schema.
 *
 * @param source the document text and the schema files.
 * @param profile the profile to read; defaults to the first declared one.
 */
export function parseDeclaredPolicySource(source: PolicyDocumentSource, profile?: string): DeclaredPolicy {
  const schema = compilePolicySchema(source.schemas);
  const document = parseYamlDocument(source.document, "policy document");

  const result = schema.safeParse(document);
  if (!result.success) {
    const problems = result.error.issues.map((issue) => {
      const at = issue.path.length === 0 ? "(document)" : issue.path.join(".");
      return `${at}: ${issue.message}`;
    });
    // The problems go into `message` as well as `problems`: a caller printing the
    // error must see WHICH field is wrong, or the failure is useless to whoever
    // has to fix the document.
    throw new PolicyDocumentError(
      `the policy document does not satisfy its schema: ${problems.join("; ")}`,
      problems,
    );
  }
  return declaredPolicyFrom(result.data, profile);
}

/** Canonical digest of a declaration: what changes when the policy text changes. */
export function declaredPolicyDigest(declared: DeclaredPolicy): string {
  return `sha256:${new Bun.CryptoHasher("sha256")
    .update(
      canonicalizeToString({
        profile: declared.profile,
        revision: declared.revision,
        requiredRules: [...declared.requiredRules],
        statusVocabulary: [...declared.statusVocabulary],
        dominance: {
          violated: declared.dominance.violated,
          unestablishable: [...declared.dominance.unestablishable],
          satisfied: declared.dominance.satisfied,
        },
        optionalEvidence: [...declared.optionalEvidence],
        ceiling: {
          allowed: declared.ceiling.allowed,
          mayRaise: declared.ceiling.mayRaise,
          mayReject: declared.ceiling.mayReject,
        },
      }),
    )
    .digest("hex")}`;
}

/**
 * Compares two string SETS element by element.
 *
 * Deliberately not `sorted(a).join(",") !== sorted(b).join(",")`: a joined string
 * loses element boundaries, so `["a,b"]` and `["a", "b"]` compare equal. The
 * schema allows any non-empty string in these lists, so that is reachable — an
 * audit reproduced it: one rule named `contract,identity,provenance` was accepted
 * as describing three real rules.
 */
function sameSet(left: readonly string[], right: readonly string[]): boolean {
  // NOT deduplicated. A `Set` would collapse a repeated element before
  // comparing, which is how a list the schema rejects could compare equal to a
  // valid one. Duplicates are refused at parse time instead (see `rejectDuplicates`),
  // so by the time this runs the arrays are already sets; keeping them as arrays
  // means a future caller cannot reintroduce the normalisation by accident.
  const a = [...left].sort();
  const b = [...right].sort();
  if (a.length !== b.length) return false;
  return a.every((value, index) => value === b[index]);
}

/** Renders a set for a diagnostic; brackets keep the boundaries visible. */
const showSet = (values: readonly string[]): string => `[${[...values].sort().join(", ")}]`;

/** Compares a declaration against the enforcement, field by field. */
export function compareDeclaredToEnforced(declared: DeclaredPolicy, enforced: EnforcedPolicy): string[] {
  const differences: string[] = [];
  if (declared.profile !== enforced.profile) {
    differences.push(`profile: declared "${declared.profile}", enforced "${enforced.profile}"`);
  }
  if (declared.revision !== enforced.revision) {
    differences.push(`revision: declared "${declared.revision}", enforced "${enforced.revision}"`);
  }
  if (!sameSet(declared.requiredRules, enforced.requiredRules)) {
    differences.push(
      `required_rules: declared ${showSet(declared.requiredRules)}, enforced ${showSet(enforced.requiredRules)}`,
    );
  }
  if (!sameSet(declared.statusVocabulary, enforced.statusVocabulary)) {
    differences.push(
      `status_vocabulary: declared ${showSet(declared.statusVocabulary)}, enforced ${showSet(enforced.statusVocabulary)}`,
    );
  }
  if (declared.dominance.violated !== enforced.dominance.violated) {
    differences.push(
      `dominance.violated: declared "${declared.dominance.violated}", enforced "${enforced.dominance.violated}"`,
    );
  }
  if (declared.dominance.satisfied !== enforced.dominance.satisfied) {
    differences.push(
      `dominance.satisfied: declared "${declared.dominance.satisfied}", enforced "${enforced.dominance.satisfied}"`,
    );
  }
  if (!sameSet(declared.dominance.unestablishable, enforced.dominance.unestablishable)) {
    differences.push(
      `dominance.unestablishable: declared ${showSet(declared.dominance.unestablishable)}, enforced ${showSet(enforced.dominance.unestablishable)}`,
    );
  }
  if (!sameSet(declared.optionalEvidence, enforced.optionalEvidence)) {
    differences.push(
      `optional_evidence: declared ${showSet(declared.optionalEvidence)}, enforced ${showSet(enforced.optionalEvidence)}`,
    );
  }
  // A ceiling that could raise a verdict or reject is not a policy the gateway
  // implements at all, whatever the code currently does.
  if (declared.ceiling.mayRaise || declared.ceiling.mayReject) {
    differences.push("ceiling: declared as able to raise a verdict or reject; a ceiling may only lower");
  }
  // `allowed` also has to agree with the enforcement, not merely be readable:
  // a declaration that forbids ceilings while the gateway applies them describes
  // a different policy.
  if (declared.ceiling.allowed !== enforced.ceiling.allowed) {
    differences.push(
      `ceiling.allowed: declared ${String(declared.ceiling.allowed)}, enforced ${String(enforced.ceiling.allowed)}`,
    );
  }
  return differences;
}

/**
 * Reads and cross-checks the gateway's declared policy.
 *
 * Never throws: an unreadable or disagreeing declaration is a reported outcome,
 * because the caller has to turn it into an `error` check and a capped verdict,
 * not a crash.
 */
/**
 * Reads the document and its schema from the repository.
 *
 * The schema is read from the CB PROFILE's directory rather than embedded here:
 * the gateway must consume the file the build validates against, or the two can
 * drift apart without anyone noticing.
 */
export function loadPolicySource(
  repoRoot: string,
  read?: (relative: string) => string,
): PolicyDocumentSource {
  const readFile = read ?? ((relative: string) => readFileSync(path.join(repoRoot, relative), "utf8"));
  return {
    document: readFile(path.posix.join(POLICY_FIXTURE, POLICY_DOCUMENT)),
    schemas: [readFile(POLICY_DOCUMENT_SCHEMA_PATH), readFile(POLICY_SCHEMA_PATH)],
  };
}

export function checkPolicyContract(
  repoRoot: string,
  enforced: EnforcedPolicy,
  /**
   * Test seam: how the document text is obtained. Production reads the pinned
   * file; a test supplies a broken read to prove the fail-closed path without
   * depending on file permissions.
   */
  options: {
    /** Reads a repository-relative file; a test supplies a broken one. */
    readonly read?: (relative: string) => string;
    /** Supplies the whole source; takes precedence over `read`. */
    readonly source?: () => PolicyDocumentSource;
  } = {},
): PolicyContractOutcome {
  let declared: DeclaredPolicy;
  try {
    const source = options.source?.() ?? loadPolicySource(repoRoot, options.read);
    // Look up the profile being evaluated, not simply the first in the file:
    // the document declares several, and checking the wrong one would verify
    // the wrong policy.
    declared = parseDeclaredPolicySource(source, enforced.profile);
  } catch (error) {
    return {
      kind: "unreadable",
      reason: error instanceof Error ? error.message : String(error),
    };
  }

  const digest = declaredPolicyDigest(declared);
  const differences = compareDeclaredToEnforced(declared, enforced);
  if (differences.length > 0) {
    return { kind: "mismatched", digest, revision: declared.revision, differences };
  }
  return { kind: "verified", digest, revision: declared.revision };
}
