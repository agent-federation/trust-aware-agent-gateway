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
import { canonicalizeToString } from "./canonical.js";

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
 * Parses the gateway's own YAML policy document.
 *
 * Deliberately minimal: the document has a fixed, tiny shape that this project
 * owns and checks, and a general-purpose YAML dependency for one hand-written
 * file would add a parser to the trust boundary for no benefit. The CB build is
 * what validates it properly; this reads the fields the cross-check needs.
 *
 * Anything it does not understand is an error, never a default: a parser that
 * silently skipped a field would let a declaration pass by being unreadable.
 */
export function parseDeclaredPolicy(text: string, profile?: string): DeclaredPolicy {
  const lines = text.split("\n");
  const problems: string[] = [];

  // Locate the single policy entity under `policies:`.
  const start = lines.findIndex((line) => /^policies:\s*$/.test(line));
  if (start === -1) throw new Error("policy document has no `policies:` list");

  // A document may declare several profiles (demo.strict and its
  // local-acceptance variant share one decision rule). Find the requested one;
  // the FIRST entry is only a fallback when no profile was named.
  const entryStarts: number[] = [];
  let listIndent: number | null = null;
  for (let index = start + 1; index < lines.length; index += 1) {
    const line = lines[index];
    if (line === undefined || line.trim() === "" || line.trimStart().startsWith("#")) continue;
    const indent = line.length - line.trimStart().length;
    // A top-level key ends the list.
    if (indent === 0) break;
    // The first list item fixes the depth of an ENTRY. Deeper items are nested
    // lists inside an entry (`- contract`), not entries — collecting those was
    // what made a two-profile document look like one.
    if (/^-\s/.test(line.trim())) {
      if (listIndent === null) listIndent = indent;
      if (indent === listIndent) entryStarts.push(index);
    }
  }
  if (entryStarts.length === 0) throw new Error("`policies:` declares no entry");
  const profileOf = (lineIndex: number): string | null => {
    for (let index = lineIndex; index < lines.length; index += 1) {
      const line = lines[index];
      if (line === undefined) break;
      const match = /^\s*-?\s*profile:\s*(\S+)\s*$/.exec(line);
      if (match !== null) return match[1] ?? null;
      // Stop at the next entry.
      if (index > lineIndex && /^\s*-\s/.test(line)) break;
    }
    return null;
  };
  // A profile ID must identify ONE declaration. Two entries under one id means
  // the document answers "what is this policy?" twice, and any reader that picks
  // one of them is guessing.
  const declaredIds = entryStarts.map((lineIndex) => profileOf(lineIndex));
  const duplicated = declaredIds.filter((id, index) => id !== null && declaredIds.indexOf(id) !== index);
  if (duplicated.length > 0) {
    throw new Error(
      `the policy document declares the same profile more than once: ${[...new Set(duplicated)].join(", ")}`,
    );
  }

  const chosen =
    profile === undefined
      ? entryStarts[0]
      : entryStarts.find((lineIndex) => profileOf(lineIndex) === profile);
  if (chosen === undefined) {
    const available = entryStarts
      .map((lineIndex) => profileOf(lineIndex))
      .filter(Boolean)
      .join(", ");
    throw new Error(`the policy document does not declare profile "${profile}" (declares: ${available})`);
  }
  const firstEntry = chosen;
  const firstEntryLine = firstEntry === -1 ? undefined : lines[firstEntry];
  if (firstEntryLine === undefined) throw new Error("`policies:` declares no entry");

  const entryIndent = firstEntryLine.length - firstEntryLine.trimStart().length;
  const fieldIndent = entryIndent + 2;

  // Strictness bookkeeping (audit: the parser claimed fail-closed behaviour it
  // did not implement). Unknown keys, repeated keys and unexpected nesting are
  // COLLECTED and rejected together, so a typo cannot be silently dropped.
  const KNOWN_SCALARS = new Set(["profile", "revision"]);
  const KNOWN_LISTS = new Set(["required_rules", "status_vocabulary", "optional_evidence"]);
  const KNOWN_BLOCKS = new Set(["dominance", "ceiling"]);
  const CEILING_KEYS = new Set(["allowed", "may_raise", "may_reject"]);
  const seenCeilingKeys = new Set<string>();
  const DOMINANCE_SCALARS = new Set(["violated", "satisfied"]);
  const seenDominanceKeys = new Set<string>();
  const seenKeys = new Set<string>();
  const structuralProblems: string[] = [];

  const scalars = new Map<string, string>();
  const lists = new Map<string, string[]>();
  let currentList: string | null = null;
  let dominanceViolated: string | null = null;
  let dominanceSatisfied: string | null = null;
  const dominanceUnestablishable: string[] = [];
  let inDominance = false;
  let inDominanceUnestablishable = false;
  let ceilingAllowed: boolean | null = null;
  let ceilingMayRaise: boolean | null = null;
  let ceilingMayReject: boolean | null = null;
  let inCeiling = false;

  for (let index = firstEntry; index < lines.length; index += 1) {
    const line = lines[index];
    if (line === undefined || line.trim() === "" || line.trimStart().startsWith("#")) continue;
    const indent = line.length - line.trimStart().length;
    const trimmed = line.trim();
    // Another policy entry begins here: this one has ended. The test is on the
    // INDENT alone — a nested list item (`- contract`) sits deeper than the
    // entry marker, while a sibling entry sits at exactly `entryIndent`. Using
    // `<=` would also stop on the first list item of the current entry.
    if (index !== firstEntry && indent === entryIndent && /^-\s/.test(trimmed)) break;
    // A new top-level key outside the list ends the whole document section.
    if (indent === 0 && !/^policies:/.test(trimmed)) break;

    // A deeper line belongs to the block we are inside.
    //
    // AUDIT ROUND 2: this branch used to swallow anything syntactically
    // key-looking and `continue`, so `may_rejct: true` — a typo — vanished, and
    // so did `may_raise: 'false'`, which silently became `false` because any
    // non-"true" string was coerced. Both produced `verified` for a document
    // that said something else. A nested block is now held to the same standard
    // as the top level: known keys only, no repeats, real booleans only.
    if (inCeiling && indent > fieldIndent) {
      const match = /^([A-Za-z_][A-Za-z0-9_]*):\s*(.*)$/.exec(trimmed);
      if (match === null) {
        structuralProblems.push(`ceiling contains an unreadable line: ${JSON.stringify(trimmed)}`);
        continue;
      }
      const [, key = "", rawValue = ""] = match;
      const value = rawValue.trim();
      if (!CEILING_KEYS.has(key)) {
        structuralProblems.push(
          `unknown field "ceiling.${key}" (a misspelt or invented field would otherwise be ignored)`,
        );
        continue;
      }
      if (seenCeilingKeys.has(key)) {
        structuralProblems.push(`"ceiling.${key}" is declared more than once`);
        continue;
      }
      seenCeilingKeys.add(key);
      // Strict booleans: YAML would accept `yes`/`'false'`; a policy document
      // must say exactly `true` or `false`, because a coerced value is a value
      // nobody wrote.
      if (value !== "true" && value !== "false") {
        structuralProblems.push(
          `"ceiling.${key}" must be exactly true or false, got ${JSON.stringify(value)}`,
        );
        continue;
      }
      const parsed = value === "true";
      if (key === "allowed") ceilingAllowed = parsed;
      if (key === "may_raise") ceilingMayRaise = parsed;
      if (key === "may_reject") ceilingMayReject = parsed;
      continue;
    }
    if (inDominanceUnestablishable && indent > fieldIndent + 2 && trimmed.startsWith("- ")) {
      dominanceUnestablishable.push(trimmed.slice(2).trim());
      continue;
    }
    if (inDominance && indent > fieldIndent) {
      const match = /^([A-Za-z_][A-Za-z0-9_]*):\s*(.*)$/.exec(trimmed);
      if (match === null) {
        structuralProblems.push(`dominance contains an unreadable line: ${JSON.stringify(trimmed)}`);
        continue;
      }
      const [, key = "", rawValue = ""] = match;
      const value = rawValue.trim();
      if (key === "unestablishable") {
        if (value !== "") {
          structuralProblems.push('"dominance.unestablishable" must be a list, not a scalar');
          continue;
        }
        if (seenDominanceKeys.has(key)) {
          structuralProblems.push('"dominance.unestablishable" is declared more than once');
          continue;
        }
        seenDominanceKeys.add(key);
        inDominanceUnestablishable = true;
        continue;
      }
      if (!DOMINANCE_SCALARS.has(key)) {
        structuralProblems.push(
          `unknown field "dominance.${key}" (a misspelt or invented field would otherwise be ignored)`,
        );
        continue;
      }
      if (seenDominanceKeys.has(key)) {
        structuralProblems.push(`"dominance.${key}" is declared more than once`);
        continue;
      }
      seenDominanceKeys.add(key);
      if (value === "") {
        structuralProblems.push(`"dominance.${key}" must have a value`);
        continue;
      }
      if (key === "violated") dominanceViolated = value;
      if (key === "satisfied") dominanceSatisfied = value;
      continue;
    }
    if (currentList !== null && indent > fieldIndent && trimmed.startsWith("- ")) {
      lists.get(currentList)?.push(trimmed.slice(2).trim());
      continue;
    }

    // A new top-level field ends whatever block we were in.
    currentList = null;
    inDominance = false;
    inDominanceUnestablishable = false;
    inCeiling = false;

    const entryMatch = /^-\s+([a-z_]+):\s*(.*)$/.exec(trimmed);
    const fieldMatch = /^([a-z_]+):\s*(.*)$/.exec(trimmed);
    const match = entryMatch ?? fieldMatch;
    if (match === null) {
      if (indent <= entryIndent) break; // end of the policy entry
      continue;
    }
    const [, key = "", rawValue = ""] = match;
    const value = rawValue.trim();
    if (seenKeys.has(key)) {
      structuralProblems.push(
        `"${key}" is declared more than once; a repeated key makes the document ambiguous`,
      );
    }
    seenKeys.add(key);
    if (!KNOWN_SCALARS.has(key) && !KNOWN_LISTS.has(key) && !KNOWN_BLOCKS.has(key)) {
      structuralProblems.push(
        `unknown field "${key}" (a misspelt or invented field would otherwise be ignored)`,
      );
    }
    if (value === "") {
      // A block: it is either a list or a nested object.
      if (key === "dominance") {
        inDominance = true;
      } else if (key === "ceiling") {
        inCeiling = true;
      } else {
        currentList = key;
        lists.set(key, []);
      }
      continue;
    }
    scalars.set(key, value);
  }

  const required = (key: string): string => {
    const value = scalars.get(key);
    if (value === undefined || value === "") problems.push(`missing "${key}"`);
    return value ?? "";
  };
  const requiredList = (key: string): string[] => {
    const value = lists.get(key);
    if (value === undefined || value.length === 0) problems.push(`missing or empty "${key}"`);
    return value ?? [];
  };

  const declaredProfile = required("profile");
  const revision = required("revision");
  const requiredRules = requiredList("required_rules");
  const statusVocabulary = requiredList("status_vocabulary");
  const optionalEvidence = lists.get("optional_evidence") ?? [];
  if (dominanceViolated === null) problems.push('missing "dominance.violated"');
  if (dominanceSatisfied === null) problems.push('missing "dominance.satisfied"');
  if (dominanceUnestablishable.length === 0) problems.push('missing or empty "dominance.unestablishable"');
  if (ceilingAllowed === null) problems.push('missing "ceiling.allowed"');
  if (ceilingMayRaise === null) problems.push('missing "ceiling.may_raise"');
  if (ceilingMayReject === null) problems.push('missing "ceiling.may_reject"');

  problems.push(...structuralProblems);

  // A value carrying a comma (or other separator) is what makes an array
  // comparison collapsible; refusing it here is the second fence.
  if (lists.get("required_rules") !== undefined)
    assertPlainIdentifiers(lists.get("required_rules") ?? [], "required_rules");
  if (lists.get("status_vocabulary") !== undefined) {
    assertPlainIdentifiers(lists.get("status_vocabulary") ?? [], "status_vocabulary");
  }
  if (lists.get("optional_evidence") !== undefined) {
    assertPlainIdentifiers(lists.get("optional_evidence") ?? [], "optional_evidence");
  }

  if (problems.length > 0) {
    throw new Error(`policy document is not understandable: ${problems.join("; ")}`);
  }

  return {
    profile: declaredProfile,
    revision,
    requiredRules,
    statusVocabulary,
    dominance: {
      violated: dominanceViolated as string,
      unestablishable: dominanceUnestablishable,
      satisfied: dominanceSatisfied as string,
    },
    optionalEvidence,
    ceiling: {
      allowed: ceilingAllowed as boolean,
      mayRaise: ceilingMayRaise as boolean,
      mayReject: ceilingMayReject as boolean,
    },
  };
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
  const a = [...new Set(left)].sort();
  const b = [...new Set(right)].sort();
  if (a.length !== b.length) return false;
  return a.every((value, index) => value === b[index]);
}

/** Renders a set for a diagnostic; brackets keep the boundaries visible. */
const showSet = (values: readonly string[]): string => `[${[...values].sort().join(", ")}]`;

/**
 * Rejects a value that cannot be part of a declared identifier.
 *
 * A comma inside a rule name is the audit's collision vector; whitespace and
 * brackets are the same class of problem (an identifier that reads as two).
 */
function assertPlainIdentifiers(values: readonly string[], field: string): void {
  const bad = values.filter((value) => !/^[A-Za-z0-9_.:-]+$/.test(value));
  if (bad.length > 0) {
    throw new Error(
      `${field} contains values that are not plain identifiers: ${bad.map((v) => JSON.stringify(v)).join(", ")}`,
    );
  }
}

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
export function checkPolicyContract(
  repoRoot: string,
  enforced: EnforcedPolicy,
  /**
   * Test seam: how the document text is obtained. Production reads the pinned
   * file; a test supplies a broken read to prove the fail-closed path without
   * depending on file permissions.
   */
  options: { readonly read?: () => string } = {},
): PolicyContractOutcome {
  let declared: DeclaredPolicy;
  try {
    const text =
      options.read?.() ?? readFileSync(path.join(repoRoot, POLICY_FIXTURE, POLICY_DOCUMENT), "utf8");
    // Look up the profile being evaluated, not simply the first in the file:
    // the document declares several, and checking the wrong one would verify
    // the wrong policy.
    declared = parseDeclaredPolicy(text, enforced.profile);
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
