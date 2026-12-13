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
type LineKind =
  /** blank or `#` comment */
  | { readonly kind: "noise" }
  /** ends the current policy entry: a sibling entry or a new top-level key */
  | { readonly kind: "boundary" }
  /**
   * `key: value`. `quoted` records whether the raw value had surrounding quotes:
   * YAML would read `'false'` as the STRING "false", which is not a boolean, so
   * the ceiling check needs to know the difference between it and `false`.
   */
  | { readonly kind: "scalar"; readonly key: string; readonly value: string; readonly quoted?: boolean }
  /** `key:` opening a nested block */
  | { readonly kind: "block"; readonly key: string }
  /** `- item` inside a list */
  | { readonly kind: "item"; readonly value: string }
  /** nothing the grammar allows */
  | { readonly kind: "unrecognised"; readonly why: string };

const KEY = "[A-Za-z_][A-Za-z0-9_-]*";

function classifyLine(line: string, context: { readonly entryIndent: number | null }): LineKind {
  if (line.trim() === "") return { kind: "noise" };
  const trimmed = line.trim();
  if (trimmed.startsWith("#")) return { kind: "noise" };
  const indent = line.length - line.trimStart().length;

  if (indent === 0 && !/^policies:/.test(trimmed)) return { kind: "boundary" };
  if (context.entryIndent !== null && indent === context.entryIndent && /^-\s/.test(trimmed)) {
    // A sibling entry inside the list is a boundary only for the entry being read.
    return { kind: "boundary" };
  }

  // Order matters: `- profile: demo.strict` starts an ENTRY and carries a value,
  // while `- contract` is a plain list item. Trying the pair first keeps the two
  // apart; trying the item first made every entry look like an anonymous item.
  const entryPair = new RegExp(`^-\\s*(${KEY}):\\s*(.*)$`).exec(trimmed);
  if (entryPair !== null) {
    const [, key = "", rawValue = ""] = entryPair;
    const value = rawValue.trim();
    return { kind: "scalar", key, value: unquote(value), quoted: unquote(value) !== value };
  }

  const item = /^-\s+(.*)$/.exec(trimmed);
  if (item !== null) return { kind: "item", value: (item[1] ?? "").trim() };

  const pair = new RegExp(`^(-?)\\s*(${KEY}):\\s*(.*)$`).exec(trimmed);
  if (pair === null) {
    // The audit's case: a line that is neither a pair, nor a list item, nor a
    // comment. Previously each branch `continue`d; now it is a problem.
    return {
      kind: "unrecognised",
      why: `line is not a "key: value" pair, a list item, a comment or an entry boundary: ${JSON.stringify(trimmed)}`,
    };
  }
  const [, dash = "", key = "", rawValue = ""] = pair;
  if (dash === "-") {
    // `- key: value` starts an entry; the caller decides whether that is legal.
    return { kind: "scalar", key, value: rawValue.trim() };
  }
  const value = rawValue.trim();
  if (value === "") return { kind: "block", key };
  const unquoted = unquote(value);
  return { kind: "scalar", key, value: unquoted, quoted: unquoted !== value };
}

/**
 * Removes a surrounding pair of quotes, as YAML would.
 *
 * Without this the runtime reader and the CB schema disagree about the SAME
 * bytes: `violated: ""` is an empty string to the schema (`minLength: 1`, so
 * invalid) and the two-character literal `""` to a reader that does not unquote.
 * Two validators disagreeing about what a document says is the failure this whole
 * module exists to prevent, so quoting is normalised here — and a value that is
 * ONLY quotes becomes empty, which the required-value checks then refuse.
 */
function unquote(value: string): string {
  if (value.length >= 2) {
    const first = value[0];
    const last = value[value.length - 1];
    if ((first === '"' && last === '"') || (first === "'" && last === "'")) {
      return value.slice(1, -1);
    }
  }
  return value;
}

/** Known keys, by location. Anything else is a problem wherever it appears. */
const ENTRY_SCALARS = new Set(["profile", "revision"]);
const ENTRY_LISTS = new Set(["required_rules", "status_vocabulary", "optional_evidence"]);
const ENTRY_BLOCKS = new Set(["dominance", "ceiling"]);
const CEILING_KEYS = new Set(["allowed", "may_raise", "may_reject"]);
const DOMINANCE_SCALARS = new Set(["violated", "satisfied"]);

/** An identifier that cannot read as two values when joined by a separator. */
const PLAIN_IDENTIFIER = /^[A-Za-z0-9_.:-]+$/;

export function parseDeclaredPolicy(text: string, profile?: string): DeclaredPolicy {
  const lines = text.split("\n");
  const problems: string[] = [];

  // ---- 1. locate the list and the entry to read --------------------------
  const listStart = lines.findIndex((line) => /^policies:\s*$/.test(line));
  if (listStart === -1) throw new Error("policy document has no `policies:` list");

  // An entry begins with a list marker, whether or not it carries a `key: value`
  // on the same line (`- profile: demo.strict`). Both forms are list markers.
  const isEntryMarker = (line: string): boolean => /^\s*-\s/.test(line);
  const entryStarts: number[] = [];
  let listIndent: number | null = null;
  for (let index = listStart + 1; index < lines.length; index += 1) {
    const line = lines[index];
    if (line === undefined) break;
    const kind = classifyLine(line, { entryIndent: null });
    if (kind.kind === "boundary") break;
    if (kind.kind === "noise" || kind.kind === "unrecognised") continue;
    if (!isEntryMarker(line)) continue;
    const indent = line.length - line.trimStart().length;
    if (listIndent === null) listIndent = indent;
    if (indent === listIndent) entryStarts.push(index);
  }
  if (entryStarts.length === 0) throw new Error("`policies:` declares no entry");

  const entryIndentOf = (lineIndex: number): number => {
    const line = lines[lineIndex] ?? "";
    return line.length - line.trimStart().length;
  };

  /** The `profile:` of the entry beginning at `lineIndex`, or null. */
  const profileOf = (lineIndex: number): string | null => {
    const first = lines[lineIndex] ?? "";
    const inline = /^-\s*profile:\s*(\S+)\s*$/.exec(first.trim());
    if (inline !== null) return inline[1] ?? null;
    for (let index = lineIndex + 1; index < lines.length; index += 1) {
      const line = lines[index];
      if (line === undefined) break;
      const indent = line.length - line.trimStart().length;
      if (indent <= entryIndentOf(lineIndex)) break;
      const match = /^profile:\s*(\S+)\s*$/.exec(line.trim());
      if (match !== null) return match[1] ?? null;
    }
    return null;
  };

  // A profile ID must identify ONE declaration. Two entries under one id means
  // the document answers "what is this policy?" twice.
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
    const available = declaredIds.filter(Boolean).join(", ");
    throw new Error(`the policy document does not declare profile "${profile}" (declares: ${available})`);
  }
  const entryIndent = entryIndentOf(chosen);

  // ---- 2. read the entry, classifying every line exactly once ------------
  const scalars = new Map<string, string>();
  const lists = new Map<string, string[]>();
  let block: "dominance" | "ceiling" | null = null;
  let listKey: string | null = null;
  let inUnestablishable = false;
  const seenTop = new Set<string>();
  const seenNested = new Set<string>();
  let ceilingAllowed: boolean | null = null;
  let ceilingMayRaise: boolean | null = null;
  let ceilingMayReject: boolean | null = null;
  let dominanceViolated: string | null = null;
  let dominanceSatisfied: string | null = null;
  const dominanceUnestablishable: string[] = [];

  const fail = (line: number, why: string): void => {
    problems.push(`line ${line + 1}: ${why}`);
  };

  for (let index = chosen; index < lines.length; index += 1) {
    const raw = lines[index] ?? "";
    if (index === chosen) {
      // The entry marker line. `- profile: demo.strict` carries the first field;
      // a bare `-` carries nothing. Stripping the marker is what makes the rest
      // of an entry read like ordinary `key: value` lines.
      const afterMarker = /^-\s*(.*)$/.exec(raw.trim())?.[1]?.trim() ?? "";
      if (afterMarker !== "") {
        // `classifyLine` treats a column-0 `key:` as a document-level boundary.
        // What is left after stripping the marker IS a field, so it is
        // classified by the field grammar directly — not by the line grammar,
        // which would call it a boundary and drop the whole entry's `profile`.
        const fieldPair = new RegExp(`^(${KEY}):\\s*(.*)$`).exec(afterMarker);
        const first =
          fieldPair === null
            ? ({ kind: "unrecognised", why: afterMarker } as const)
            : {
                kind: "scalar" as const,
                key: fieldPair[1] ?? "",
                value: (fieldPair[2] ?? "").trim(),
              };
        if (first.kind === "scalar") {
          seenTop.add(first.key);
          if (!ENTRY_SCALARS.has(first.key)) {
            problems.push(`unknown field "${first.key}" on the entry line`);
          } else {
            scalars.set(first.key, first.value);
          }
        } else {
          problems.push(`the entry line is not a "key: value" pair: ${JSON.stringify(raw.trim())}`);
        }
      }
      continue;
    }
    const kind = classifyLine(raw, { entryIndent });

    if (kind.kind === "noise") continue;
    if (kind.kind === "boundary" && index !== chosen) break;
    if (kind.kind === "unrecognised") {
      // THE RULE THIS PARSER EXISTS FOR: inside a policy entry, a line that is
      // not part of the grammar makes the document unreadable. No silent skip.
      fail(index, kind.why);
      continue;
    }
    if (kind.kind === "item") {
      if (inUnestablishable) {
        dominanceUnestablishable.push(kind.value);
        continue;
      }
      if (listKey === null) {
        fail(index, `list item ${JSON.stringify(kind.value)} appears outside a list`);
        continue;
      }
      lists.get(listKey)?.push(kind.value);
      continue;
    }

    // Entry fields sit at `entryIndent + 2`; a field of a nested block sits one
    // level deeper (`entryIndent + 4`). Comparing against `> entryIndent + 2`
    // made every ordinary field look nested, which reported each one as an
    // "unknown field" with an empty key.
    const indent = raw.length - raw.trimStart().length;
    const nested = block !== null && indent > entryIndent + 2;

    if (nested) {
      // ---- nested block reading: dominance / ceiling -------------------
      if (kind.kind === "block") {
        // A key with no value inside a block cannot be a nested object here:
        // `ceiling` holds only booleans and `dominance` only scalars/a list.
        if (block === "ceiling") {
          fail(index, `"ceiling.${kind.key}" must be exactly true or false, got no value`);
          continue;
        }
        if (block === "dominance" && kind.key === "unestablishable") {
          if (seenNested.has(kind.key)) {
            fail(index, `"dominance.unestablishable" is declared more than once`);
            continue;
          }
          seenNested.add(kind.key);
          inUnestablishable = true;
          continue;
        }
        fail(index, `unknown nested block "${String(block)}.${kind.key}"`);
        continue;
      }
      // `scalar` (an `item` would have been handled above)
      const key = kind.kind === "scalar" ? kind.key : "";
      const value = kind.kind === "scalar" ? kind.value : "";
      const allowedKeys = block === "ceiling" ? CEILING_KEYS : DOMINANCE_SCALARS;
      if (!allowedKeys.has(key)) {
        fail(index, `unknown field "${String(block)}.${key}"`);
        continue;
      }
      if (seenNested.has(key)) {
        fail(index, `"${String(block)}.${key}" is declared more than once`);
        continue;
      }
      seenNested.add(key);
      if (block === "ceiling") {
        const wasQuoted = kind.kind === "scalar" && kind.quoted === true;
        if (wasQuoted || (value !== "true" && value !== "false")) {
          fail(
            index,
            `"ceiling.${key}" must be exactly true or false, got ${JSON.stringify(kind.kind === "scalar" ? kind.value : value)}${wasQuoted ? " (quoted, which YAML reads as a string)" : ""}`,
          );
          continue;
        }
        const parsed = value === "true";
        if (key === "allowed") ceilingAllowed = parsed;
        if (key === "may_raise") ceilingMayRaise = parsed;
        if (key === "may_reject") ceilingMayReject = parsed;
      } else {
        if (value === "") {
          fail(index, `"dominance.${key}" must have a value`);
          continue;
        }
        if (key === "violated") dominanceViolated = value;
        if (key === "satisfied") dominanceSatisfied = value;
      }
      continue;
    }

    // ---- top-level field of the entry ----------------------------------
    block = null;
    listKey = null;
    inUnestablishable = false;

    const key = kind.kind === "scalar" || kind.kind === "block" ? kind.key : "";
    if (seenTop.has(key)) {
      fail(index, `"${key}" is declared more than once; a repeated key makes the document ambiguous`);
      continue;
    }
    seenTop.add(key);

    if (kind.kind === "block") {
      // A key with no value opens either a LIST (`required_rules:`) or a nested
      // OBJECT (`ceiling:`). They are told apart by what follows, not by the key
      // name — listing every list key here is how one got forgotten.
      if (ENTRY_LISTS.has(key)) {
        listKey = key;
        lists.set(key, []);
        continue;
      }
      if (!ENTRY_BLOCKS.has(key)) {
        fail(index, `unknown block "${key}"`);
        continue;
      }
      block = key === "ceiling" ? "ceiling" : "dominance";
      continue;
    }
    // `scalar`
    if (ENTRY_LISTS.has(key)) {
      fail(index, `"${key}" must be a list, not a scalar`);
      continue;
    }
    if (!ENTRY_SCALARS.has(key)) {
      fail(index, `unknown field "${key}"`);
      continue;
    }
    // Only a `scalar` carries a value; reaching here as anything else is a
    // grammar bug, which must not silently store an empty string.
    if (kind.kind !== "scalar") {
      fail(index, `unexpected construct for "${key}"`);
      continue;
    }
    scalars.set(key, kind.value);
  }

  // ---- 3. required values ------------------------------------------------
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
  // NOTE: an `=== ""` clause was written here and removed. A `dominance` value
  // whose text is empty is caught while READING the block (`must have a value`),
  // and a quoted-empty one is caught by the identifier fence below, so the extra
  // clause was unreachable. See the same note about the empty list item.
  if (dominanceViolated === null) problems.push('missing "dominance.violated"');
  if (dominanceSatisfied === null) problems.push('missing "dominance.satisfied"');
  if (dominanceUnestablishable.length === 0) problems.push('missing or empty "dominance.unestablishable"');
  if (ceilingAllowed === null) problems.push('missing "ceiling.allowed"');
  if (ceilingMayRaise === null) problems.push('missing "ceiling.may_raise"');
  if (ceilingMayReject === null) problems.push('missing "ceiling.may_reject"');

  // The schema says `uniqueItems: true` for every one of these lists. Two
  // validators that disagree about what a valid document IS are worse than one:
  // CB would fail the build while the runtime cross-check said `verified`.
  // A duplicate is therefore a problem here too, not something to normalise.
  for (const [field, values] of [
    ["required_rules", requiredRules],
    ["status_vocabulary", statusVocabulary],
    ["optional_evidence", optionalEvidence],
    ["dominance.unestablishable", dominanceUnestablishable],
  ] as const) {
    const seen = new Set<string>();
    const repeated = values.filter((value) => {
      if (seen.has(value)) return true;
      seen.add(value);
      return false;
    });
    if (repeated.length > 0) {
      problems.push(
        `${field} repeats ${[...new Set(repeated)].map((v) => JSON.stringify(v)).join(", ")}; the schema requires unique items`,
      );
    }
  }

  // NOTE: a dedicated "empty list item" check was written here and removed — the
  // identifier fence below already rejects the empty string (`^[A-Za-z0-9_.:-]+$`
  // does not match ""), so the extra check could never fire. Dead code that
  // claims to guard something is worse than no code: it reads as coverage.

  // The audit round-1 fence: an identifier must not be able to read as two.
  for (const [field, values] of [
    ["required_rules", requiredRules],
    ["status_vocabulary", statusVocabulary],
    ["optional_evidence", optionalEvidence],
    ["dominance.unestablishable", dominanceUnestablishable],
  ] as const) {
    const bad = values.filter((value) => !PLAIN_IDENTIFIER.test(value));
    if (bad.length > 0) {
      problems.push(
        `${field} contains values that are not plain identifiers: ${bad.map((v) => JSON.stringify(v)).join(", ")}`,
      );
    }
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
