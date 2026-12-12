// Contract conformance diffing (Issue #25).
//
// Turning `rejected` from a verdict into a direction: "to conform, change this".
// Two real Contract Builder runs over the same task-contract project — the
// proposed invocation from the request, and the contract's reference example —
// and a deterministic, ordered diff of what CB reported in each.
//
// Boundaries (frozen):
// - The diff is DERIVED, not evidence. It never feeds the policy: the decision
//   is still computed from the evidence checks alone, `accepted` is never
//   inferred from a small diff, and a missing baseline/document is reported as
//   an absence, never as a pass. `explainConformance` runs only when asked to.
// - Identity, provenance and Wellknown context are not part of this: the diff
//   is about the contract (CB's own codes, files, pointers and messages).
// - Nothing is invented. A code, a location, a message is shown only because
//   CB reported it; the hint is a mapping from CB's own diagnostic to the one
//   documented CB CLI option that answers it, and says so.
// - Both runs are `--no-write` on separate controlled temp workspaces; neither
//   can touch the repository.
//
// Determinism: entries are canonically sorted, every list is sorted with a
// fixed comparator, and nothing from the environment (paths, timestamps) is
// part of the result. Same inputs, same diff — there is a test for it.

import { createHash } from "node:crypto";
import {
  type CbAdapterConfig,
  type CbRunResult,
  contractCheckFromRun,
  runCbEvaluation,
} from "./adapters/cbAdapter.js";
import { type CbDiagnosticEntry, profileRuleOf, renderIndex } from "./adapters/cbDiagnostics.js";
import { type InvocationEntity, resolveTaskRef, type TaskContractEntry } from "./registry.js";

export const CONFORMANCE_SOURCE = "contract-builder-cli:conformance-diff";
export const CONFORMANCE_VERSION = "conformance:cb-diagnostics:v1";

export type ConformanceDeltaKind = "rule_appeared" | "rule_cleared" | "rule_unchanged" | "document_missing";

export type ConformanceDelta =
  | {
      /** A rule/code CB reported for the proposed invocation and not for the baseline. */
      readonly kind: "rule_appeared";
      readonly code: string;
      /** Profile rule code when CB's code has the profile shape, else null (engine-level code). */
      readonly rule: string | null;
      /** Distinct CB entries for this code (exact duplicates collapsed), proposed vs baseline. */
      readonly proposedCount: number;
      readonly baselineCount: number;
      /**
       * How the reference example relates to this code: "clean" (it completed
       * with no diagnostics), null (it reported other problems, and this code
       * is about something it also contains), or an explanation of why it
       * could not have reported the code at all.
       */
      readonly baselineNote: string | null;
      readonly findings: readonly ConformanceFinding[];
      readonly hint: string;
    }
  | {
      /** A rule/code CB reported for the baseline and not for the proposed invocation. */
      readonly kind: "rule_cleared";
      readonly code: string;
      readonly rule: string | null;
      readonly proposedCount: number;
      readonly baselineCount: number;
      readonly hint: string;
    }
  | {
      /** The same code in both runs; `identicalMessages` says whether the same issues or just the code. */
      readonly kind: "rule_unchanged";
      readonly code: string;
      readonly rule: string | null;
      readonly proposedCount: number;
      readonly baselineCount: number;
      readonly identicalMessages: boolean;
      readonly findings: readonly ConformanceFinding[];
      readonly hint: string;
    }
  | {
      /** A document the contract needs is absent from the request: CB never judged it. */
      readonly kind: "document_missing";
      readonly document: string;
      readonly code: string;
      readonly message: string;
      readonly hint: string;
    };

/** One CB diagnostic, verbatim, plus the place it concerns. */
export interface ConformanceFinding {
  readonly code: string;
  readonly severity: string;
  readonly file: string | null;
  readonly pointer: string | null;
  /** Invocation id parsed from CB's pointer (`/invocations/<i>/...` → id of the i-th). */
  readonly invocationId: string | null;
  /**
   * Path inside the reported file: CB's JSON pointer when it reported one, and
   * for CB's rule diagnostics (pointer "") the invocation's position in the
   * document written to that file — computed from the ids in that document.
   * Null when neither exists.
   */
  readonly path: string | null;
  /** CB's diagnostic message, unmodified. Empty only when CB reported no message. */
  readonly message: string;
  /**
   * The diagnostic exactly as the contract evidence check preserved it, i.e.
   * the line the decision itself rests on.
   */
  readonly verbatim: string;
  /** Documented CB CLI behaviour/option that answers this diagnostic, and why. */
  readonly hint: string | null;
}

export type ConformanceDiff = ComparedConformance | InconclusiveConformance;

export interface ComparedConformance {
  /** The two runs were comparable and CB's coded diagnostics were diffed. */
  readonly outcome: "compared";
  readonly diffs: readonly ConformanceDelta[];
  /**
   * CB reported nothing for the proposed invocation that the reference example
   * did not, and no document was missing. It says nothing about the delegation
   * decision — policy is not consulted here.
   */
  readonly conformant: boolean;
  readonly proposed: ConformanceSummary;
  readonly baseline: ConformanceSummary;
  readonly limitations: readonly string[];
}

export interface InconclusiveConformance {
  /** A run established nothing (no build result, or a failure CB did not explain). */
  readonly outcome: "inconclusive";
  readonly reason: string;
  /** Context only: the diffs cannot support a verdict, and `conformant` is always false. */
  readonly diffs: readonly ConformanceDelta[];
  readonly conformant: false;
  readonly proposed: ConformanceSummary;
  readonly baseline: ConformanceSummary;
  readonly limitations: readonly string[];
}

export interface ConformanceSummary {
  readonly status: ConformanceRunStatus;
  readonly invocations: readonly InvocationEntity[];
  readonly inputDigest: string | null;
  readonly exitCode: number | null;
  readonly blockedBy: unknown;
  readonly codes: readonly {
    readonly code: string;
    readonly rule: string | null;
    readonly count: number;
  }[];
  /** Diagnostics CB emitted without a code (or without a message): never grouped as rules. */
  readonly unclassified: readonly {
    readonly severity: string;
    readonly file: string | null;
    readonly pointer: string | null;
    readonly message: string;
  }[];
}

// ---------------------------------------------------------------------------
// Hints: CB's own diagnostic → the documented CLI option that answers it.
//
// A hint never claims a fix: the CB CLI validates and reports (`--check` is
// artifact comparison, not repair), so the best it can say is which input to
// change and which option reveals more. Options are the CLI's documented ones.
// ---------------------------------------------------------------------------

const RENDER_OPTION = "See the draft document with CB `--no-write` before and after the change.";

const KNOWN_CODE_HINTS: Readonly<Record<string, string>> = {
  ERR_SCHEMA:
    "Fix the reported field to satisfy the project's JSON Schema (schemas/ in the CB project profile). " +
    "Schema validation runs before the profile rules, so profile rule diagnostics are not reported until this passes.",
  ERR_UNKNOWN_REF: "Point the relation at an id that the referenced document declares.",
  ERR_MISSING_REF: "Declare the referenced entity, or remove the dangling relation.",
  ERR_DUPLICATE_ID: "Give each entity a unique id.",
  ERR_IO: "Fix the reported file path or the document it refers to in the CB project.",
};

function contractHint(entry: CbDiagnosticEntry): string {
  const profileRule = profileRuleOf(entry.code);
  const byCode =
    KNOWN_CODE_HINTS[entry.code] ??
    (profileRule !== null
      ? "This is a rule of the project's CB profile (its validator); change the cited field so the rule holds."
      : "The Contract Builder engine reported an issue at this location; change the cited document field.");
  return `${byCode} ${RENDER_OPTION}`;
}

function missingDocumentHint(document: string): string {
  switch (document) {
    case "invocation.yml":
      return (
        "Send at least one proposed invocation: without an invocation.yml the project's invocations document " +
        `is absent, so no invocation-level rule can be judged. ${RENDER_OPTION}`
      );
    default:
      return (
        `The project's ${document} document is absent from the CB project, so nothing that depends on it can ` +
        `be judged. ${RENDER_OPTION}`
      );
  }
}

// ---------------------------------------------------------------------------
// Run capture: what one CB run reported, in the form the diff compares.
// ---------------------------------------------------------------------------

/**
 * How a CB run ended, in the same terms as the frozen adapter classification.
 * The diff refuses to conclude anything from a run that is not `completed`
 * with exit code 0 or from a run that ended with no diagnostics at all: a
 * build that failed without saying why is not a clean build.
 */
export type ConformanceRunStatus =
  /** exitCode 0, blockedBy null: CB completed the build. */
  | "ok"
  /** Completed, but blocked (exitCode != 0 or blockedBy): a real, reported failure. */
  | "blocked"
  /** Completed and blocked, and CB reported no diagnostic at all: unexplained. */
  | "blocked_without_diagnostics"
  /** CB produced no build result (error document, timeout, spawn failure). */
  | "no_build_result";

export interface ConformanceRun {
  readonly status: ConformanceRunStatus;
  readonly inputDigest: string | null;
  readonly exitCode: number | null;
  readonly blockedBy: unknown;
  /** The invocation document written to the CB project as invocation.yml (not re-read from disk). */
  readonly invocations: readonly InvocationEntity[];
  readonly diagnostics: readonly CbDiagnosticEntry[];
  /** Diagnostics exactly as the contract evidence check carries them, index for index. */
  readonly verbatim: readonly string[];
}

function compareText(left: string, right: string): number {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

/**
 * Captures the comparable facts of one completed CB run. Takes the run, the
 * invocation document that was written, and the evidence check mapped from the
 * same run — so `verbatim` is the check's own `diagnostics`, index for index.
 */
export function captureConformanceRun(
  run: CbRunResult,
  invocations: readonly InvocationEntity[],
): ConformanceRun {
  const check = contractCheckFromRun(run, "<conformance>");
  const raw =
    run.outcome.kind === "error" ? null : ((run.outcome.raw as Record<string, unknown> | null) ?? null);
  const exitCode = typeof raw?.exitCode === "number" ? raw.exitCode : null;
  const blockedBy = raw?.blockedBy ?? null;
  let status: ConformanceRunStatus;
  if (run.outcome.kind === "error") {
    status = "no_build_result";
  } else if (run.outcome.kind === "ok") {
    status = "ok";
  } else {
    status = run.diagnostics.length === 0 ? "blocked_without_diagnostics" : "blocked";
  }
  return {
    status,
    inputDigest: run.inputDigest,
    exitCode,
    blockedBy,
    invocations: invocations.map((invocation) => ({
      id: invocation.id,
      payload_kind: invocation.payload_kind,
      relations: { target_task: invocation.relations.target_task },
    })),
    diagnostics: run.diagnostics,
    verbatim: check.diagnostics,
  };
}

/** A run the diff cannot compare: CB did not produce a build result. */
export interface ConformanceUnavailable {
  readonly outcome: "unavailable";
  readonly reason: string;
  readonly diagnostics: readonly string[];
}

// ---------------------------------------------------------------------------
// Invocation lookup in CB's pointers.
// ---------------------------------------------------------------------------

const INVOCATION_POINTER = /^\/invocations\/(\d+)(?=\/|$)/;

interface InvocationRef {
  readonly invocationId: string | null;
  readonly path: string | null;
}

/** An identifier used as a whole token: not part of a longer identifier. */
function containsToken(text: string, token: string): boolean {
  let from = 0;
  for (;;) {
    const at = text.indexOf(token, from);
    if (at === -1) {
      return false;
    }
    const before = at === 0 ? "" : (text[at - 1] as string);
    const after = text[at + token.length] ?? "";
    // An identifier character adjacent to the match means the match is part of
    // a longer identifier: "INVOKE-001" must not match inside "INVOKE-0011".
    // `-`, `:`, `.` and `_` belong to ids themselves, so they are NOT boundary
    // characters.
    const boundary = (char: string) => char === "" || !/[A-Za-z0-9_-]/.test(char);
    if (boundary(before) && boundary(after)) {
      return true;
    }
    from = at + 1;
  }
}

/**
 * The invocation a diagnostic concerns. CB's structured pointer wins whenever
 * it has one; only CB's rule diagnostics (pointer `""`, which is the document
 * root) have no index, and for those the message is searched for an invocation
 * id as a WHOLE TOKEN against the document that was sent. If that is ambiguous
 * (two invocations named in one message) the id is unknown: guessing which one
 * is meant would attribute a finding to the wrong entity.
 */
function invocationRef(entry: CbDiagnosticEntry, invocations: readonly InvocationEntity[]): InvocationRef {
  if (entry.file === "invocation.yml" && entry.pointer !== null) {
    const pointer = entry.pointer;
    const indexed = INVOCATION_POINTER.exec(pointer);
    if (indexed !== null) {
      const index = Number(indexed[1]);
      const entity = invocations[index];
      return { invocationId: entity?.id ?? null, path: pointer };
    }
    if (pointer === "") {
      const matches = invocations
        .map((invocation, index) => ({ invocation, index }))
        .filter(({ invocation }) => invocation.id.length > 0 && containsToken(entry.message, invocation.id));
      if (matches.length === 1) {
        const match = matches[0] as { invocation: InvocationEntity; index: number };
        return { invocationId: match.invocation.id, path: `/invocations/${match.index}` };
      }
      // None, or several: the message names one invocation ambiguously (or
      // none at all), so neither id nor index is reported.
      return { invocationId: null, path: null };
    }
    return { invocationId: null, path: pointer };
  }
  // A finding on contract.yml (e.g. a task not covered) has no invocation.
  return { invocationId: null, path: entry.pointer };
}

function findingOf(entry: CbDiagnosticEntry, run: ConformanceRun, verbatimIndex: number): ConformanceFinding {
  const ref = invocationRef(entry, run.invocations);
  const verbatim = run.verbatim[verbatimIndex] ?? renderIndex(entry);
  return {
    code: entry.code,
    severity: entry.severity,
    file: entry.file,
    pointer: entry.pointer,
    invocationId: ref.invocationId,
    path: ref.path,
    message: entry.message,
    verbatim,
    hint: contractHint(entry),
  };
}

/** Canonical ordering of a finding: file, path, invocation, code, message. */
function compareFindings(left: ConformanceFinding, right: ConformanceFinding): number {
  return (
    compareText(left.file ?? "", right.file ?? "") ||
    compareText(left.path ?? "", right.path ?? "") ||
    compareText(left.invocationId ?? "", right.invocationId ?? "") ||
    compareText(left.code, right.code) ||
    compareText(left.message, right.message) ||
    compareText(left.verbatim, right.verbatim)
  );
}

interface GroupedCode {
  readonly code: string;
  readonly entries: readonly CbDiagnosticEntry[];
}

/**
 * A diagnostic CB emitted without a code (a bare string element, or a record
 * with no `code`). It is evidence of *something* and is preserved verbatim, but
 * it cannot be attributed to a rule: grouping it under "" would invent a rule
 * whose code is not CB's.
 */
function isUnclassified(entry: CbDiagnosticEntry): boolean {
  return entry.code.trim() === "";
}

/**
 * Groups a run's *coded* diagnostics by code and removes exact duplicates, so
 * the diff counts *distinct reported issues* rather than CB's reporting
 * multiplicity. Entries are put in canonical order first, so the result is
 * order-independent. Code-less diagnostics never enter a group.
 */
function groupByCode(run: ConformanceRun): readonly GroupedCode[] {
  const ordered = run.diagnostics
    .map((entry, index) => ({ entry, index, finding: findingOf(entry, run, index) }))
    .filter(({ entry }) => !isUnclassified(entry))
    .sort((left, right) => compareFindings(left.finding, right.finding));
  const seen = new Map<string, Set<string>>();
  const groups = new Map<string, GroupedCode>();
  for (const { entry, finding } of ordered) {
    const key = `${finding.verbatim}\u0000${finding.invocationId ?? ""}`;
    const keys = seen.get(entry.code) ?? new Set<string>();
    if (keys.has(key)) {
      continue;
    }
    keys.add(key);
    seen.set(entry.code, keys);
    const group = groups.get(entry.code);
    groups.set(entry.code, { code: entry.code, entries: [...(group?.entries ?? []), entry] });
  }
  return [...groups.values()].map((group) => ({ code: group.code, entries: Object.freeze(group.entries) }));
}

function findingsOf(run: ConformanceRun, code: string): readonly ConformanceFinding[] {
  return run.diagnostics
    .map((entry, index) => (entry.code === code ? findingOf(entry, run, index) : null))
    .filter((finding): finding is ConformanceFinding => finding !== null)
    .sort(compareFindings);
}

/** A severity CB uses for something that did not block a build but is not clean either. */
function isErrorSeverity(entry: CbDiagnosticEntry | ConformanceSummary["unclassified"][number]): boolean {
  return entry.severity.toLowerCase() === "error";
}

/** Uncoded diagnostics CB reported at error severity: a failure nothing can be attributed to. */
function unclassifiedErrors(run: ConformanceRun): readonly CbDiagnosticEntry[] {
  return run.diagnostics.filter((entry) => isUnclassified(entry) && isErrorSeverity(entry));
}

function unclassifiedOf(run: ConformanceRun): ConformanceSummary["unclassified"] {
  return run.diagnostics
    .filter(isUnclassified)
    .map((entry) => ({
      severity: entry.severity,
      file: entry.file,
      pointer: entry.pointer,
      message: entry.message,
    }))
    .sort(
      (left, right) =>
        compareText(left.file ?? "", right.file ?? "") ||
        compareText(left.pointer ?? "", right.pointer ?? "") ||
        compareText(left.message, right.message),
    );
}

/**
 * Invocations the proposed run contains and the reference does not. A code
 * about such an invocation cannot be reported by any baseline, so calling the
 * reference "clean" of it would be false.
 */
function uncoveredInvocationIds(proposed: ConformanceRun, baseline: ConformanceRun): readonly string[] {
  const baselineIds = new Set(baseline.invocations.map((invocation) => invocation.id));
  return proposed.invocations.map((invocation) => invocation.id).filter((id) => !baselineIds.has(id));
}

function baselineNoteFor(
  proposed: ConformanceRun,
  baseline: ConformanceRun,
  group: GroupedCode,
  uncovered: readonly string[],
): string | null {
  if (baseline.status === "ok") {
    return "clean";
  }
  const findings = findingsOf(proposed, group.code);
  const invocations = [...new Set(findings.map((finding) => finding.invocationId))];
  if (invocations.length > 0 && invocations.every((id) => id !== null && uncovered.includes(id))) {
    return (
      "not comparable under this baseline: CB reports this code for invocation " +
      `${invocations
        .map((id) => String(id))
        .sort(compareText)
        .join(", ")}, which the reference example does not contain, ` +
      "so the baseline could never have reported it either."
    );
  }
  return null;
}

function summaryOf(run: ConformanceRun): ConformanceSummary {
  return {
    status: run.status,
    invocations: run.invocations,
    inputDigest: run.inputDigest,
    exitCode: run.exitCode,
    blockedBy: run.blockedBy,
    codes: groupByCode(run)
      .map((group) => ({ code: group.code, rule: profileRuleOf(group.code), count: group.entries.length }))
      .sort((left, right) => compareText(left.code, right.code)),
    unclassified: unclassifiedOf(run),
  };
}

/** How stable a "still reported" code is: did CB report the same distinct issues on both sides? */
function sameReportedContent(
  proposed: readonly ConformanceFinding[],
  baseline: readonly ConformanceFinding[],
): boolean {
  const key = (finding: ConformanceFinding) => `${finding.verbatim}\u0000${finding.invocationId ?? ""}`;
  return equalsList(proposed.map(key).sort(compareText), baseline.map(key).sort(compareText));
}

/**
 * Compares the coded diagnostics of one CB run against another. The diff is
 * about what CB said, not about which document was written; a code the baseline
 * could not have reported (about an invocation it does not contain) says so
 * instead of being presented as evidence of conformance.
 */
function diffCodes(
  proposed: ConformanceRun,
  baseline: ConformanceRun,
  limitations: string[],
): readonly ConformanceDelta[] {
  const proposedGroups = groupByCode(proposed);
  const baselineGroups = new Map(groupByCode(baseline).map((group) => [group.code, group] as const));
  const uncovered = uncoveredInvocationIds(proposed, baseline);
  const deltas: ConformanceDelta[] = [];

  for (const group of proposedGroups) {
    const base = baselineGroups.get(group.code);
    const rule = profileRuleOf(group.code);
    if (base === undefined) {
      const findings = findingsOf(proposed, group.code);
      deltas.push({
        kind: "rule_appeared",
        code: group.code,
        rule,
        proposedCount: group.entries.length,
        baselineCount: 0,
        baselineNote: baselineNoteFor(proposed, baseline, group, uncovered),
        findings,
        hint: findings[0]?.hint ?? contractHint(group.entries[0] as CbDiagnosticEntry),
      });
      continue;
    }
    baselineGroups.delete(group.code);
    const identicalMessages = sameReportedContent(
      findingsOf(proposed, group.code),
      findingsOf(baseline, group.code),
    );
    if (!identicalMessages) {
      // Same code, different issues: the rule fails on other values too. It is
      // one delta (deduplicated and sorted), and the difference is recorded,
      // not expanded into per-message deltas whose order would depend on CB's
      // reporting order.
      limitations.push(
        `Code ${group.code} is reported by both runs with different issues; it is listed once ` +
          "(see its findings).",
      );
    }
    deltas.push({
      kind: "rule_unchanged",
      code: group.code,
      rule,
      proposedCount: group.entries.length,
      baselineCount: base.entries.length,
      identicalMessages,
      findings: findingsOf(proposed, group.code),
      hint: contractHint(group.entries[0] as CbDiagnosticEntry),
    });
  }

  for (const [code, base] of baselineGroups) {
    deltas.push({
      kind: "rule_cleared",
      code,
      rule: profileRuleOf(code),
      proposedCount: 0,
      baselineCount: base.entries.length,
      hint: "The reference example reports this; the proposed invocation does not.",
    });
  }

  // Fixed order — appeared, unchanged, cleared — each group sorted by code.
  // Nothing depends on the order CB reported its diagnostics in.
  const rank: Record<ConformanceDelta["kind"], number> = {
    rule_appeared: 0,
    rule_unchanged: 1,
    rule_cleared: 2,
    document_missing: 3,
  };
  return deltas.sort(
    (left, right) => rank[left.kind] - rank[right.kind] || compareText(left.code, right.code),
  );
}

function equalsList(left: readonly string[], right: readonly string[]): boolean {
  return left.length === right.length && left.every((value, index) => value === right[index]);
}

/**
 * Why two runs cannot be compared. A run that produced no build result, or one
 * that ended without reporting anything, establishes nothing — and "nothing was
 * reported" must never be read as "nothing is wrong".
 */
function inconclusiveReason(proposed: ConformanceRun, baseline: ConformanceRun): string | null {
  const label = (run: ConformanceRun, side: string): string => `${side} ${String(run.status)}`;
  for (const [run, side] of [
    [proposed, "proposed"],
    [baseline, "baseline"],
  ] as const) {
    if (run.status === "no_build_result") {
      return (
        `The ${side} CB run produced no build result, so there is nothing to compare ` +
        "(a failed tool run is not a failed contract)."
      );
    }
    if (run.status === "blocked_without_diagnostics") {
      return (
        `CB reported no diagnostic for the ${label(run, side)} run ` +
        `(exitCode ${String(run.exitCode)}, blockedBy ${JSON.stringify(run.blockedBy)}): ` +
        "an unexplained failure cannot be compared, and it is not a pass."
      );
    }
    // An uncoded ERROR cannot be attributed to a rule, so it can never be shown
    // to be absent from the reference example either. It makes the comparison
    // inconclusive rather than letting an empty coded diff read as conformance.
    const uncoded = unclassifiedErrors(run);
    if (uncoded.length > 0) {
      return (
        `The ${label(run, side)} run reports ${String(uncoded.length)} diagnostic(s) at error severity ` +
        "without a CB code, so they cannot be attributed to a rule or compared with the other run: " +
        `${uncoded.map((entry) => JSON.stringify(entry.message)).join(", ")}. ` +
        "An unattributable failure is not a pass."
      );
    }
  }
  return null;
}

/**
 * Pure conformance diff between one CB run of the proposed invocation and one
 * CB run of the reference example. No I/O, no policy, no inventing: every delta
 * names a code CB reported (or did not) and carries CB's own entries.
 *
 * `conformant` is true only for a *successful* comparison: both runs completed,
 * the proposal reported no code the reference does not, and no document was
 * missing. Anything else that cannot be established is `inconclusive` — never
 * `conformant`, and never a verdict on the delegation.
 */
export function diffConformance(proposedRun: ConformanceRun, baselineRun: ConformanceRun): ConformanceDiff {
  const limitations: string[] = [];
  const unclassified = unclassifiedOf(proposedRun);
  if (unclassified.length > 0) {
    const errors = unclassifiedErrors(proposedRun).length;
    limitations.push(
      `${String(unclassified.length)} diagnostic(s) from CB carry no code and are preserved under ` +
        "`unclassified`; they are not attributed to a rule." +
        (errors > 0 ? ` ${String(errors)} of them are errors, which makes the comparison inconclusive.` : ""),
    );
  }

  const documentMissing: ConformanceDelta[] = [];
  if (proposedRun.invocations.length === 0) {
    // CB was handed an empty invocation document; the task-contract project
    // then has no invocation.yml to judge. That is a missing document, not a
    // rule violation (and not a pass): reported as what CB said it was.
    for (const entry of proposedRun.diagnostics) {
      documentMissing.push({
        kind: "document_missing",
        document: "invocation.yml",
        code: entry.code,
        message: entry.message,
        hint: missingDocumentHint("invocation.yml"),
      });
    }
    limitations.push(
      "The request carried no invocation, so the contract's invocation document is absent; " +
        "conformance was not evaluated against the reference example.",
    );
  }

  const reason =
    documentMissing.length === 0
      ? inconclusiveReason(proposedRun, baselineRun)
      : "The request carried no invocation, so conformance could not be evaluated.";
  const inconclusive = reason !== null;
  if (inconclusive) {
    if (documentMissing.length === 0) {
      limitations.push(reason);
    }
    // Deltas between the coded diagnostics are still useful context and are
    // reported as such; the verdict stays inconclusive because they rest on a
    // run that established nothing.
    const deltas = documentMissing.length === 0 ? diffCodes(proposedRun, baselineRun, limitations) : [];
    return {
      outcome: "inconclusive",
      reason,
      diffs: [...deltas, ...documentMissing],
      conformant: false,
      proposed: summaryOf(proposedRun),
      baseline: summaryOf(baselineRun),
      limitations,
    };
  }

  const deltas = diffCodes(proposedRun, baselineRun, limitations);
  // "Conformant" means one thing only: the proposal reports no code the
  // reference example does not, and no document is missing. It never means the
  // delegation is accepted — policy is not consulted here.
  const conformant = !deltas.some(
    (delta) => delta.kind === "rule_appeared" || delta.kind === "rule_unchanged",
  );
  return {
    outcome: "compared",
    diffs: deltas,
    conformant,
    proposed: summaryOf(proposedRun),
    baseline: summaryOf(baselineRun),
    limitations,
  };
}

/**
 * A stable digest of a diff, for tests and for a caller that wants to see the
 * same explanation twice without comparing whole objects.
 */
export function conformanceDigest(diff: ConformanceDiff): string {
  return `conformance:sha256:${createHash("sha256").update(JSON.stringify(diff)).digest("hex").slice(0, 16)}`;
}

// ---------------------------------------------------------------------------
// Two-run wrapper.
// ---------------------------------------------------------------------------

export interface ConformanceConfig {
  readonly cbRepoRoot: string;
  readonly bunBinary?: string;
  readonly cbEntry?: string;
  readonly timeoutMs?: number;
  /** Injectable runner for tests; defaults to a real process spawn. */
  readonly run?: CbAdapterConfig["run"];
  /** Injectable workspace factory for tests. */
  readonly materialize?: CbAdapterConfig["materialize"];
}

export interface ConformanceRequest {
  /** Local task registry ref; resolved again here so a direct call cannot lie about the baseline. */
  readonly taskRef: string;
  readonly invocations: readonly InvocationEntity[];
  /** Repo root used to resolve the fixture path. */
  readonly repoRoot: string;
}

export interface ExplainedConformance {
  /** `compared` when the two runs were comparable; `inconclusive` when they were not. */
  readonly outcome: ConformanceDiff["outcome"];
  /** Why the comparison is inconclusive; null when it is. */
  readonly reason: string | null;
  readonly baselineRef: string;
  readonly baselineDescription: string;
  readonly baselineFixturePath: string;
  readonly proposed: ConformanceSummary;
  readonly baseline: ConformanceSummary;
  readonly diffs: readonly ConformanceDelta[];
  readonly conformant: boolean;
  readonly digest: string;
  readonly limitations: readonly string[];
  readonly source: string;
  readonly version: string;
}

export interface UnexplainedConformance {
  readonly outcome: "unavailable";
  readonly baselineRef: string | null;
  readonly reason: string;
  readonly diagnostics: readonly string[];
  readonly limitations: readonly string[];
  readonly source: string;
  readonly version: string;
}

export type ConformanceExplanation = ExplainedConformance | UnexplainedConformance;

function adapterConfig(config: ConformanceConfig): CbAdapterConfig {
  return {
    cbRepoRoot: config.cbRepoRoot,
    ...(config.bunBinary === undefined ? {} : { bunBinary: config.bunBinary }),
    ...(config.cbEntry === undefined ? {} : { cbEntry: config.cbEntry }),
    ...(config.timeoutMs === undefined ? {} : { timeoutMs: config.timeoutMs }),
    ...(config.run === undefined ? {} : { run: config.run }),
    ...(config.materialize === undefined ? {} : { materialize: config.materialize }),
  };
}

function unavailable(
  reason: string,
  diagnostics: readonly string[],
  baselineRef: string | null,
): UnexplainedConformance {
  return {
    outcome: "unavailable",
    baselineRef,
    reason,
    diagnostics,
    limitations: [
      baselineRef === null
        ? "No reference invocation is registered for this task, so there is nothing to compare against."
        : "One of the two CB runs did not produce a build result; the diff would have been a guess, so it is not reported.",
    ],
    source: CONFORMANCE_SOURCE,
    version: CONFORMANCE_VERSION,
  };
}

async function runSide(
  request: ConformanceRequest,
  config: ConformanceConfig,
  entry: TaskContractEntry,
  invocations: readonly InvocationEntity[],
): Promise<{ readonly run: CbRunResult; readonly captured: ConformanceRun }> {
  const run = await runCbEvaluation(
    {
      contractFixturePath: entry.contractFixturePath,
      repoRoot: request.repoRoot,
      invocations: invocations.map((invocation) => ({ ...invocation })),
    },
    adapterConfig(config),
  );
  return { run, captured: captureConformanceRun(run, invocations) };
}

/**
 * Runs the two CB evaluations (proposed invocation, reference example) on
 * separate controlled temp workspaces with `--no-write`, and explains the
 * difference in CB's own terms. Returns `outcome: "unavailable"` — never a
 * fabricated diff — when a baseline is not registered or a run did not
 * produce a build result.
 */
export async function explainConformance(
  request: ConformanceRequest,
  config: ConformanceConfig,
): Promise<ConformanceExplanation> {
  let entry: TaskContractEntry;
  try {
    entry = resolveTaskRef(request.taskRef);
  } catch (error) {
    return unavailable(error instanceof Error ? error.message : String(error), [], null);
  }
  const baseline = entry.baselineInvocation;
  if (baseline === undefined || baseline.invocations.length === 0) {
    return unavailable(`No reference invocation is registered for ${entry.taskRef}.`, [], entry.taskRef);
  }

  const [proposed, reference] = await Promise.all([
    runSide(request, config, entry, request.invocations),
    runSide(request, config, entry, baseline.invocations),
  ]);
  for (const [label, result] of [
    ["proposed", proposed],
    ["baseline", reference],
  ] as const) {
    if (result.run.outcome.kind === "error") {
      return unavailable(
        `The ${label} CB run could not produce a build result: ${result.run.outcome.reason}`,
        result.captured.verbatim,
        entry.taskRef,
      );
    }
  }

  const diff = diffConformance(proposed.captured, reference.captured);
  // A workspace that could not be removed is not evidence about the contract,
  // but it must not disappear: it is reported, and it does not change the
  // verdict or the decision.
  const cleanupLimitations = [
    ["proposed", proposed.run.cleanupError],
    ["baseline", reference.run.cleanupError],
  ]
    .filter(([, error]) => typeof error === "string")
    .map(([side, error]) => `${String(side)} run: ${String(error)}`);
  return {
    outcome: diff.outcome,
    reason: diff.outcome === "inconclusive" ? diff.reason : null,
    baselineRef: entry.taskRef,
    baselineDescription: baseline.description,
    baselineFixturePath: entry.contractFixturePath,
    proposed: diff.proposed,
    baseline: diff.baseline,
    diffs: diff.diffs,
    conformant: diff.conformant,
    digest: conformanceDigest(diff),
    limitations: [...diff.limitations, ...cleanupLimitations],
    source: CONFORMANCE_SOURCE,
    version: CONFORMANCE_VERSION,
  };
}

/**
 * Human-readable form of one delta line: what changed and what to change.
 * Used by the demo and the README example; the machine form is the JSON.
 */
export function describeDelta(delta: ConformanceDelta): string {
  const lines: string[] = [];
  switch (delta.kind) {
    case "rule_appeared": {
      const single = delta.findings.length === 1 ? delta.findings[0] : undefined;
      const place = single === undefined ? "" : ` at ${placeOf(single)}`;
      lines.push(
        `NEW     ${delta.code}${place} (${String(delta.proposedCount)} vs ${String(delta.baselineCount)})`,
      );
      if (single === undefined) {
        for (const finding of delta.findings) {
          lines.push(`        ${placeOf(finding)} — ${finding.message}`);
        }
      } else {
        lines.push(`        CB said: ${single.message}`);
        if (!single.verbatim.includes(single.message)) {
          lines.push(`        evidence line: ${single.verbatim}`);
        }
      }
      if (delta.baselineNote !== null) {
        lines.push(`        baseline: ${delta.baselineNote}`);
      }
      lines.push(`        change: ${delta.hint}`);
      break;
    }
    case "rule_unchanged":
      lines.push(
        `STILL   ${delta.code} in both runs (${String(delta.proposedCount)} vs ${String(delta.baselineCount)})` +
          `${delta.identicalMessages ? "" : ", different issues"}`,
      );
      for (const finding of delta.findings) {
        lines.push(`        ${placeOf(finding)}: ${finding.message}`);
      }
      break;
    case "rule_cleared":
      lines.push(
        `CLEARED ${delta.code}: reported by the reference example (${String(delta.baselineCount)}), not by the proposal`,
      );
      break;
    case "document_missing":
      lines.push(`MISSING ${delta.document}: ${delta.code} — ${delta.message}`);
      lines.push(`        change: ${delta.hint}`);
      break;
  }
  return lines.join("\n");
}

/** One location line, assembled only from fields CB reported. */
function placeOf(finding: ConformanceFinding): string {
  const file = finding.file ?? "<no file>";
  const path = finding.path === null ? "" : `#${finding.path}`;
  const invocation = finding.invocationId === null ? "" : ` (invocation ${finding.invocationId})`;
  return `${file}${path}${invocation}`;
}

/** Multi-line rendering of a whole explanation (demo output, README example). */
export function formatConformance(explanation: ConformanceExplanation): string {
  if (explanation.outcome === "unavailable") {
    return `conformance unavailable: ${explanation.reason}`;
  }
  const lines = [
    `baseline: ${explanation.baselineRef} (${String(explanation.baseline.codes.length)} code(s)), proposed: ${String(explanation.proposed.codes.length)} code(s)`,
  ];
  if (explanation.outcome === "inconclusive") {
    lines.push(`INCONCLUSIVE: ${explanation.reason ?? "the comparison could not be established"}`);
  }
  for (const delta of explanation.diffs) {
    lines.push(describeDelta(delta));
  }
  const unclassified = explanation.proposed.unclassified;
  if (unclassified.length > 0) {
    lines.push(
      `UNCLASSIFIED (proposed, no CB code — not attributed to any rule): ${String(unclassified.length)}`,
    );
    for (const entry of unclassified) {
      lines.push(
        `        ${entry.file ?? "<no file>"}${entry.pointer === null ? "" : `#${entry.pointer}`}: ${entry.message}`,
      );
    }
  }
  return lines.join("\n");
}
