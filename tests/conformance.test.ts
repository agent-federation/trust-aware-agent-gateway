// Conformance diffing tests (Issue #25 acceptance).
//
// The pure diff is exercised against simulated CB run results (clearly
// labelled): determinism under reordering, verbatim diagnostics, stable
// sorting, an empty diff for the reference pair and — the invariant that
// matters most — no code that CB did not report. Real-CB integration runs
// behind the same skip rule as tests/adapters/cbAdapter.test.ts.

import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import path from "node:path";
import type { CbRunResult } from "../src/adapters/cbAdapter.js";
import { defaultCbRepoRoot, materializeWorkspace } from "../src/adapters/cbAdapter.js";
import { parseDiagnostic, profileRuleOf, renderIndex } from "../src/adapters/cbDiagnostics.js";
import {
  type ConformanceDelta,
  captureConformanceRun,
  conformanceDigest,
  diffConformance,
  explainConformance,
  formatConformance,
} from "../src/conformance.js";
import { resolveTaskRef } from "../src/registry.js";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const CB_REPO_ROOT = process.env.GATEWAY_CB_ROOT ?? defaultCbRepoRoot(REPO_ROOT);
const CB_AVAILABLE =
  typeof CB_REPO_ROOT === "string" && CB_REPO_ROOT !== null
    ? await Bun.file(path.join(CB_REPO_ROOT, "spec", "build.ts")).exists()
    : false;

type Invocation = { id: string; payload_kind: string; relations: { target_task: string } };

/**
 * Strict reader for the demo invocation.yml subset (a list of flat entities
 * with one nested relation map). It rejects anything it does not understand,
 * so the structural comparison below cannot silently degrade to substring
 * matching.
 */
function parseInvocationYaml(text: string): { invocations: Invocation[] } {
  const invocations: Invocation[] = [];
  let current: Record<string, unknown> | null = null;
  let relationKey: string | null = null;
  for (const rawLine of text.split("\n")) {
    if (rawLine.trim() === "" || rawLine.trimStart().startsWith("#")) continue;
    const indent = rawLine.length - rawLine.trimStart().length;
    const line = rawLine.trim();
    if (indent === 2) {
      if (!line.startsWith("- ")) throw new Error(`expected a list item: ${line}`);
      current = {};
      invocations.push(current as unknown as Invocation);
      const body = /^([\w-]+):\s*(.*)$/.exec(line.slice(2));
      if (body === null) throw new Error(`unsupported list item: ${line}`);
      setField(current, body[1] as string, body[2] as string);
      relationKey = null;
      continue;
    }
    const pair = /^([\w-]+):\s*(.*)$/.exec(line);
    if (pair === null) throw new Error(`unsupported invocation.yml line: ${line}`);
    const key = pair[1] as string;
    const value = pair[2] as string;
    if (indent === 0) {
      if (key !== "invocations" || value !== "") throw new Error(`unsupported top level: ${line}`);
      continue;
    }
    if (current === null) throw new Error(`indented line before an item: ${line}`);
    if (indent === 4) {
      setField(current, key, value);
      relationKey = value === "" ? key : null;
      continue;
    }
    if (indent === 6 && relationKey !== null) {
      (current[relationKey] as Record<string, string>)[key] = value;
      continue;
    }
    throw new Error(`unsupported indentation (${String(indent)}): ${line}`);
  }
  return { invocations };
}

function setField(target: Record<string, unknown>, key: string, value: string): void {
  if (key === "relations") {
    target.relations = {};
    return;
  }
  target[key] = value;
}

const REFERENCE: Invocation[] = [
  { id: "INVOKE-001", payload_kind: "dataset-ref", relations: { target_task: "TASK-ANALYSIS" } },
];
const MISMATCH: Invocation[] = [
  { id: "INVOKE-001", payload_kind: "audio-blob", relations: { target_task: "TASK-ANALYSIS" } },
];

/** A CB run result as the CLI prints it, built from the same shapes the real engine emits. */
function cbResult(diagnostics: readonly unknown[]): CbRunResult {
  const failed = diagnostics.length > 0;
  const document = {
    mode: "draft",
    exitCode: failed ? 1 : 0,
    blockedBy: failed ? "errors" : null,
    written: false,
    output: "output/DEMO-ANALYSIS.draft.md",
    identity: { projectId: "demo-analysis", inputDigest: "sha256:simulated" },
    diagnostics,
  };
  const entries = diagnostics.map((entry) => parseDiagnostic(entry));
  return {
    outcome: failed
      ? {
          kind: "failed",
          identity: document.identity,
          diagnostics: entries.map((entry) => entry.message),
          entries,
          raw: document,
        }
      : { kind: "ok", identity: document.identity, raw: document },
    diagnostics: failed ? entries : [],
    inputDigest: "sha256:simulated",
    cleanupError: null,
  };
}

function simulated(invocations: readonly Invocation[], diagnostics: readonly Record<string, unknown>[]) {
  return captureConformanceRun(cbResult(diagnostics), invocations);
}

/** A build result CB emitted directly (so the run can be unsuccessful without diagnostics). */
function rawRun(
  invocations: readonly Invocation[],
  document: { exitCode: number; blockedBy: unknown; diagnostics?: unknown[] },
) {
  const raw = { mode: "draft", written: false, identity: null, diagnostics: [], ...document };
  const entries = (raw.diagnostics as unknown[]).map((entry) => parseDiagnostic(entry));
  const outcome: CbRunResult["outcome"] =
    raw.exitCode === 0 && raw.blockedBy === null
      ? { kind: "ok", identity: null, raw }
      : { kind: "failed", identity: null, diagnostics: entries.map((entry) => entry.message), entries, raw };
  return captureConformanceRun(
    { outcome, diagnostics: outcome.kind === "failed" ? entries : [], inputDigest: null, cleanupError: null },
    invocations,
  );
}

const RULE_DIAGNOSTIC = {
  severity: "error",
  code: "demo.invocation.payload-kind-mismatch",
  file: "invocation.yml",
  pointer: "",
  message: 'Invocation "INVOKE-001" payload kind "audio-blob" does not match task input kind "dataset-ref".',
};

const SCHEMA_DIAGNOSTIC = {
  severity: "error",
  code: "ERR_SCHEMA",
  file: "invocation.yml",
  pointer: "/invocations/0/id",
  message: "Schema validation failed: Value does not match the pattern ^INVOKE-[A-Z0-9-]+$",
};

describe("diffConformance (pure, simulated CB runs)", () => {
  test("the reference pair produces an empty diff", () => {
    const reference = simulated(REFERENCE, []);
    const diff = diffConformance(reference, reference);
    expect(diff.diffs).toEqual([]);
    expect(diff.conformant).toBe(true);
    expect(diff.limitations).toEqual([]);
  });

  test("a newly reported rule appears with CB's code, place and message", () => {
    const diff = diffConformance(simulated(MISMATCH, [RULE_DIAGNOSTIC]), simulated(REFERENCE, []));
    expect(diff.conformant).toBe(false);
    expect(diff.diffs).toHaveLength(1);
    const [delta] = diff.diffs as [ConformanceDelta];
    expect(delta.kind).toBe("rule_appeared");
    if (delta.kind !== "rule_appeared") return;
    expect(delta.code).toBe("demo.invocation.payload-kind-mismatch");
    expect(delta.rule).toBe("demo.invocation.payload-kind-mismatch");
    expect(delta.baselineCount).toBe(0);
    expect(delta.proposedCount).toBe(1);
    expect(delta.baselineNote).toBe("clean");
    const [finding] = delta.findings;
    expect(finding?.message).toBe(RULE_DIAGNOSTIC.message);
    expect(finding?.file).toBe("invocation.yml");
    expect(finding?.invocationId).toBe("INVOKE-001");
    expect(finding?.path).toBe("/invocations/0");
    expect(delta.hint).toContain("profile");
  });

  test("diagnostics are preserved verbatim, exactly as the evidence check carries them", () => {
    const proposed = simulated(MISMATCH, [RULE_DIAGNOSTIC]);
    const diff = diffConformance(proposed, simulated(REFERENCE, []));
    const delta = diff.diffs[0];
    expect(delta?.kind).toBe("rule_appeared");
    if (delta?.kind !== "rule_appeared") return;
    expect(delta.findings[0]?.verbatim).toBe(proposed.verbatim[0] as string);
    // The contract check preserves CB's diagnostic message as the line; the
    // entry's rendered form must therefore contain it unchanged.
    expect(delta.findings[0]?.verbatim).toBe(RULE_DIAGNOSTIC.message);
    expect(renderIndex(parseDiagnostic(RULE_DIAGNOSTIC))).toContain(RULE_DIAGNOSTIC.message);
    // The message is CB's, byte for byte, including its quotes.
    expect(delta.findings[0]?.message).toBe(RULE_DIAGNOSTIC.message);
  });

  test("determinism: the same result on two runs, including under reordered CB output", () => {
    const diagnostics = [
      SCHEMA_DIAGNOSTIC,
      RULE_DIAGNOSTIC,
      { ...RULE_DIAGNOSTIC, pointer: "/invocations/0/x" },
    ];
    const first = diffConformance(simulated(MISMATCH, diagnostics), simulated(REFERENCE, []));
    const second = diffConformance(simulated(MISMATCH, diagnostics), simulated(REFERENCE, []));
    const reordered = diffConformance(
      simulated(MISMATCH, [...diagnostics].reverse()),
      simulated(REFERENCE, []),
    );
    expect(second).toEqual(first);
    // Reversing CB's reporting order may not reorder the diff. (Duplicate
    // collapsing uses the first entry encountered, so compare the shape, not
    // a finding's `verbatim`, which is identical here.)
    expect(reordered.diffs.map((delta) => [delta.kind, delta.code])).toEqual(
      first.diffs.map((delta) => [delta.kind, delta.code]),
    );
    expect(conformanceDigest(second)).toBe(conformanceDigest(first));
  });

  test("stable sorting: appeared, then unchanged, then cleared, each by code", () => {
    const proposed = simulated(MISMATCH, [
      { ...SCHEMA_DIAGNOSTIC, code: "zeta.rule.two" },
      { ...SCHEMA_DIAGNOSTIC, code: "alpha.rule.one" },
      { ...SCHEMA_DIAGNOSTIC, code: "ERR_SCHEMA" },
    ]);
    const baseline = simulated(REFERENCE, [
      { ...SCHEMA_DIAGNOSTIC, code: "ERR_SCHEMA" },
      { ...SCHEMA_DIAGNOSTIC, code: "beta.rule.three" },
    ]);
    const diff = diffConformance(proposed, baseline);
    expect(diff.diffs.map((delta) => `${delta.kind}:${delta.code}`)).toEqual([
      "rule_appeared:alpha.rule.one",
      "rule_appeared:zeta.rule.two",
      "rule_unchanged:ERR_SCHEMA",
      "rule_cleared:beta.rule.three",
    ]);
    // Counts are what was reported on each side, by code.
    const unchanged = diff.diffs.find((delta) => delta.kind === "rule_unchanged");
    expect(unchanged?.proposedCount).toBe(1);
    expect(unchanged?.baselineCount).toBe(1);
  });

  test("no code is invented: a code appears only if CB reported it, cleared only if the baseline did", () => {
    const diff = diffConformance(simulated(MISMATCH, [RULE_DIAGNOSTIC]), simulated(REFERENCE, []));
    const reported = new Set([RULE_DIAGNOSTIC.code]);
    for (const delta of diff.diffs) {
      expect(reported.has(delta.code)).toBe(true);
      if (delta.kind === "rule_appeared" || delta.kind === "rule_unchanged") {
        for (const finding of delta.findings) {
          expect(finding.code).toBe(delta.code);
          expect(finding.message).toBe(RULE_DIAGNOSTIC.message);
        }
      }
    }
    expect(diff.baseline.codes).toEqual([]);
  });

  test("a rule the reference example reports and the proposal does not is cleared, not accepted", () => {
    const diff = diffConformance(simulated(REFERENCE, []), simulated(REFERENCE, [RULE_DIAGNOSTIC]));
    expect(diff.conformant).toBe(true);
    expect(diff.diffs).toEqual([
      {
        kind: "rule_cleared",
        code: RULE_DIAGNOSTIC.code,
        rule: RULE_DIAGNOSTIC.code,
        proposedCount: 0,
        baselineCount: 1,
        hint: "The reference example reports this; the proposed invocation does not.",
      },
    ]);
  });

  test("an invocation the baseline does not contain is not called a pass", () => {
    const proposed = simulated(
      [{ id: "INVOKE-999", payload_kind: "audio-blob", relations: { target_task: "TASK-ANALYSIS" } }],
      [
        {
          ...RULE_DIAGNOSTIC,
          message:
            'Invocation "INVOKE-999" payload kind "audio-blob" does not match task input kind "dataset-ref".',
        },
      ],
    );
    // A baseline that failed on something else: it never reported this code.
    const baseline = simulated(REFERENCE, [
      { ...SCHEMA_DIAGNOSTIC, code: "ERR_UNKNOWN_REF", message: "boom" },
    ]);
    const diff = diffConformance(proposed, baseline);
    const delta = diff.diffs.find((entry) => entry.kind === "rule_appeared");
    expect(delta?.kind).toBe("rule_appeared");
    if (delta?.kind !== "rule_appeared") return;
    expect(delta.baselineNote).toContain("not comparable under this baseline");
    expect(delta.baselineNote).toContain("INVOKE-999");
    expect(delta.baselineNote).not.toBe("clean");
  });

  test("a baseline that failed on something else does not claim absence is a pass", () => {
    // The reference example is itself dirty (a task-coverage failure), so a
    // code it does not report is not evidence that the rule passed there.
    const proposed = simulated(MISMATCH, [RULE_DIAGNOSTIC]);
    const baseline = simulated(REFERENCE, [
      {
        severity: "error",
        code: "demo.task.missing-invocation",
        file: "contract.yml",
        pointer: "",
        message: 'Task "TASK-ANALYSIS" is not covered by any invocation.',
      },
    ]);
    const diff = diffConformance(proposed, baseline);
    const appeared = diff.diffs.find((delta) => delta.kind === "rule_appeared");
    if (appeared?.kind !== "rule_appeared") throw new Error("expected rule_appeared");
    // Same invocation in both documents, so the coverage note does not apply
    // — and the diff must not pretend the reference was clean either.
    expect(appeared.baselineNote).not.toBe("clean");
    expect(diff.diffs.map((delta) => `${delta.kind}:${delta.code}`)).toEqual([
      "rule_appeared:demo.invocation.payload-kind-mismatch",
      "rule_cleared:demo.task.missing-invocation",
    ]);
  });

  test("an absent invocation document is reported as missing, never as conformance", () => {
    const proposed = simulated(
      [],
      [
        {
          severity: "error",
          code: "ERR_SCHEMA",
          file: "invocation.yml",
          pointer: "/invocations",
          message: "Schema validation failed: The array must not be empty",
        },
      ],
    );
    const diff = diffConformance(proposed, simulated(REFERENCE, []));
    expect(diff.diffs).toEqual([
      {
        kind: "document_missing",
        document: "invocation.yml",
        code: "ERR_SCHEMA",
        message: "Schema validation failed: The array must not be empty",
        hint: diff.diffs[0]?.kind === "document_missing" ? diff.diffs[0].hint : "",
      },
    ]);
    if (diff.diffs[0]?.kind === "document_missing") {
      expect(diff.diffs[0].hint).toContain("at least one proposed invocation");
    }
    expect(diff.conformant).toBe(false);
    expect(diff.limitations.some((line) => line.includes("invocation document is absent"))).toBe(true);
  });

  test("duplicate identical entries are collapsed and counted once", () => {
    const diff = diffConformance(
      simulated(MISMATCH, [RULE_DIAGNOSTIC, { ...RULE_DIAGNOSTIC }]),
      simulated(REFERENCE, []),
    );
    const delta = diff.diffs[0];
    if (delta?.kind !== "rule_appeared") throw new Error("expected rule_appeared");
    expect(delta.proposedCount).toBe(1);
    expect(delta.findings).toHaveLength(2);
  });

  test("same code on both sides with different issues is unchanged, not appeared and not cleared", () => {
    const otherMessage = {
      ...RULE_DIAGNOSTIC,
      message: 'Invocation "INVOKE-002" payload kind "csv" does not match task input kind "dataset-ref".',
    };
    const proposed = simulated(
      [...MISMATCH, { id: "INVOKE-002", payload_kind: "csv", relations: { target_task: "TASK-ANALYSIS" } }],
      [RULE_DIAGNOSTIC, otherMessage],
    );
    const baseline = simulated(
      [
        ...REFERENCE,
        { id: "INVOKE-002", payload_kind: "dataset-ref", relations: { target_task: "TASK-ANALYSIS" } },
      ],
      [RULE_DIAGNOSTIC],
    );
    const diff = diffConformance(proposed, baseline);
    expect(diff.diffs.map((delta) => delta.kind)).toEqual(["rule_unchanged"]);
    const [delta] = diff.diffs as [ConformanceDelta];
    if (delta?.kind !== "rule_unchanged") return;
    expect(delta.identicalMessages).toBe(false);
    expect(delta.findings.map((finding) => finding.message)).toEqual(
      [RULE_DIAGNOSTIC.message, otherMessage.message].sort(),
    );
    expect(diff.conformant).toBe(false);
    expect(diff.limitations.some((line) => line.includes("different issues"))).toBe(true);
  });

  test("empty diagnostics on both sides: an empty diff, not a verdict", () => {
    const diff = diffConformance(simulated(REFERENCE, []), simulated(REFERENCE, []));
    expect(diff.diffs).toEqual([]);
    expect(diff.conformant).toBe(true);
    // Conformance is not acceptance: nothing here mentions a decision.
    expect(JSON.stringify(diff)).not.toContain("accepted");
  });
});

describe("diffConformance rendering", () => {
  test("the human-readable form carries the code, place, message and change", () => {
    const diff = diffConformance(simulated(MISMATCH, [RULE_DIAGNOSTIC]), simulated(REFERENCE, []));
    const explanation = {
      ...diff,
      outcome: diff.outcome,
      reason: diff.outcome === "inconclusive" ? diff.reason : null,
      baselineRef: "task:demo.analysis",
      baselineDescription: "reference",
      baselineFixturePath: "fixtures/contracts/demo-analysis",
      digest: "conformance:sha256:x",
      source: "contract-builder-cli:conformance-diff",
      version: "conformance:cb-diagnostics:v1",
    };
    const text = formatConformance(explanation);
    expect(text).toContain("demo.invocation.payload-kind-mismatch");
    expect(text).toContain("invocation.yml#/invocations/0");
    expect(text).toContain("INVOKE-001");
    expect(text).toContain("audio-blob");
    expect(text).toContain("change:");
  });
});

describe("an unsuccessful run never reads as conformance (audit P1)", () => {
  test("non-zero exit with no diagnostics is inconclusive, not conformant", () => {
    const failedEmpty = rawRun(MISMATCH, { exitCode: 1, blockedBy: "errors", diagnostics: [] });
    expect(failedEmpty.status).toBe("blocked_without_diagnostics");
    const diff = diffConformance(failedEmpty, failedEmpty);
    expect(diff.outcome).toBe("inconclusive");
    expect(diff.conformant).toBe(false);
    if (diff.outcome !== "inconclusive") return;
    expect(diff.reason).toContain("no diagnostic");
    expect(diff.reason).toContain("not a pass");
  });

  test("a blocked build with no diagnostics on the baseline side is inconclusive too", () => {
    const proposed = simulated(MISMATCH, [RULE_DIAGNOSTIC]);
    const baseline = rawRun(REFERENCE, { exitCode: 2, blockedBy: "inputs", diagnostics: [] });
    const diff = diffConformance(proposed, baseline);
    expect(diff.outcome).toBe("inconclusive");
    expect(diff.conformant).toBe(false);
    if (diff.outcome !== "inconclusive") return;
    // The coded delta is still reported as context, but cannot support a verdict.
    expect(diff.diffs.map((delta) => delta.kind)).toEqual(["rule_appeared"]);
    expect(diff.reason).toContain("baseline");
  });

  test("non-zero exit with an unclassified error and no coded deltas is inconclusive", () => {
    // Audit follow-up #1: an error CB cannot attribute to a code must not let an
    // empty coded diff read as conformance.
    const uncoded = rawRun(MISMATCH, {
      exitCode: 1,
      blockedBy: "errors",
      diagnostics: [
        { severity: "error", file: "invocation.yml", pointer: "/invocations/0", message: "opaque" },
      ],
    });
    expect(uncoded.status).toBe("blocked");
    const diff = diffConformance(uncoded, simulated(REFERENCE, []));
    expect(diff.diffs).toEqual([]);
    expect(diff.outcome).toBe("inconclusive");
    expect(diff.conformant).toBe(false);
    if (diff.outcome !== "inconclusive") return;
    expect(diff.reason).toContain("without a CB code");
    expect(diff.reason).toContain("not a pass");
    // Preserved with its location, and not invented into a rule.
    expect(diff.proposed.unclassified).toEqual([
      { severity: "error", file: "invocation.yml", pointer: "/invocations/0", message: "opaque" },
    ]);
    expect(diff.proposed.codes).toEqual([]);
  });

  test("blockedBy with an unclassified error is inconclusive, not conformant", () => {
    const uncoded = rawRun(MISMATCH, {
      exitCode: 1,
      blockedBy: "diagnostics",
      diagnostics: [{ severity: "error", code: undefined, message: "no code from the engine" }],
    });
    const diff = diffConformance(uncoded, simulated(REFERENCE, []));
    expect(diff.outcome).toBe("inconclusive");
    expect(diff.conformant).toBe(false);
  });

  test("an unclassified diagnostic at non-error severity does not block the comparison", () => {
    // Only an ERROR is an unattributable failure; a warning is context.
    const warned = rawRun(MISMATCH, {
      exitCode: 1,
      blockedBy: "errors",
      diagnostics: [{ severity: "warning", message: "deprecated field" }, { ...RULE_DIAGNOSTIC }],
    });
    const diff = diffConformance(warned, simulated(REFERENCE, []));
    expect(diff.outcome).toBe("compared");
    expect(diff.diffs.map((delta) => delta.kind)).toEqual(["rule_appeared"]);
    expect(diff.conformant).toBe(false);
    expect(diff.proposed.unclassified).toEqual([
      { severity: "warning", file: null, pointer: null, message: "deprecated field" },
    ]);
  });

  test("a successful comparison with no unclassified errors keeps conformant: true", () => {
    const clean = diffConformance(simulated(REFERENCE, []), simulated(REFERENCE, []));
    expect(clean.outcome).toBe("compared");
    expect(clean.conformant).toBe(true);
    expect(clean.proposed.unclassified).toEqual([]);
  });

  test("a successful empty diff stays distinguishable from an unexplained failure", () => {
    const clean = diffConformance(simulated(REFERENCE, []), simulated(REFERENCE, []));
    const unexplained = diffConformance(
      rawRun(REFERENCE, { exitCode: 1, blockedBy: "errors", diagnostics: [] }),
      rawRun(REFERENCE, { exitCode: 1, blockedBy: "errors", diagnostics: [] }),
    );
    expect(clean.outcome).toBe("compared");
    expect(clean.conformant).toBe(true);
    expect(unexplained.outcome).toBe("inconclusive");
    expect(unexplained.conformant).toBe(false);
    // The summaries carry the evidence for both, not just the verdict.
    expect(clean.proposed.status).toBe("ok");
    expect(unexplained.proposed.status).toBe("blocked_without_diagnostics");
  });

  test("exit code 0 with blockedBy set is not ok", () => {
    const run = rawRun(REFERENCE, {
      exitCode: 0,
      blockedBy: "diagnostics",
      diagnostics: [SCHEMA_DIAGNOSTIC],
    });
    expect(run.status).toBe("blocked");
  });

  test("a workspace cleanup failure is reported as a limitation, not swallowed (audit follow-up #2)", async () => {
    // The explanation must surface it and must NOT fail: the verdict and the
    // decision it is attached to stay as computed.
    const explanation = await explainConformance(
      { taskRef: "task:demo.analysis", repoRoot: REPO_ROOT, invocations: MISMATCH },
      {
        cbRepoRoot: CB_REPO_ROOT ?? "/dev/null",
        timeoutMs: 60_000,
        materialize: async (request: Parameters<typeof materializeWorkspace>[0]) => {
          const real = await materializeWorkspace(request);
          return {
            workspaceDir: real.workspaceDir,
            cleanup: async () => {
              await real.cleanup();
              throw new Error("injected cleanup failure");
            },
          };
        },
      },
    );
    expect(explanation.outcome).toBe("compared");
    expect(
      explanation.limitations.filter((line) => line.includes("could not be removed")).length,
    ).toBeGreaterThan(0);
  });

  test("a run without a build result is inconclusive", () => {
    const noResult = captureConformanceRun(
      {
        outcome: { kind: "error", reason: "CB stdout is not a single JSON document", raw: null },
        diagnostics: [],
        inputDigest: null,
        cleanupError: null,
      },
      REFERENCE,
    );
    expect(noResult.status).toBe("no_build_result");
    expect(diffConformance(noResult, simulated(REFERENCE, [])).conformant).toBe(false);
  });
});

describe("diagnostics without a CB code are preserved, never grouped as a rule (audit P2)", () => {
  test("a string diagnostic is unclassified, not a rule with an empty code", () => {
    const run = captureConformanceRun(cbResult(["plain text diagnostic"]), MISMATCH);
    const diff = diffConformance(run, simulated(REFERENCE, []));
    expect(diff.proposed.unclassified).toEqual([
      { severity: "error", file: null, pointer: null, message: "plain text diagnostic" },
    ]);
    expect(diff.proposed.codes).toEqual([]);
    // No synthetic rule: no delta may carry an empty code.
    for (const delta of diff.diffs) {
      expect(delta.kind).not.toBe("rule_appeared");
      expect(delta.code.trim()).not.toBe("");
    }
    expect(diff.limitations.some((line) => line.includes("carry no code"))).toBe(true);
  });

  test("a structured diagnostic without a code is unclassified and keeps its location", () => {
    const run = captureConformanceRun(
      cbResult([
        { severity: "warning", file: "invocation.yml", pointer: "/invocations/0", message: "no code here" },
      ]),
      MISMATCH,
    );
    const diff = diffConformance(run, simulated(REFERENCE, []));
    expect(diff.proposed.unclassified).toEqual([
      { severity: "warning", file: "invocation.yml", pointer: "/invocations/0", message: "no code here" },
    ]);
    expect(diff.diffs).toEqual([]);
    // Unclassified diagnostics prevent a clean "conformant" claim only through
    // their absence from rule deltas; they are still surfaced, not dropped.
    expect(
      formatConformance({
        ...diff,
        outcome: diff.outcome,
        reason: null,
        baselineRef: "task:demo.analysis",
        baselineDescription: "reference",
        baselineFixturePath: "fixtures/contracts/demo-analysis",
        digest: "d",
        source: "s",
        version: "v",
      }),
    ).toContain("UNCLASSIFIED");
  });
});

describe("invocation attribution uses whole tokens (audit P2)", () => {
  const overlapping = [
    { id: "INVOKE-0011", payload_kind: "audio-blob", relations: { target_task: "TASK-ANALYSIS" } },
    { id: "INVOKE-001", payload_kind: "audio-blob", relations: { target_task: "TASK-ANALYSIS" } },
  ];

  test("an id that is a prefix of another is not attributed to it", () => {
    const run = simulated(overlapping, [
      { ...RULE_DIAGNOSTIC, message: 'Invocation "INVOKE-001" payload kind "audio-blob" does not match.' },
    ]);
    const diff = diffConformance(run, simulated(REFERENCE, []));
    const appeared = diff.diffs[0];
    if (appeared?.kind !== "rule_appeared") throw new Error("expected rule_appeared");
    expect(appeared.findings[0]?.invocationId).toBe("INVOKE-001");
    expect(appeared.findings[0]?.path).toBe("/invocations/1");
  });

  test("a message naming two invocations is ambiguous: no id is guessed", () => {
    const run = simulated(overlapping, [
      {
        ...RULE_DIAGNOSTIC,
        message: 'Invocations "INVOKE-0011" and "INVOKE-001" conflict.',
      },
    ]);
    const diff = diffConformance(run, simulated(REFERENCE, []));
    const appeared = diff.diffs[0];
    if (appeared?.kind !== "rule_appeared") throw new Error("expected rule_appeared");
    expect(appeared.findings[0]?.invocationId).toBeNull();
    expect(appeared.findings[0]?.path).toBeNull();
    // CB's own message is preserved regardless.
    expect(appeared.findings[0]?.message).toContain("INVOKE-0011");
  });

  test("the shorter id inside a longer one is not attributed to the shorter", () => {
    // Both ids exist: INVOKE-001 (index 0) and INVOKE-0011 (index 1). The
    // message names only the long one. A substring search would match the
    // short id inside it too and take the FIRST match, i.e. the wrong one.
    const run = simulated(
      [
        { id: "INVOKE-001", payload_kind: "dataset-ref", relations: { target_task: "TASK-ANALYSIS" } },
        { id: "INVOKE-0011", payload_kind: "audio-blob", relations: { target_task: "TASK-ANALYSIS" } },
      ],
      [{ ...RULE_DIAGNOSTIC, message: 'Invocation "INVOKE-0011" payload kind "audio-blob" does not match.' }],
    );
    const diff = diffConformance(run, simulated(REFERENCE, []));
    const appeared = diff.diffs[0];
    if (appeared?.kind !== "rule_appeared") throw new Error("expected rule_appeared");
    expect(appeared.findings[0]?.invocationId).toBe("INVOKE-0011");
    expect(appeared.findings[0]?.path).toBe("/invocations/1");
  });

  test("a message naming no invocation reports no id", () => {
    const run = simulated(MISMATCH, [{ ...RULE_DIAGNOSTIC, message: "Some invocation is wrong." }]);
    const diff = diffConformance(run, simulated(REFERENCE, []));
    const appeared = diff.diffs[0];
    if (appeared?.kind !== "rule_appeared") throw new Error("expected rule_appeared");
    expect(appeared.findings[0]?.invocationId).toBeNull();
    expect(appeared.findings[0]?.path).toBeNull();
  });

  test("CB's structured pointer wins over the message", () => {
    const run = simulated(MISMATCH, [
      // Pointer says index 0; the message names an id that does not exist.
      { ...SCHEMA_DIAGNOSTIC, message: 'Invocation "INVOKE-999" fails generic checks' },
    ]);
    const diff = diffConformance(run, simulated(REFERENCE, []));
    const appeared = diff.diffs[0];
    if (appeared?.kind !== "rule_appeared") throw new Error("expected rule_appeared");
    expect(appeared.findings[0]?.invocationId).toBe("INVOKE-001");
    expect(appeared.findings[0]?.path).toBe("/invocations/0/id");
  });
});

describe("profileRuleOf", () => {
  test("profile-shaped codes are rules; engine codes are not", () => {
    expect(profileRuleOf("demo.invocation.payload-kind-mismatch")).toBe(
      "demo.invocation.payload-kind-mismatch",
    );
    expect(profileRuleOf("ERR_SCHEMA")).toBeNull();
    expect(profileRuleOf("ERR_UNKNOWN_REF")).toBeNull();
    expect(profileRuleOf("")).toBeNull();
  });
});

describe("registry baseline invariant", () => {
  test("the registered baseline is the fixture's invocation.yml, structurally", () => {
    const entry = resolveTaskRef("task:demo.analysis");
    const raw = readFileSync(path.join(REPO_ROOT, entry.contractFixturePath, "invocation.yml"), "utf8");
    // Parse the fixture structurally, not by substring: the parser is strict
    // and throws on any shape it does not understand.
    const normalized = parseInvocationYaml(raw).invocations;
    const baseline = (entry.baselineInvocation?.invocations ?? []).map((invocation) => ({
      id: invocation.id,
      payload_kind: invocation.payload_kind,
      relations: { target_task: invocation.relations.target_task },
    }));
    expect(baseline.length).toBeGreaterThan(0);
    expect(normalized).toEqual(baseline);
  });
});

describe("explainConformance (real pinned CB, two --no-write runs)", () => {
  test.skipIf(!CB_AVAILABLE)(
    "demo mismatch: one new rule, located at the invocation, and the same diff twice",
    async () => {
      const request = { taskRef: "task:demo.analysis", repoRoot: REPO_ROOT, invocations: MISMATCH };
      const config = { cbRepoRoot: CB_REPO_ROOT ?? "/dev/null", timeoutMs: 60_000 };
      const first = await explainConformance(request, config);
      const second = await explainConformance(request, config);
      expect(first.outcome).toBe("compared");
      expect(second).toEqual(first);
      if (first.outcome !== "compared") return;
      expect(first.baselineRef).toBe("task:demo.analysis");
      expect(first.baseline.codes).toEqual([]);
      expect(first.proposed.codes.map((code) => code.code)).toEqual([
        "demo.invocation.payload-kind-mismatch",
      ]);
      const delta = first.diffs[0];
      expect(delta?.kind).toBe("rule_appeared");
      if (delta?.kind !== "rule_appeared") return;
      expect(delta.findings[0]?.invocationId).toBe("INVOKE-001");
      expect(delta.findings[0]?.path).toBe("/invocations/0");
      expect(delta.findings[0]?.message).toContain("audio-blob");
      expect(first.conformant).toBe(false);
      expect(formatConformance(first)).toContain("NEW");
    },
  );

  test.skipIf(!CB_AVAILABLE)("the reference invocation against itself: an empty diff", async () => {
    const explanation = await explainConformance(
      { taskRef: "task:demo.analysis", repoRoot: REPO_ROOT, invocations: REFERENCE },
      { cbRepoRoot: CB_REPO_ROOT ?? "/dev/null", timeoutMs: 60_000 },
    );
    expect(explanation.outcome).toBe("compared");
    if (explanation.outcome !== "compared") return;
    expect(explanation.diffs).toEqual([]);
    expect(explanation.conformant).toBe(true);
  });

  test("a run without a build result is unavailable, never a diff", async () => {
    // The adapter classifies a CLI error document as `error`; the explanation
    // must not turn that into an empty diff (which would read as conformance).
    const explanation = await explainConformance(
      { taskRef: "task:demo.analysis", repoRoot: REPO_ROOT, invocations: REFERENCE },
      {
        cbRepoRoot: "/dev/null",
        run: async () => ({
          exitCode: 1,
          stdout: JSON.stringify({
            kind: "error",
            exitCode: 1,
            error: { code: "cli.usage", message: "Unknown argument: --bogus-flag" },
          }),
          stderr: "",
          timedOut: false,
        }),
      },
    );
    expect(explanation.outcome).toBe("unavailable");
    if (explanation.outcome !== "unavailable") return;
    expect(explanation.reason).toContain("cli.usage");
    expect(explanation.diagnostics.some((line) => line.includes("cli.usage"))).toBe(true);
  });

  test("an unknown task has no baseline: unavailable, not an empty diff", async () => {
    const explanation = await explainConformance(
      { taskRef: "task:nope", repoRoot: REPO_ROOT, invocations: REFERENCE },
      {
        cbRepoRoot: "/dev/null",
        run: async () => ({ exitCode: 0, stdout: "{}", stderr: "", timedOut: false }),
      },
    );
    expect(explanation.outcome).toBe("unavailable");
    if (explanation.outcome !== "unavailable") return;
    expect(explanation.baselineRef).toBeNull();
    expect(explanation.reason).toContain("Unknown task_ref");
  });
});
