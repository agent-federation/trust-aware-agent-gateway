// Contract Builder adapter (Issue #5, Slice 2).
//
// Runs the real CB CLI (`bun spec/build.ts --spec <temp-workspace> --json
// --no-write`) against a materialized controlled temp workspace and maps the
// actual output to the frozen evidence statuses.
//
// Classification (frozen, verified by spike 2026-12-12, see docs/spike-cb-adapter.md):
// - JSON document with `"kind": "error"`  -> `error`   (CLI cannot produce a build result)
// - build result, exitCode 0, blockedBy null -> `ok`
// - build result, exitCode != 0 or blockedBy -> `failed` (diagnostics preserved verbatim)
// - unparseable stdout / timeout / spawn failure -> `error`
//
// No writes outside the controlled temp workspace; it is always cleaned up.

import { spawn } from "node:child_process";
import { cp, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { makeCheck } from "../evidence.js";
import type { EvidenceCheck } from "../types.js";
import { type CbDiagnosticEntry, diagnosticMessage, parseDiagnostic } from "./cbDiagnostics.js";

export const CB_SOURCE = "contract-builder-cli";
/** Frozen: evaluation runs with --no-write; --check is reserved for artifact comparison. */
export const CB_CONSENT_NOTE =
  "--allow-executable-profile is consent to execute pinned, reviewed profile code, not sandboxing";

export interface CbAdapterConfig {
  /** Contract Builder repository root (contains spec/build.ts). */
  readonly cbRepoRoot: string;
  /** Bun binary to invoke. */
  readonly bunBinary?: string;
  /** Engine entrypoint relative to cbRepoRoot. */
  readonly cbEntry?: string;
  /** Hard timeout for one CB run in milliseconds. */
  readonly timeoutMs?: number;
  /** Injectable runner for tests; defaults to a real process spawn. */
  readonly run?: (command: CbRunCommand) => Promise<CbRunOutput>;
  /** Additional CLI arguments appended verbatim (e.g. to force a usage error in tests). */
  readonly extraArgs?: readonly string[];
  /**
   * Injectable workspace factory for tests (a cleanup failure is otherwise
   * impossible to trigger deterministically without breaking the temp dir).
   */
  readonly materialize?: (request: ContractCheckRequest) => Promise<{
    readonly workspaceDir: string;
    readonly cleanup: () => Promise<void>;
  }>;
}

export interface CbRunCommand {
  readonly file: string;
  readonly args: readonly string[];
  readonly cwd: string;
  readonly timeoutMs: number;
}

export interface CbRunOutput {
  readonly exitCode: number | null;
  readonly stdout: string;
  readonly stderr: string;
  readonly timedOut: boolean;
}

export type CbOutcome =
  | { readonly kind: "ok"; readonly identity: Record<string, unknown> | null; readonly raw: unknown }
  | {
      readonly kind: "failed";
      readonly identity: Record<string, unknown> | null;
      /** The frozen evidence shape: messages only, in CB order. */
      readonly diagnostics: readonly string[];
      /** The same entries as CB reported them (code, file, pointer, message). */
      readonly entries: readonly CbDiagnosticEntry[];
      readonly raw: unknown;
    }
  | { readonly kind: "error"; readonly reason: string; readonly raw: unknown };

/** One CB CLI run, before it is mapped to an evidence check. */
export interface CbRunResult {
  readonly outcome: CbOutcome;
  /** Diagnostic entries for a `failed` run; empty for `ok` and `error`. */
  readonly diagnostics: readonly CbDiagnosticEntry[];
  /** CB's input digest for a completed build; null otherwise. */
  readonly inputDigest: string | null;
  /**
   * Why the controlled temp workspace could not be removed, when it could not.
   * It is not evidence about the contract and does not change the outcome; it
   * is reported so a leaked workspace is visible instead of silent.
   */
  readonly cleanupError: string | null;
}

export interface ContractCheckRequest {
  /** Repo-relative path of the task-contract CB project fixture (e.g. from the registry). */
  readonly contractFixturePath: string;
  /** Repo-relative root used to resolve contractFixturePath. */
  readonly repoRoot: string;
  /** Proposed invocation entities; serialized deterministically into invocation.yml. */
  readonly invocations: readonly {
    readonly id: string;
    readonly payload_kind: string;
    readonly relations: { readonly target_task: string };
  }[];
}

/**
 * Classifies one captured CB output according to the frozen mapping.
 * Pure function; exported for direct unit testing.
 */
export function classifyCbOutput(output: CbRunOutput): CbOutcome {
  if (output.timedOut) {
    return { kind: "error", reason: `CB run exceeded the ${"timeout"} budget and was terminated`, raw: null };
  }
  let document: unknown;
  try {
    document = JSON.parse(output.stdout);
  } catch {
    return {
      kind: "error",
      reason: `CB stdout is not a single JSON document (exit=${String(output.exitCode)})`,
      raw: output.stdout.slice(0, 2000),
    };
  }
  if (
    document !== null &&
    typeof document === "object" &&
    !Array.isArray(document) &&
    (document as Record<string, unknown>).kind === "error"
  ) {
    const error = (document as Record<string, unknown>).error as Record<string, unknown> | undefined;
    const code = typeof error?.code === "string" ? error.code : "unknown";
    const message = typeof error?.message === "string" ? error.message : "";
    return { kind: "error", reason: `CB error document ${code}: ${message}`, raw: document };
  }
  const record = document as Record<string, unknown> | null;
  if (
    record === null ||
    typeof record !== "object" ||
    Array.isArray(record) ||
    typeof record.exitCode !== "number"
  ) {
    return {
      kind: "error",
      reason: "CB stdout JSON is neither an error document nor a build result",
      raw: document,
    };
  }
  const diagnostics = Array.isArray(record.diagnostics)
    ? (record.diagnostics as unknown[]).map((diagnostic) => diagnosticMessage(diagnostic))
    : [];
  const entries = Array.isArray(record.diagnostics)
    ? (record.diagnostics as unknown[]).map((diagnostic) => parseDiagnostic(diagnostic))
    : [];
  const identity =
    record.identity !== null && typeof record.identity === "object" && !Array.isArray(record.identity)
      ? (record.identity as Record<string, unknown>)
      : null;
  if (record.exitCode === 0 && record.blockedBy === null) {
    return { kind: "ok", identity, raw: document };
  }
  return { kind: "failed", identity, diagnostics, entries, raw: document };
}

function defaultRunner(command: CbRunCommand): Promise<CbRunOutput> {
  return new Promise((resolve) => {
    const child = spawn(command.file, [...command.args], { cwd: command.cwd });
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGKILL");
    }, command.timeoutMs);
    child.stdout.on("data", (chunk: Buffer) => {
      stdout += chunk.toString();
    });
    child.stderr.on("data", (chunk: Buffer) => {
      stderr += chunk.toString();
    });
    child.on("error", (error: Error) => {
      clearTimeout(timer);
      resolve({ exitCode: null, stdout, stderr: `${stderr}\n${error.message}`.trim(), timedOut: false });
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ exitCode: code, stdout, stderr, timedOut });
    });
  });
}

/**
 * Materializes the controlled temp workspace: a copy of the task-contract
 * fixture plus the proposed invocation serialized as deterministic JSON text
 * (JSON is valid YAML 1.2, which the CB yaml adapter accepts).
 */
export async function materializeWorkspace(
  request: ContractCheckRequest,
): Promise<{ readonly workspaceDir: string; readonly cleanup: () => Promise<void> }> {
  const fixtureSource = path.resolve(request.repoRoot, request.contractFixturePath);
  const workspaceDir = await mkdtemp(path.join(tmpdir(), "tagw-contract-"));
  try {
    await cp(fixtureSource, workspaceDir, { recursive: true });
    const invocationDocument = { invocations: request.invocations.map((invocation) => ({ ...invocation })) };
    await writeFile(
      path.join(workspaceDir, "invocation.yml"),
      `${JSON.stringify(invocationDocument, null, 2)}\n`,
    );
  } catch (error) {
    // A half-populated workspace is never handed out: remove what was created
    // so a failed copy cannot leave a partial project behind in the temp dir.
    await rm(workspaceDir, { recursive: true, force: true });
    throw error;
  }
  return {
    workspaceDir,
    cleanup: async () => {
      await rm(workspaceDir, { recursive: true, force: true });
    },
  };
}

/** Maps one completed CB run to the frozen contract evidence check. */
export function contractCheckFromRun(run: CbRunResult, evidenceRef: string): EvidenceCheck {
  const outcome = run.outcome;
  if (outcome.kind === "ok") {
    return makeCheck({
      check: "contract",
      status: "ok",
      source: CB_SOURCE,
      diagnostics: [],
      evidenceRefs: [evidenceRef],
    });
  }
  if (outcome.kind === "failed") {
    return makeCheck({
      check: "contract",
      status: "failed",
      source: CB_SOURCE,
      diagnostics: outcome.diagnostics,
      evidenceRefs: [evidenceRef],
    });
  }
  return makeCheck({
    check: "contract",
    status: "error",
    source: CB_SOURCE,
    diagnostics: [outcome.reason],
  });
}

/**
 * Runs one real CB evaluation on a controlled temp workspace and returns the
 * raw run. Always cleans up the workspace, including on failure; a spawn
 * exception is classified as an `error` outcome, never as a failure.
 */
export async function runCbEvaluation(
  request: ContractCheckRequest,
  config: CbAdapterConfig,
): Promise<CbRunResult> {
  const runner = config.run ?? defaultRunner;
  const timeoutMs = config.timeoutMs ?? 30_000;
  // Materialization runs before the try block: a failure here (no temp space,
  // missing fixture, unwritable file) is an `error` outcome like any other, not
  // an exception that unwinds the caller. Materialize itself cleans up a
  // partially created workspace.
  let workspace: { readonly workspaceDir: string; readonly cleanup: () => Promise<void> };
  try {
    workspace = await (config.materialize ?? materializeWorkspace)(request);
  } catch (error) {
    return {
      outcome: {
        kind: "error",
        reason: `CB workspace could not be materialized: ${error instanceof Error ? error.message : String(error)}`,
        raw: null,
      },
      diagnostics: [],
      inputDigest: null,
      cleanupError: null,
    };
  }
  // Assigned by the body; cleanup runs after it and may report on the result.
  let result: CbRunResult;
  let cleanupError: string | null = null;
  try {
    const output = await runner({
      file: config.bunBinary ?? "bun",
      args: [
        config.cbEntry ?? "spec/build.ts",
        "--spec",
        workspace.workspaceDir,
        "--json",
        "--no-write",
        // Consent to execute the pinned, reviewed demo profile; not sandboxing.
        "--allow-executable-profile",
        "--renderer-module",
        path.join(workspace.workspaceDir, "profile", "renderer.ts"),
        ...(config.extraArgs ?? []),
      ],
      cwd: config.cbRepoRoot,
      timeoutMs,
    });
    const outcome = classifyCbOutput(output);
    result = {
      outcome,
      diagnostics: outcome.kind === "failed" ? outcome.entries : [],
      inputDigest: inputDigestOf(outcome),
      cleanupError: null,
    };
  } catch (error) {
    result = {
      outcome: { kind: "error", reason: error instanceof Error ? error.message : String(error), raw: null },
      diagnostics: [],
      inputDigest: null,
      cleanupError: null,
    };
  }
  // Cleanup must neither throw past a classified outcome nor be swallowed: the
  // outcome stands, and a failed removal is reported on the run.
  try {
    await workspace.cleanup();
  } catch (error) {
    cleanupError = `Controlled temp workspace could not be removed: ${
      error instanceof Error ? error.message : String(error)
    }`;
  }
  return cleanupError === null ? result : { ...result, cleanupError };
}

/** CB's identity digest for a completed build; it is CB's build identity, not evidence. */
function inputDigestOf(outcome: CbOutcome): string | null {
  if (outcome.kind === "error") {
    return null;
  }
  const digest = outcome.identity?.inputDigest;
  return typeof digest === "string" ? digest : null;
}

/**
 * Runs one real CB evaluation and maps it to a normalized evidence check.
 * Always cleans up the temp workspace, including on failure.
 */
export async function runContractCheck(
  request: ContractCheckRequest,
  config: CbAdapterConfig,
): Promise<EvidenceCheck> {
  const run = await runCbEvaluation(request, config);
  return contractCheckFromRun(run, request.contractFixturePath);
}

/**
 * Resolves the Contract Builder checkout location by walking up from the
 * repository root until a sibling `contract-builder` checkout is found (works
 * from main checkouts and from `.agents/worktrees/*`). Returns `null` when no
 * checkout exists; tests then skip integration runs instead of guessing.
 */
export function defaultCbRepoRoot(repoRoot: string): string | null {
  let current = path.resolve(repoRoot);
  for (let level = 0; level < 6; level += 1) {
    const candidate = path.join(current, "contract-builder");
    try {
      // Synchronous existence check for the engine entrypoint.
      // eslint-disable-next-line no-undef
      if (Bun.file(path.join(candidate, "spec", "build.ts")).size > 0) {
        return candidate;
      }
    } catch {
      // Not found at this level; keep walking up.
    }
    const parent = path.dirname(current);
    if (parent === current) {
      return null;
    }
    current = parent;
  }
  return null;
}
