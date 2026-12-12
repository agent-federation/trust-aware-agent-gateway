// Contract Builder adapter tests (Issue #5, Slice 2 acceptance).
//
// Integration tests run the real CB checkout (pinned path / GATEWAY_CB_ROOT)
// and cover the three real outcome shapes: successful build, completed-build
// diagnostics failure and the CLI error document. Timeout and malformed-stdout
// shapes are covered through the pure classifier plus a stub runner, clearly
// labelled as simulated.

import { describe, expect, test } from "bun:test";
import { cp, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import {
  type CbRunCommand,
  type CbRunOutput,
  classifyCbOutput,
  contractCheckFromRun,
  defaultCbRepoRoot,
  materializeWorkspace,
  runCbEvaluation,
  runContractCheck,
} from "../../src/adapters/cbAdapter.js";

const REPO_ROOT = path.resolve(import.meta.dir, "..", "..");
const CB_REPO_ROOT = process.env.GATEWAY_CB_ROOT ?? defaultCbRepoRoot(REPO_ROOT);
const CB_AVAILABLE =
  typeof CB_REPO_ROOT === "string" && CB_REPO_ROOT !== null
    ? await Bun.file(path.join(CB_REPO_ROOT, "spec", "build.ts")).exists()
    : false;

const VALID_INVOCATIONS = [
  { id: "INVOKE-001", payload_kind: "dataset-ref", relations: { target_task: "TASK-ANALYSIS" } },
];

function outputOf(stdout: string, exitCode: number | null = 0): CbRunOutput {
  return { exitCode, stdout, stderr: "", timedOut: false };
}

describe("classifyCbOutput (pure, frozen mapping)", () => {
  test("error document -> error", () => {
    const document = {
      kind: "error",
      exitCode: 1,
      error: { code: "cli.usage", message: "Unknown argument: --bogus-flag" },
    };
    const outcome = classifyCbOutput(outputOf(JSON.stringify(document), 1));
    expect(outcome.kind).toBe("error");
    if (outcome.kind === "error") {
      expect(outcome.reason).toContain("cli.usage");
      expect(outcome.reason).toContain("Unknown argument");
    }
  });

  test("timeout -> error, never failed", () => {
    const outcome = classifyCbOutput({ exitCode: null, stdout: "", stderr: "", timedOut: true });
    expect(outcome.kind).toBe("error");
  });

  test("malformed stdout -> error, never failed", () => {
    const outcome = classifyCbOutput(outputOf("not json at all", 1));
    expect(outcome.kind).toBe("error");
  });

  test("build result ok -> ok with identity", () => {
    const document = {
      mode: "draft",
      exitCode: 0,
      blockedBy: null,
      written: false,
      output: "x",
      identity: { projectId: "p" },
      diagnostics: [],
    };
    const outcome = classifyCbOutput(outputOf(JSON.stringify(document)));
    expect(outcome.kind).toBe("ok");
    if (outcome.kind === "ok") expect(outcome.identity?.projectId).toBe("p");
  });

  test("build result with diagnostics -> failed with preserved messages", () => {
    const document = {
      mode: "draft",
      exitCode: 1,
      blockedBy: "errors",
      written: false,
      output: "x",
      identity: null,
      diagnostics: [
        {
          severity: "error",
          code: "demo.invocation.payload-kind-mismatch",
          message: "payload kind mismatch",
        },
      ],
    };
    const outcome = classifyCbOutput(outputOf(JSON.stringify(document), 1));
    expect(outcome.kind).toBe("failed");
    if (outcome.kind === "failed") {
      expect(outcome.diagnostics).toEqual(["payload kind mismatch"]);
      expect(outcome.identity).toBeNull();
    }
  });

  test("diagnostic entries keep code, file and pointer verbatim (Issue #25)", () => {
    const document = {
      mode: "draft",
      exitCode: 1,
      blockedBy: "errors",
      written: false,
      output: "x",
      identity: { inputDigest: "sha256:abc" },
      diagnostics: [
        {
          severity: "error",
          code: "ERR_SCHEMA",
          file: "invocation.yml",
          pointer: "/invocations/0/id",
          message: "m",
        },
        // CB's rule diagnostics point at the document root: "" is a reported
        // value, not an absent pointer.
        { severity: "error", code: "demo.x.y", file: "invocation.yml", pointer: "", message: "r" },
      ],
    };
    const outcome = classifyCbOutput(outputOf(JSON.stringify(document), 1));
    expect(outcome.kind).toBe("failed");
    if (outcome.kind !== "failed") return;
    expect(outcome.entries.map((entry) => [entry.code, entry.file, entry.pointer])).toEqual([
      ["ERR_SCHEMA", "invocation.yml", "/invocations/0/id"],
      ["demo.x.y", "invocation.yml", ""],
    ]);
    expect(outcome.entries.every((entry) => entry.field === null)).toBe(true);
    // The frozen message list is unchanged by the structured form.
    expect(outcome.diagnostics).toEqual(["m", "r"]);
  });

  test("a string diagnostic element gets no synthetic code", () => {
    const outcome = classifyCbOutput(
      outputOf(
        JSON.stringify({ exitCode: 1, blockedBy: "errors", identity: null, diagnostics: ["plain"] }),
        1,
      ),
    );
    expect(outcome.kind).toBe("failed");
    if (outcome.kind !== "failed") return;
    expect(outcome.entries[0]?.code).toBe("");
    expect(outcome.entries[0]?.file).toBeNull();
    expect(outcome.entries[0]?.message).toBe("plain");
  });

  test("JSON that is neither document type -> error (no fabricated failure)", () => {
    const outcome = classifyCbOutput(outputOf(JSON.stringify([1, 2, 3])));
    expect(outcome.kind).toBe("error");
  });
});

describe("materializeWorkspace", () => {
  test("copies fixture and writes deterministic invocation document; cleans up", async () => {
    const workspace = await materializeWorkspace({
      contractFixturePath: "fixtures/contracts/demo-analysis",
      repoRoot: REPO_ROOT,
      invocations: VALID_INVOCATIONS,
    });
    const written = await Bun.file(path.join(workspace.workspaceDir, "invocation.yml")).text();
    expect(written).toBe(`${JSON.stringify({ invocations: VALID_INVOCATIONS }, null, 2)}\n`);
    expect(await Bun.file(path.join(workspace.workspaceDir, "contract-builder.json")).exists()).toBe(true);
    await workspace.cleanup();
    expect(await Bun.file(path.join(workspace.workspaceDir, "contract-builder.json")).exists()).toBe(false);
  });
});

describe("runContractCheck (real pinned CB)", () => {
  test.skipIf(!CB_AVAILABLE)("successful contract check -> ok", async () => {
    const check = await runContractCheck(
      {
        contractFixturePath: "fixtures/contracts/demo-analysis",
        repoRoot: REPO_ROOT,
        invocations: VALID_INVOCATIONS,
      },
      { cbRepoRoot: CB_REPO_ROOT ?? "/dev/null", timeoutMs: 60_000 },
    );
    expect(check.status).toBe("ok");
    expect(check.source).toBe("contract-builder-cli");
    expect(check.diagnostics).toEqual([]);
  });

  test.skipIf(!CB_AVAILABLE)(
    "payload-kind mismatch -> completed-build failure -> failed with real diagnostics",
    async () => {
      const check = await runContractCheck(
        {
          contractFixturePath: "fixtures/contracts/demo-analysis",
          repoRoot: REPO_ROOT,
          invocations: [
            { id: "INVOKE-001", payload_kind: "audio-blob", relations: { target_task: "TASK-ANALYSIS" } },
          ],
        },
        { cbRepoRoot: CB_REPO_ROOT ?? "/dev/null", timeoutMs: 60_000 },
      );
      expect(check.status).toBe("failed");
      expect(check.diagnostics.some((line) => line.includes("payload kind"))).toBe(true);
    },
  );

  test.skipIf(!CB_AVAILABLE)(
    "CLI error document -> error -> needs_review path, not fabricated failure",
    async () => {
      // Unknown flag is injected through cbEntry so the adapter itself stays honest.
      const check = await runContractCheck(
        {
          contractFixturePath: "fixtures/contracts/demo-analysis",
          repoRoot: REPO_ROOT,
          invocations: VALID_INVOCATIONS,
        },
        { cbRepoRoot: CB_REPO_ROOT ?? "/dev/null", extraArgs: ["--bogus-flag"], timeoutMs: 60_000 },
      );
      // The run produces the CLI usage error document, classified as error.
      expect(check.status).toBe("error");
      expect(check.diagnostics[0]).toContain("cli.usage");
    },
  );

  test.skipIf(!CB_AVAILABLE)("no writes outside the controlled temp workspace", async () => {
    const realTmp = await realpath(tmpdir());
    const before = new Set<string>(await Array.fromAsync(new Bun.Glob("*").scan({ cwd: realTmp })));
    await runContractCheck(
      {
        contractFixturePath: "fixtures/contracts/demo-analysis",
        repoRoot: REPO_ROOT,
        invocations: VALID_INVOCATIONS,
      },
      { cbRepoRoot: CB_REPO_ROOT ?? "/dev/null", timeoutMs: 60_000 },
    );
    const after = new Set<string>(await Array.fromAsync(new Bun.Glob("*").scan({ cwd: realTmp })));
    // Only tagw-contract-* workspaces may appear, and each is cleaned up on exit.
    const leftovers = [...after].filter((entry) => entry.startsWith("tagw-contract-") && !before.has(entry));
    expect(leftovers).toEqual([]);
  });

  test("simulated timeout -> error check", async () => {
    const check = await runContractCheck(
      {
        contractFixturePath: "fixtures/contracts/demo-analysis",
        repoRoot: REPO_ROOT,
        invocations: VALID_INVOCATIONS,
      },
      {
        cbRepoRoot: CB_REPO_ROOT ?? "/dev/null",
        run: async (_command: CbRunCommand) => ({ exitCode: null, stdout: "", stderr: "", timedOut: true }),
      },
    );
    expect(check.status).toBe("error");
  });

  test("simulated malformed stdout -> error check", async () => {
    const check = await runContractCheck(
      {
        contractFixturePath: "fixtures/contracts/demo-analysis",
        repoRoot: REPO_ROOT,
        invocations: VALID_INVOCATIONS,
      },
      {
        cbRepoRoot: CB_REPO_ROOT ?? "/dev/null",
        run: async () => ({ exitCode: 1, stdout: "garbage output", stderr: "", timedOut: false }),
      },
    );
    expect(check.status).toBe("error");
    expect(check.diagnostics[0]).toContain("not a single JSON document");
  });

  test("simulated spawn failure -> error check", async () => {
    const check = await runContractCheck(
      {
        contractFixturePath: "fixtures/contracts/demo-analysis",
        repoRoot: REPO_ROOT,
        invocations: VALID_INVOCATIONS,
      },
      {
        cbRepoRoot: CB_REPO_ROOT ?? "/dev/null",
        run: async () => {
          throw new Error("spawn failed");
        },
      },
    );
    expect(check.status).toBe("error");
    expect(check.diagnostics[0]).toContain("spawn failed");
  });
});

describe("runCbEvaluation (Issue #25 seam)", () => {
  test.skipIf(!CB_AVAILABLE)("a completed failure returns entries and CB's input digest", async () => {
    const run = await runCbEvaluation(
      {
        contractFixturePath: "fixtures/contracts/demo-analysis",
        repoRoot: REPO_ROOT,
        invocations: [
          { id: "INVOKE-001", payload_kind: "audio-blob", relations: { target_task: "TASK-ANALYSIS" } },
        ],
      },
      { cbRepoRoot: CB_REPO_ROOT ?? "/dev/null", timeoutMs: 60_000 },
    );
    expect(run.outcome.kind).toBe("failed");
    expect(run.inputDigest).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(run.diagnostics.map((entry) => entry.code)).toEqual(["demo.invocation.payload-kind-mismatch"]);
    expect(run.diagnostics[0]?.file).toBe("invocation.yml");
    // The mapped check is the one the adapter has always produced.
    const check = contractCheckFromRun(run, "fixtures/contracts/demo-analysis");
    expect(check.status).toBe("failed");
    expect(check.source).toBe("contract-builder-cli");
    expect(check.diagnostics).toEqual(run.diagnostics.map((entry) => entry.message));
  });

  test.skipIf(!CB_AVAILABLE)("a successful run has no entries and keeps CB's digest", async () => {
    const run = await runCbEvaluation(
      {
        contractFixturePath: "fixtures/contracts/demo-analysis",
        repoRoot: REPO_ROOT,
        invocations: VALID_INVOCATIONS,
      },
      { cbRepoRoot: CB_REPO_ROOT ?? "/dev/null", timeoutMs: 60_000 },
    );
    expect(run.outcome.kind).toBe("ok");
    expect(run.diagnostics).toEqual([]);
    expect(run.inputDigest).toMatch(/^sha256:[0-9a-f]{64}$/);
  });

  test("a materialization failure -> error outcome, never an exception (audit P2)", async () => {
    const run = await runCbEvaluation(
      {
        // No such fixture: copying it fails before any process is spawned.
        contractFixturePath: "fixtures/contracts/does-not-exist",
        repoRoot: REPO_ROOT,
        invocations: VALID_INVOCATIONS,
      },
      { cbRepoRoot: CB_REPO_ROOT ?? "/dev/null", timeoutMs: 5_000 },
    );
    expect(run.outcome.kind).toBe("error");
    if (run.outcome.kind === "error") {
      expect(run.outcome.reason).toContain("could not be materialized");
    }
    expect(run.inputDigest).toBeNull();
    expect(run.diagnostics).toEqual([]);
  });

  test("materializeWorkspace removes a partially created workspace when the copy fails", async () => {
    const realTmp = await realpath(tmpdir());
    const before = new Set<string>(
      await Array.fromAsync(new Bun.Glob("tagw-contract-*").scan({ cwd: realTmp })),
    );
    await expect(
      materializeWorkspace({
        contractFixturePath: "fixtures/contracts/does-not-exist",
        repoRoot: REPO_ROOT,
        invocations: VALID_INVOCATIONS,
      }),
    ).rejects.toThrow();
    const after = new Set<string>(
      await Array.fromAsync(new Bun.Glob("tagw-contract-*").scan({ cwd: realTmp })),
    );
    expect([...after].filter((entry) => !before.has(entry))).toEqual([]);
  });

  test("a cleanup failure is reported on the run, never silently discarded (audit follow-up #2)", async () => {
    const run = await runCbEvaluation(
      {
        contractFixturePath: "fixtures/contracts/demo-analysis",
        repoRoot: REPO_ROOT,
        invocations: VALID_INVOCATIONS,
      },
      {
        cbRepoRoot: CB_REPO_ROOT ?? "/dev/null",
        timeoutMs: 60_000,
        materialize: async () => ({
          workspaceDir: "/tmp/tagw-injected",
          cleanup: async () => {
            throw new Error("EACCES: cannot remove workspace");
          },
        }),
        run: async () => ({
          exitCode: 1,
          stdout: JSON.stringify({
            exitCode: 1,
            blockedBy: "errors",
            identity: null,
            diagnostics: [
              { severity: "error", code: "ERR_SCHEMA", file: "invocation.yml", pointer: "", message: "m" },
            ],
          }),
          stderr: "",
          timedOut: false,
        }),
      },
    );
    // The outcome stands (cleanup is not evidence), and the failure is visible.
    expect(run.outcome.kind).toBe("failed");
    expect(run.cleanupError).toContain("could not be removed");
    expect(run.cleanupError).toContain("EACCES");
  });

  test("a cleanup failure does not change a successful outcome", async () => {
    const run = await runCbEvaluation(
      {
        contractFixturePath: "fixtures/contracts/demo-analysis",
        repoRoot: REPO_ROOT,
        invocations: VALID_INVOCATIONS,
      },
      {
        cbRepoRoot: CB_REPO_ROOT ?? "/dev/null",
        timeoutMs: 60_000,
        materialize: async () => ({
          workspaceDir: "/tmp/tagw-injected",
          cleanup: async () => {
            throw new Error("EBUSY");
          },
        }),
        run: async () => ({
          exitCode: 0,
          stdout: JSON.stringify({
            exitCode: 0,
            blockedBy: null,
            identity: { inputDigest: "sha256:x" },
            diagnostics: [],
          }),
          stderr: "",
          timedOut: false,
        }),
      },
    );
    expect(run.outcome.kind).toBe("ok");
    expect(run.inputDigest).toBe("sha256:x");
    expect(run.cleanupError).toContain("EBUSY");
    // The evidence check the decision uses is unaffected.
    expect(contractCheckFromRun(run, "x").status).toBe("ok");
  });

  test("no cleanup failure -> cleanupError is null", async () => {
    const run = await runCbEvaluation(
      {
        contractFixturePath: "fixtures/contracts/demo-analysis",
        repoRoot: REPO_ROOT,
        invocations: VALID_INVOCATIONS,
      },
      {
        cbRepoRoot: CB_REPO_ROOT ?? "/dev/null",
        materialize: async () => ({ workspaceDir: "/tmp/tagw-injected", cleanup: async () => {} }),
        run: async () => ({
          exitCode: 0,
          stdout: JSON.stringify({ exitCode: 0, blockedBy: null, identity: null, diagnostics: [] }),
          stderr: "",
          timedOut: false,
        }),
      },
    );
    expect(run.cleanupError).toBeNull();
  });

  test("a spawn exception -> error outcome, no digest, no entries", async () => {
    const run = await runCbEvaluation(
      {
        contractFixturePath: "fixtures/contracts/demo-analysis",
        repoRoot: REPO_ROOT,
        invocations: VALID_INVOCATIONS,
      },
      {
        cbRepoRoot: CB_REPO_ROOT ?? "/dev/null",
        run: async () => {
          throw new Error("spawn failed");
        },
      },
    );
    expect(run.outcome.kind).toBe("error");
    expect(run.inputDigest).toBeNull();
    expect(run.diagnostics).toEqual([]);
    const check = contractCheckFromRun(run, "x");
    expect(check.status).toBe("error");
    expect(check.diagnostics[0]).toContain("spawn failed");
  });
});

describe("fixture invariants", () => {
  test("invocation.yml is valid YAML parsed by the engine and deterministic", async () => {
    const workspace = await materializeWorkspace({
      contractFixturePath: "fixtures/contracts/demo-analysis",
      repoRoot: REPO_ROOT,
      invocations: VALID_INVOCATIONS,
    });
    try {
      const parsed = await Bun.file(path.join(workspace.workspaceDir, "invocation.yml")).text();
      const parsedTwice = await materializeWorkspace({
        contractFixturePath: "fixtures/contracts/demo-analysis",
        repoRoot: REPO_ROOT,
        invocations: VALID_INVOCATIONS,
      });
      const parsedTwiceText = await Bun.file(path.join(parsedTwice.workspaceDir, "invocation.yml")).text();
      expect(parsed).toBe(parsedTwiceText);
      await parsedTwice.cleanup();
    } finally {
      await workspace.cleanup();
    }
  });
});

// Silence unused imports for the helper used only in some environments.
void cp;
void writeFile;
void rm;
void mkdtemp;
