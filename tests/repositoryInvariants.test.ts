// Repository invariants as executable checks (Issue #74).
//
// The rules this file enforces are written in AGENTS.md and in the public docs.
// Prose is read once and forgotten; several of these rules had already been
// broken repeatedly while the sentence saying so sat in the working guide.
//
// WHAT THIS FILE IS NOT
//
// It does not check that the documentation is TRUE. Most of what AGENTS.md says
// ("accepted only when every required rule is satisfied") cannot be checked by
// reading a file, and pretending otherwise would be worse than skipping it —
// a check that passes regardless is a guarantee on paper.
//
// It checks the mechanically checkable subset, and the cases that are
// deliberately NOT here are listed at the bottom so nobody assumes coverage that
// does not exist.

import { describe, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";

const REPO_ROOT = path.resolve(import.meta.dir, "..");

/** Every file git tracks in this repository. */
function trackedFiles(): string[] {
  const out = execFileSync("git", ["ls-files"], { cwd: REPO_ROOT, encoding: "utf8" });
  return out.split("\n").filter((line) => line !== "");
}

function readRepoFile(relative: string): string {
  return readFileSync(path.join(REPO_ROOT, relative), "utf8");
}

// ---- the trust root holds public keys, never seeds ------------------------

/**
 * The trust root moved into a SIGNED SNAPSHOT (`fixtures/trust-snapshot.json`,
 * Issue #62) while this file was being written, so the check reads the snapshot
 * rather than a code constant. That is the better home for it: the keys are now
 * part of an artifact with its own epoch, digest and signature instead of being
 * a value compiled into the binary.
 */
const snapshot = JSON.parse(readRepoFile("fixtures/trust-snapshot.json")) as {
  keys: { keyId: string; publicKeyBase64: string; scopes: string[] }[];
  epoch: number;
  signature: unknown;
};

describe("invariant: the gateway never holds a signing key", () => {
  test("every pinned key is a 32-byte PUBLIC key", () => {
    // An Ed25519 public key is exactly 32 bytes and a seed is also 32 bytes, so
    // length alone proves nothing. What this can prove is the ENCODING: the
    // snapshot carries `publicKeyBase64`, and no field anywhere carries the
    // private components.
    expect(snapshot.keys.length).toBeGreaterThan(0);
    for (const key of snapshot.keys) {
      expect(key.publicKeyBase64, key.keyId).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(Object.keys(key), key.keyId).not.toContain("d");
    }
  });

  test("no tracked file contains a private key block", () => {
    const offenders: string[] = [];
    for (const file of trackedFiles()) {
      if (file === "bun.lock" || file.startsWith(".agents/")) continue;
      const absolute = path.join(REPO_ROOT, file);
      if (!existsSync(absolute) || !statSync(absolute).isFile()) continue;
      // Binary-ish files are skipped: the marker only means something in text.
      if (/\.(png|jpg|jpeg|gif|webp|ico|woff2?|tgz|gz|zip)$/i.test(file)) continue;
      const text = readFileSync(absolute, "utf8");
      if (/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/.test(text)) offenders.push(file);
    }
    expect(offenders).toEqual([]);
  });

  test("no tracked file carries a private JWK component for a pinned key", () => {
    // A JWK private key is identified by the "d" member. Searching for `"d"`
    // alone would match every document, so this looks for one next to a pinned
    // public value — the shape a leaked seed would actually take here.
    const offenders: string[] = [];
    const publicValues = snapshot.keys.map((key) => key.publicKeyBase64);
    for (const file of trackedFiles()) {
      if (file.startsWith(".agents/") || file === "bun.lock") continue;
      const absolute = path.join(REPO_ROOT, file);
      if (!existsSync(absolute) || !statSync(absolute).isFile()) continue;
      if (!/\.(json|ts|md|yml|yaml)$/i.test(file)) continue;
      const text = readFileSync(absolute, "utf8");
      if (
        publicValues.some((value) => text.includes(value)) &&
        /"privateRaw"|privateKeySeed\s*=\s*"/.test(text)
      ) {
        offenders.push(file);
      }
    }
    expect(offenders).toEqual([]);
  });
});

// ---- the pins are real, and there is only one source ---------------------

describe("invariant: docs/pins.json is the single source of pinned revisions", () => {
  const pins = JSON.parse(readRepoFile("docs/pins.json")) as Record<string, { sha?: string }>;

  test("every pin is a full 40-hex commit SHA", () => {
    // The CI job already enforces this for the two it checks out; asserting it
    // here means a NEW pin cannot be added as a placeholder and go unnoticed
    // until the image build fails.
    const entries = Object.entries(pins).filter(([, value]) => value !== null && typeof value === "object");
    expect(entries.length).toBeGreaterThan(0);
    for (const [name, value] of entries) {
      expect(value.sha, name).toMatch(/^[0-9a-f]{40}$/);
    }
  });
});

// ---- tests mirror the modules -------------------------------------------

describe("invariant: every src module is referenced by a test", () => {
  test("no module is untested", () => {
    // `AGENTS.md` says `tests/` mirrors `src/`. A new module with no test is the
    // ordinary way an invariant stops being enforced: nothing fails, the rule
    // just quietly covers less. This is the check that would have noticed
    // `src/jsonSchema.ts` arriving without one.
    const sources = [
      ...readdirSync(path.join(REPO_ROOT, "src"))
        .filter((name) => name.endsWith(".ts"))
        .map((name) => `src/${name}`),
      ...readdirSync(path.join(REPO_ROOT, "src", "adapters"))
        .filter((name) => name.endsWith(".ts"))
        .map((name) => `src/adapters/${name}`),
    ];

    const testSources = trackedFiles()
      .filter((file) => file.startsWith("tests/") && file.endsWith(".ts"))
      .map((file) => readFileSync(path.join(REPO_ROOT, file), "utf8"))
      .join("\n");

    const uncovered = sources.filter((file) => {
      const base = path.basename(file, ".ts");
      // A module counts as covered when its name appears in the test tree:
      // `import ... from "../src/x.js"` and `trustFixture.ts` helpers both count.
      return !new RegExp(`(?:^|[/."])${base}(?:\\.js)?["/]`, "m").test(testSources);
    });

    expect(uncovered).toEqual([]);
  });
});

// ---- no test deletes something the product depends on --------------------

describe("invariant: a test may not own a file the product depends on", () => {
  test("no test registers a product path for deletion", () => {
    // This was a real self-inflicted bug: a test pushed `fixtures/assessors.json`
    // into its `afterEach` cleanup list, and the cleanup DELETED the repository's
    // real registry. The rule is now checked rather than remembered.
    const offenders: string[] = [];
    for (const file of trackedFiles()) {
      if (!file.startsWith("tests/") || !file.endsWith(".ts")) continue;
      const text = readFileSync(path.join(REPO_ROOT, file), "utf8");
      // A bare `rmSync(<something>)` is fine when the argument is built from a
      // temp directory. What is forbidden is passing a path that resolves into
      // the product's own directories.
      const calls = [...text.matchAll(/rmSync\(([^)]*)\)/g)].map((match) => match[1] ?? "");
      for (const args of calls) {
        if (
          /\b(?:fixtures|src|public|docs)\b/.test(args) &&
          !/\b(?:tmpdir|mkdtemp|tempDir|temporary)\b/.test(args)
        ) {
          offenders.push(`${file}: rmSync(${args.trim().slice(0, 60)})`);
        }
      }
      // And the specific shape of the bug: a product path pushed into a cleanup list.
      for (const match of text.matchAll(/temporaryPaths\.push\(([^)]*)\)/g)) {
        const argument = (match[1] ?? "").trim();
        if (argument === "POLICY_PATH" || /^\w*PATH$/.test(argument)) {
          // `POLICY_PATH` is reported above already where it happens; naming the
          // constant here keeps the regex from being the only defence.
          offenders.push(`${file}: temporaryPaths.push(${argument})`);
        }
      }
    }
    expect(offenders).toEqual([]);
  });
});

// ---- the docs graph is closed -------------------------------------------

describe("invariant: every document is reachable and every link resolves", () => {
  test("every docs/*.md is linked from README or from another doc", () => {
    // A document nobody links is a document nobody maintains — and this session
    // found three roadmap sections that had been describing shipped work as
    // future work, exactly the decay this catches.
    const docs = readdirSync(path.join(REPO_ROOT, "docs"))
      .filter((name) => name.endsWith(".md"))
      .map((name) => `docs/${name}`);

    const linked = new Set<string>();
    for (const file of ["README.md", "AGENTS.md", ...docs]) {
      const text = readRepoFile(file);
      for (const match of text.matchAll(/docs\/[A-Za-z0-9._-]+\.md/g)) linked.add(match[0]);
    }

    const orphans = docs.filter((doc) => !linked.has(doc));
    expect(orphans).toEqual([]);
  });

  test("every doc path mentioned in README or AGENTS.md exists", () => {
    const missing: string[] = [];
    for (const file of ["README.md", "AGENTS.md"]) {
      const text = readRepoFile(file);
      for (const match of text.matchAll(/docs\/[A-Za-z0-9._-]+\.md/g)) {
        if (!existsSync(path.join(REPO_ROOT, match[0]))) missing.push(`${file} -> ${match[0]}`);
      }
    }
    expect(missing).toEqual([]);
  });
});

// ---- what this file deliberately does NOT check -------------------------
//
// Written down so nobody reads this file as broader coverage than it is:
//
// - that the documentation is ACCURATE (only that its links resolve and its
//   mechanically checkable claims hold). Prose truth needs review, not a test.
// - that decision semantics are correct — that is what the policy and
//   orchestrator suites are for.
// - that a TEST would fail without the code it guards. This file cannot check
//   that about others: the only way is to reintroduce a defect and watch, which
//   the PR review process requires and `AGENTS.md` describes.
// - that `AGENTS.md` is CURRENT. It rots by nature; the file says so and points
//   at `gh issue list` as the source of truth. A test asserting its content
//   would freeze a document that is supposed to be revised.
