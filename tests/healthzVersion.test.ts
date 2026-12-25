// `/healthz` must report the package version (Issue #126).
//
// The endpoint used to answer from a second hard-coded constant, which
// release-please did not bump: the deployed build reported 0.1.0 while the
// package was already 0.2.0, and nothing caught the drift. The first test is
// that drift detector; the second proves the route serves the same value.

import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { createHandler, DEMO_SERVER_VERSION } from "../src/demoServer.js";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const PACKAGE_VERSION = (
  JSON.parse(readFileSync(path.join(REPO_ROOT, "package.json"), "utf8")) as { version: string }
).version;

const temporaryDirs: string[] = [];
afterEach(() => {
  while (temporaryDirs.length > 0) {
    const dir = temporaryDirs.pop();
    if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
  }
});

function handler() {
  const dir = mkdtempSync(path.join(tmpdir(), "tagw-healthz-"));
  temporaryDirs.push(dir);
  return createHandler({
    cbRepoRoot: "/pins/contract-builder",
    uiaRoot: "/pins/uia",
    auditLedgerPath: path.join(dir, "audit-demo.jsonl"),
    admissionStoreDir: path.join(dir, "admission"),
  });
}

describe("healthz reports the deployed package version", () => {
  test("the server constant follows package.json", () => {
    expect(DEMO_SERVER_VERSION).toBe(PACKAGE_VERSION);
  });

  test("GET /healthz serves the package version next to the liveness status", async () => {
    const response = await handler()(new Request("http://localhost:8080/healthz"));
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      status: "ok",
      version: PACKAGE_VERSION,
      in_flight: 0,
    });
  });
});
