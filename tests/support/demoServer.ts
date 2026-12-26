// Shared harness for read-only hosted-demo route tests (Issue #146): one
// temp-backed handler so join and discovery tests do not copy the same
// createHandler/options/temp-dir block.

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { createHandler, type DemoServerDeps, type DemoServerOptions } from "../../src/demoServer.js";

export function createTestDemoServer(
  options: DemoServerOptions = {},
  deps: DemoServerDeps = {},
): { handler: (request: Request) => Promise<Response>; cleanUp: () => void } {
  const dir = mkdtempSync(path.join(tmpdir(), "tagw-demo-test-"));
  const handler = createHandler(
    {
      cbRepoRoot: "/pins/contract-builder",
      uiaRoot: "/pins/uia",
      auditLedgerPath: path.join(dir, "audit.jsonl"),
      admissionStoreDir: path.join(dir, "admission"),
      ...options,
    },
    { logger: () => undefined, ...deps },
  );
  return {
    handler,
    cleanUp: () => rmSync(dir, { recursive: true, force: true }),
  };
}
