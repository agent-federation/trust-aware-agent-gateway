// Shared harness for read-only hosted-demo route tests (Issue #146): one
// temp-backed handler so join and discovery tests do not copy the same
// createHandler/options/temp-dir block.

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import type { AdmissionStore } from "../../src/admission.js";
import { createHandler, type DemoServerDeps, type DemoServerOptions } from "../../src/demoServer.js";
import { createJoinRateLimiter } from "../../src/joinRateLimit.js";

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

export interface NoTouchCalls {
  store: number;
  profileFetch: number;
  identityFetch: number;
  evaluate: number;
  persist: number;
}

/**
 * Server wired with probes that count and throw if the route touches the
 * admission store, participant fetches, evaluation or persistence paths.
 * Used by route tests to pin the read-only/no-fetch hard boundary.
 */
export function createNoTouchTestServer(
  options: DemoServerOptions = {},
  now: () => number = () => Date.now(),
): {
  readonly handler: (request: Request) => Promise<Response>;
  readonly cleanUp: () => void;
  readonly calls: NoTouchCalls;
} {
  const calls: NoTouchCalls = { store: 0, profileFetch: 0, identityFetch: 0, evaluate: 0, persist: 0 };
  const throwingStore: AdmissionStore = {
    commit: () => {
      calls.store += 1;
      throw new Error("admission store touched");
    },
    listRecords: () => {
      calls.store += 1;
      throw new Error("admission store touched");
    },
    listEvents: () => {
      calls.store += 1;
      throw new Error("admission store touched");
    },
    listProjections: () => {
      calls.store += 1;
      throw new Error("admission store touched");
    },
    listVisibility: () => {
      calls.store += 1;
      throw new Error("admission store touched");
    },
  };
  const server = createTestDemoServer(options, {
    logger: () => undefined,
    admissionNow: now,
    admissionStore: throwingStore,
    joinRateLimiter: createJoinRateLimiter({ capacity: 100_000 }),
    profileFetch: async () => {
      calls.profileFetch += 1;
      throw new Error("profile fetch attempted");
    },
    identityPublicationFetch: async () => {
      calls.identityFetch += 1;
      throw new Error("identity fetch attempted");
    },
    evaluate: async () => {
      calls.evaluate += 1;
      throw new Error("evaluation attempted");
    },
    persist: () => {
      calls.persist += 1;
      throw new Error("persistence attempted");
    },
  });
  return { ...server, calls };
}
