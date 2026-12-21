// Local operator path for the participant admission store (Issue #87).
//
// This is the LOCAL list/revoke path: it reads or appends lifecycle events in
// the acceptance store directly and is never exposed as an unauthenticated
// HTTP route by the hosted demo. It does not hold a signing key or mint any
// credential/token.
//
// Usage:
//   bun scripts/admission.ts list [--store <dir>]
//   bun scripts/admission.ts revoke --id <acceptanceId> --reason "why" \
//     [--evidence <ref[,ref...]>] [--store <dir>] [--uia-root <path>] [--at <epochMs>]

import path from "node:path";
import {
  AdmissionRegistry,
  acceptanceViews,
  DEFAULT_ADMISSION_STORE_DIR,
  FileAdmissionStore,
} from "../src/admission.js";
import { defaultUiaRoot, loadUia } from "../src/adapters/uiaAdapter.js";

const REPO_ROOT = path.resolve(import.meta.dir, "..");

function arg(name: string): string | undefined {
  const index = process.argv.indexOf(`--${name}`);
  return index >= 0 ? process.argv[index + 1] : undefined;
}

function usage(): void {
  console.error(
    "Usage: bun scripts/admission.ts list [--store <dir>]\n" +
      '       bun scripts/admission.ts revoke --id <acceptanceId> --reason "why" [--evidence <ref,ref>] [--store <dir>] [--uia-root <path>] [--at <epochMs>]',
  );
}

async function main(): Promise<number> {
  const command = process.argv[2];
  const storeDir = arg("store") ?? DEFAULT_ADMISSION_STORE_DIR;
  if (command === "list") {
    try {
      const views = acceptanceViews(new FileAdmissionStore(storeDir));
      console.log(JSON.stringify({ acceptances: views }, null, 2));
      return 0;
    } catch {
      console.error("The local acceptance store could not be read.");
      return 1;
    }
  }
  if (command === "revoke") {
    const acceptanceId = arg("id");
    const reason = arg("reason");
    if (acceptanceId === undefined || reason === undefined) {
      console.error("Missing required arguments: --id and --reason");
      usage();
      return 64;
    }
    const at = arg("at") !== undefined ? Number(arg("at")) : Date.now();
    if (!Number.isFinite(at)) {
      console.error("--at must be a finite epoch millisecond value");
      return 64;
    }
    const uiaRoot = arg("uia-root") ?? process.env.GATEWAY_UIA_ROOT ?? defaultUiaRoot(REPO_ROOT);
    if (uiaRoot === null) {
      console.error("UIA checkout not found; set GATEWAY_UIA_ROOT or pass --uia-root");
      return 66;
    }
    const evidence = arg("evidence")?.split(",").filter((ref) => ref.length > 0);
    try {
      const uia = await loadUia(REPO_ROOT, { uiaRoot });
      const registry = new AdmissionRegistry({
        store: new FileAdmissionStore(storeDir),
        uia,
        now: () => at,
      });
      const outcome = await registry.revoke({
        acceptance_id: acceptanceId,
        reason,
        ...(evidence === undefined ? {} : { evidence_refs: evidence }),
      });
      console.log(JSON.stringify(outcome, null, 2));
      return outcome.ok ? 0 : 1;
    } catch {
      console.error("The local revocation could not be completed.");
      return 1;
    }
  }
  usage();
  return 64;
}

process.exitCode = await main();
