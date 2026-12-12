// Revoke an operator acceptance record (Issue #24, UIA §9 lifecycle).
//
// Usage:
//   bun scripts/revoke-acceptance.ts --id <acceptanceId> \
//     --reason "why the acceptance is revoked" [--store <path>] [--at <epochMs>] \
//     [--evidence <ref[,ref...]>]
//
// The transition goes through the pinned UIA library's applyLifecycle under
// the demo.strict.local_acceptance profile's explicit transition policy; the
// updated lifecycle state is appended to the append-only store (records are
// never rewritten). A REVOKED record is NOT_APPLICABLE for every later
// delegation evaluation and can never upgrade provenance again.

import path from 'node:path';
import { defaultUiaRoot, loadUia } from '../src/adapters/uiaAdapter.js';
import { LOCAL_ACCEPTANCE_PROFILE } from '../src/registry.js';
import { FileReviewStore, revokeAcceptance } from '../src/reviews.js';

const REPO_ROOT = new URL('..', import.meta.url).pathname;

function arg(name: string): string | undefined {
  const index = process.argv.indexOf(`--${name}`);
  return index >= 0 ? process.argv[index + 1] : undefined;
}

async function main(): Promise<number> {
  const missing = (['id', 'reason'] as const).filter((name) => arg(name) === undefined);
  if (missing.length > 0) {
    console.error(`Missing required arguments: ${missing.map((name) => `--${name}`).join(', ')}`);
    console.error(
      'Usage: bun scripts/revoke-acceptance.ts --id <acceptanceId> --reason "why" [--store <path>] [--at <epochMs>] [--evidence <ref,ref>]',
    );
    return 64;
  }
  const acceptanceId = arg('id') as string;
  const reason = arg('reason') as string;
  const storePath = arg('store') ?? path.join(REPO_ROOT, 'data/operator-reviews.jsonl');
  const at = arg('at') !== undefined ? Number(arg('at')) : Date.now();
  const evidence = arg('evidence')?.split(',').filter((ref) => ref.length > 0);

  const uiaRoot = arg('uia-root') ?? defaultUiaRoot(REPO_ROOT);
  if (uiaRoot === null) {
    console.error('UIA checkout not found; set GATEWAY_UIA_ROOT or pass --uia-root');
    return 66;
  }
  const uia = await loadUia(REPO_ROOT, { uiaRoot });

  try {
    const result = revokeAcceptance(new FileReviewStore(storePath), acceptanceId, uia, LOCAL_ACCEPTANCE_PROFILE, {
      reason,
      effectiveAt: Number.isFinite(at) ? at : Date.now(),
      ...(evidence === undefined ? {} : { evidenceRefs: evidence }),
    });
    console.log(
      `REVOKED: ${acceptanceId} (${result.previousState} → ${result.state}); store: ${storePath}`,
    );
    return 0;
  } catch (error) {
    console.error(`Revocation failed: ${error instanceof Error ? error.message : String(error)}`);
    return 1;
  }
}

process.exitCode = await main();
