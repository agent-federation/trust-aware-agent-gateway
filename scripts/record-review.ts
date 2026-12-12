// Record an operator verdict on a needs_review decision (Issue #18).
//
// Usage:
//   bun scripts/record-review.ts --target <targetRef> --identity <identityVersionId> \
//     --verdict ACCEPTED|REJECTED --by <principal> \
//     --grounding <assessmentId[,assessmentId...]> --justification "text" \
//     [--store <path>] [--at <epochMs>]
//
// The verdict is validated by the real UIA boundary validator and appended to
// the append-only JSONL store; records are never rewritten.

import path from 'node:path';
import { loadUia } from '../src/adapters/uiaAdapter.js';
import { FileReviewStore, recordOperatorReview } from '../src/reviews.js';

const REPO_ROOT = new URL('..', import.meta.url).pathname;

function arg(name: string): string | undefined {
  const index = process.argv.indexOf(`--${name}`);
  return index >= 0 ? process.argv[index + 1] : undefined;
}

/** A required argument; only call it once the missing-argument check has passed. */
function requiredArg(name: string): string {
  const value = arg(name);
  if (value === undefined) {
    throw new Error(`Missing required argument --${name}`);
  }
  return value;
}

async function main(): Promise<number> {
  const missing = (['target', 'identity', 'verdict', 'by', 'grounding', 'justification'] as const).filter(
    (name) => arg(name) === undefined,
  );
  if (missing.length > 0) {
    console.error(`Missing required arguments: ${missing.map((name) => `--${name}`).join(', ')}`);
    return 64;
  }

  const target = requiredArg('target');
  const identity = requiredArg('identity');
  const verdict = requiredArg('verdict');
  const by = requiredArg('by');
  const grounding = requiredArg('grounding');
  const justification = requiredArg('justification');
  const storePath = arg('store') ?? 'data/operator-reviews.jsonl';
  const at = arg('at') !== undefined ? Number(arg('at')) : Date.now();

  if (verdict !== 'ACCEPTED' && verdict !== 'REJECTED') {
    console.error('--verdict must be ACCEPTED or REJECTED');
    return 64;
  }

  const uia = await loadUia(REPO_ROOT, process.env.GATEWAY_UIA_ROOT ? { uiaRoot: process.env.GATEWAY_UIA_ROOT } : {});
  const entry = recordOperatorReview(
    {
      targetRef: target,
      identityVersionId: identity,
      verdict,
      decidedBy: by,
      decidedAt: at,
      groundingAssessmentIds: grounding.split(',').map((id) => id.trim()).filter((id) => id.length > 0),
      justification,
    },
    uia,
    // Store path is repo-relative or absolute; both are resolved to one path.
    new FileReviewStore(path.isAbsolute(storePath) ? storePath : path.join(REPO_ROOT, storePath)),
  );
  console.log(JSON.stringify(entry, null, 2));
  return 0;
}

process.exitCode = await main();
