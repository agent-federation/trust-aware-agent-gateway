// Wellknown live smoke (Issue #9 follow-up, authorized).
//
// Gated by GATEWAY_WELLKNOWN_LIVE=1. Without the flag the script exits
// immediately with a clear message and the core demo stays network-free.
//
// The smoke performs at most two bounded GET requests to the documented API,
// prints the resulting discovery_observation check, and asserts the frozen
// invariant at policy level: whatever the live outcome is (ok, unavailable or
// error), a missing required provenance check still yields needs_review and a
// failed one still yields rejected. Any live outcome is a PASS for the smoke:
// the point is that the decision is never affected by the external service.

import { evaluatePolicy } from '../src/policy.js';
import { evaluateLiveObservation } from '../src/adapters/wellknownLive.js';
import { makeCheck } from '../src/evidence.js';
import type { EvidenceCheck } from '../src/types.js';

async function main(): Promise<number> {
  if (process.env.GATEWAY_WELLKNOWN_LIVE !== '1') {
    console.log('Live Wellknown smoke is disabled. Set GATEWAY_WELLKNOWN_LIVE=1 to opt in.');
    return 0;
  }

  console.log('=== Wellknown live smoke (bounded read, 2 requests max) ===\n');
  const observation = await evaluateLiveObservation(true, 'mcp');
  const summary = {
    status: observation.status,
    source: observation.source,
    diagnostics: observation.diagnostics,
    evidenceRefs: observation.evidenceRefs,
  };
  console.log(JSON.stringify(summary, null, 2));

  // Frozen invariant, checked live: the observation never flips a decision.
  const okRequired = makeCheck({ check: 'contract', status: 'ok', source: 'smoke' });
  const okIdentity = makeCheck({ check: 'identity', status: 'ok', source: 'smoke' });

  const missingProvenance = evaluatePolicy([okRequired, okIdentity, observation]);
  const failedProvenance = evaluatePolicy([
    okRequired,
    okIdentity,
    makeCheck({
      check: 'provenance',
      status: 'failed',
      source: 'smoke',
      diagnostics: ['demonstrable violation (smoke fixture)'],
    }),
    observation,
  ]);

  const invariantsHold =
    missingProvenance.decision === 'needs_review' && failedProvenance.decision === 'rejected';

  console.log(
    `\nLive outcome with missing provenance: ${missingProvenance.decision} (expected needs_review)` +
      `\nLive outcome with failed provenance:  ${failedProvenance.decision} (expected rejected)`,
  );
  if (!invariantsHold) {
    console.log('SMOKE FAIL: the live observation affected a decision.');
    return 1;
  }
  console.log('SMOKE PASS: live observation recorded, decision unaffected.');
  return 0;
}

process.exitCode = await main();
