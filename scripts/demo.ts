// End-to-end demo (Issue #9, Slice 5).
//
// Runs the three scenarios through the real orchestrator: real CB evaluation,
// real UIA proof, fixture-backed Wellknown, frozen policy. No target agent is
// invoked; no authority is issued; no network is used.

import { FileAuditLedger, verifyChain } from '../src/audit.js';
import { evaluateDelegation, type DelegationDecision } from '../src/orchestrator.js';

// The Wellknown fixture bundle is pinned to one observation instant; the demo
// evaluates at that instant so freshness is deterministic and reproducible.
const DEMO_NOW = 1_700_000_000_000;

const VALID_INVOCATIONS = [
  { id: 'INVOKE-001', payload_kind: 'dataset-ref', relations: { target_task: 'TASK-ANALYSIS' } },
];

const INVALID_INVOCATIONS = [
  { id: 'INVOKE-001', payload_kind: 'audio-blob', relations: { target_task: 'TASK-ANALYSIS' } },
];

function summarize(result: DelegationDecision): Record<string, unknown> {
  return {
    decision: result.decision,
    decisionId: result.decisionId,
    taskRef: result.taskRef,
    targetRef: result.targetRef,
    policy: `${result.policyProfile}@${result.policyRevision}`,
    checks: result.checks.map((check) => ({ check: check.check, status: check.status, source: check.source })),
    reasons: result.reasons,
    limitations: result.limitations,
    resolutionErrors: result.resolutionErrors,
  };
}

async function main(): Promise<void> {
  console.log('=== Trust-aware Agent Gateway demo (demo.strict v0.1) ===\n');
  const auditPath = 'data/audit-demo.jsonl';

  console.log('Scenario 1: valid delegation (expected: accepted)');
  const accepted = await evaluateDelegation(
    {
      taskRef: 'task:demo.analysis',
      targetRef: 'target:demo.analysis-agent',
      invocations: VALID_INVOCATIONS,
      policyProfile: 'demo.strict',
    },
    { now: DEMO_NOW, auditLedgerPath: auditPath },
  );
  console.log(JSON.stringify(summarize(accepted), null, 2), '\n');

  console.log('Scenario 2: invalid contract input (expected: rejected)');
  const rejected = await evaluateDelegation(
    {
      taskRef: 'task:demo.analysis',
      targetRef: 'target:demo.analysis-agent',
      invocations: INVALID_INVOCATIONS,
      policyProfile: 'demo.strict',
    },
    { now: DEMO_NOW, auditLedgerPath: auditPath },
  );
  console.log(JSON.stringify(summarize(rejected), null, 2), '\n');

  console.log('Scenario 3: insufficient evidence (expected: needs_review)');
  const needsReview = await evaluateDelegation(
    {
      taskRef: 'task:demo.analysis',
      targetRef: 'target:demo.analysis-agent-insufficient',
      invocations: VALID_INVOCATIONS,
      policyProfile: 'demo.strict',
      includeWellknownObservation: true,
    },
    { now: DEMO_NOW, auditLedgerPath: auditPath },
  );
  console.log(JSON.stringify(summarize(needsReview), null, 2), '\n');

  const ledger = new FileAuditLedger(auditPath);
  const chainVerdict = verifyChain(ledger.list());
  console.log(
    `Audit trail: ${String(ledger.list().length)} decision(s) appended to ${auditPath}; chain ${chainVerdict.valid ? 'VERIFIED' : 'BROKEN'}.\n`,
  );
  const decisions = [accepted.decision, rejected.decision, needsReview.decision];
  const expected = ['accepted', 'rejected', 'needs_review'];
  const ok = decisions.every((decision, index) => decision === expected[index]) && chainVerdict.valid;
  console.log(ok ? 'DEMO PASS: all three outcomes demonstrated.' : 'DEMO FAIL: unexpected decisions.');
  if (!ok) {
    process.exitCode = 1;
  }
}

void main();
