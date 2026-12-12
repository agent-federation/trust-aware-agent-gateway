// End-to-end demo (Issue #9, Slice 5).
//
// Runs the three scenarios through the real orchestrator: real CB evaluation,
// real UIA proof, fixture-backed Wellknown, frozen policy. No target agent is
// invoked; no authority is issued; no network is used.

import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { FileAuditLedger, verifyChain } from '../src/audit.js';
import { formatConformance } from '../src/conformance.js';
import { evaluateDelegation, type DelegationDecision } from '../src/orchestrator.js';

// The Wellknown fixture bundle is pinned to one observation instant; the demo
// evaluates at that instant so freshness is deterministic and reproducible.
const DEMO_NOW = 1_700_000_000_000;

// Paths are resolved next to this script, so the demo behaves the same from any
// working directory. AUDIT_LEDGER_PATH lets a throwaway run (e.g. a smoke) keep
// data/ untouched.
const REPO_ROOT = path.resolve(import.meta.dir, '..');
const AUDIT_LEDGER_PATH =
  process.env.AUDIT_LEDGER_PATH ?? path.join(REPO_ROOT, 'data', 'audit-demo.jsonl');

const VALID_INVOCATIONS = [
  { id: 'INVOKE-001', payload_kind: 'dataset-ref', relations: { target_task: 'TASK-ANALYSIS' } },
];

const INVALID_INVOCATIONS = [
  { id: 'INVOKE-001', payload_kind: 'audio-blob', relations: { target_task: 'TASK-ANALYSIS' } },
];

/**
 * Issue #25: a rejected contract is explained in CB's own terms — which rule
 * newly fails against the task's reference example, where, and what to change.
 */
function conformanceText(result: DelegationDecision): string {
  if (result.conformance === undefined) {
    return 'conformance: not reported (the contract check did not fail, or no reference is known)';
  }
  if (result.conformance.outcome === 'unavailable') {
    return `conformance: unavailable — ${result.conformance.reason}`;
  }
  return formatConformance(result.conformance);
}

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
  const auditPath = AUDIT_LEDGER_PATH;
  // Every run demonstrates one fresh chain: the demo must not depend on, or
  // grow, a ledger left behind by a previous run.
  mkdirSync(path.dirname(auditPath), { recursive: true });
  writeFileSync(auditPath, '');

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
    { now: DEMO_NOW, auditLedgerPath: auditPath, explainConformance: true },
  );
  console.log(JSON.stringify(summarize(rejected), null, 2));
  console.log('\nWhy the contract was rejected (CB conformance diff vs the reference invocation):');
  console.log(conformanceText(rejected), '\n');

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

  const decisions = [accepted.decision, rejected.decision, needsReview.decision];
  const records = new FileAuditLedger(auditPath).list();
  const chainVerdict = verifyChain(records);
  console.log(
    `Audit trail: ${String(records.length)} decision(s) appended to ${auditPath}; chain ${
      chainVerdict.valid ? 'VERIFIED' : `BROKEN (${chainVerdict.reason} at seq ${String(chainVerdict.firstBadSeq)})`
    }.\n`,
  );
  const expected = ['accepted', 'rejected', 'needs_review'];
  const decisionsMatch = decisions.every((decision, index) => decision === expected[index]);
  const ok = decisionsMatch && chainVerdict.valid && records.length === decisions.length;
  console.log(ok ? 'DEMO PASS: all three outcomes demonstrated.' : 'DEMO FAIL: unexpected decisions.');
  if (!ok) {
    process.exitCode = 1;
  }
}

void main();
