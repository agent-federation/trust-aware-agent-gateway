// End-to-end demo (Issue #9, Slice 5).
//
// Runs the three scenarios through the real orchestrator: real CB evaluation,
// real UIA proof, fixture-backed Wellknown, frozen policy. No target agent is
// invoked; no authority is issued; no network is used.

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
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

  // Issue #24: the optional demo.strict.local_acceptance profile. Scenario 4
  // records one operator acceptance for the partially verified target through
  // the real UIA boundary validator, then shows the profile upgrading an
  // insufficient provenance to ok — and revoking it back to needs_review via
  // the real UIA lifecycle (applyLifecycle under the profile's explicit
  // policy). demo.strict scenarios above are untouched.
  const reviewPath = path.join(
    path.dirname(auditPath),
    'operator-reviews-demo.jsonl',
  );
  writeFileSync(reviewPath, '');
  const uiaRoot =
    process.env.GATEWAY_UIA_ROOT ??
    (await import('../src/adapters/uiaAdapter.js')).defaultUiaRoot(REPO_ROOT);
  const profileOutcomes: string[] = [];
  let scenarios4and5ok = true;
  if (typeof uiaRoot !== 'string') {
    // The five-scenario demo is the acceptance run: without the pinned UIA
    // checkout scenarios 4-5 cannot run, and a skipped scenario must never
    // count as DEMO PASS.
    console.error('DEMO FAIL: no UIA checkout found; scenarios 4-5 cannot be demonstrated.');
    process.exitCode = 1;
    return;
  }
  {
    const { loadUia } = await import('../src/adapters/uiaAdapter.js');
    const { FileReviewStore, recordOperatorReview, revokeAcceptance } = await import('../src/reviews.js');
    const { LOCAL_ACCEPTANCE_PROFILE } = await import('../src/registry.js');
    const uia = await loadUia(REPO_ROOT, { uiaRoot });
    const partialAssessments = (
      JSON.parse(readFileSync(path.join(REPO_ROOT, 'fixtures/targets/demo-analysis-agent-partial.json'), 'utf8')) as {
        assessments: { assessment_id: string }[];
      }
    ).assessments;
    const entry = recordOperatorReview(
      {
        targetRef: 'target:demo.analysis-agent-partial',
        identityVersionId: 'idv:demo.analysis-agent@1',
        verdict: 'ACCEPTED',
        decidedBy: 'operator:demo.human',
        decidedAt: DEMO_NOW,
        groundingAssessmentIds: partialAssessments.map((assessment) => assessment.assessment_id),
        justification: 'Human review: operator confirmed lineage continuity out-of-band.',
      },
      uia,
      new FileReviewStore(reviewPath),
    );
    const profileConfig = {
      now: DEMO_NOW,
      auditLedgerPath: auditPath,
      reviewStorePath: reviewPath,
      ...(process.env.GATEWAY_CB_ROOT === undefined ? {} : { cbRepoRoot: process.env.GATEWAY_CB_ROOT }),
      uiaRoot,
    };
    const profileRequest = {
      taskRef: 'task:demo.analysis',
      targetRef: 'target:demo.analysis-agent-partial',
      invocations: VALID_INVOCATIONS,
      policyProfile: 'demo.strict.local_acceptance',
    };

    console.log('Scenario 4: demo.strict.local_acceptance — operator record upgrades needs_review (expected: accepted)');
    const upgraded = await evaluateDelegation(profileRequest, profileConfig);
    console.log(JSON.stringify(summarize(upgraded), null, 2), '\n');

    console.log('Scenario 5: the same record revoked via the UIA lifecycle (expected: needs_review)');
    revokeAcceptance(new FileReviewStore(reviewPath), entry.acceptanceId, uia, LOCAL_ACCEPTANCE_PROFILE, {
      reason: 'demo revocation: the operator withdrew the acceptance',
      effectiveAt: DEMO_NOW + 60_000,
    });
    const revoked = await evaluateDelegation(profileRequest, profileConfig);
    console.log(JSON.stringify(summarize(revoked), null, 2), '\n');

    // The profile scenarios append two audited decisions; record them so the
    // final audit-count check below stays exact.
    profileOutcomes.push(upgraded.decision, revoked.decision);
    scenarios4and5ok =
      upgraded.decision === 'accepted' &&
      upgraded.policyProfile === 'demo.strict.local_acceptance' &&
      revoked.decision === 'needs_review' &&
      revoked.policyProfile === 'demo.strict.local_acceptance';
  }

  // Issue #26: the gateway checks its OWN policy. Every scenario above already
  // ran with this check in place — this prints what it found, because a check
  // nobody sees is indistinguishable from no check.
  console.log('Policy contract (Issue #26): the gateway checks its own rulebook');
  console.log(
    `  declared policy: ${String(accepted.policyContract?.status)} ` +
      `(digest ${String(accepted.policyContract?.digest).slice(0, 23)}…, revision ${String(accepted.policyContract?.revision)})`,
  );
  console.log('  compared: profile, revision, required rules, status vocabulary, dominance, optional evidence');
  console.log('  a disagreement would cap every verdict at needs_review — never rejected\n');

  // Issue #57: signed assessor verdicts. Two assessors with their OWN pinned
  // keys sign opposing outcomes for the same claim about the same target. The
  // gateway verifies both and reports the disagreement without picking a winner.
  const verdictConfig = {
    now: DEMO_NOW,
    auditLedgerPath: auditPath,
    ...(process.env.GATEWAY_CB_ROOT === undefined ? {} : { cbRepoRoot: process.env.GATEWAY_CB_ROOT }),
    ...(typeof uiaRoot === 'string' ? { uiaRoot } : {}),
  };
  const verdictRequest = {
    taskRef: 'task:demo.analysis',
    targetRef: 'target:demo.analysis-agent',
    invocations: VALID_INVOCATIONS,
    policyProfile: 'demo.strict',
  };

  console.log('Scenario 6: two assessors sign supporting verdicts (expected: both established)');
  const twoSupporting = await evaluateDelegation(verdictRequest, {
    ...verdictConfig,
    assessorVerdictPaths: [
      'fixtures/verdicts/assessor-a-identity-binding.json',
      'fixtures/verdicts/assessor-a-provenance-lineage.json',
      'fixtures/verdicts/assessor-b-provenance-lineage.json',
    ],
  });
  for (const verdict of twoSupporting.assessorVerdicts ?? []) {
    console.log(
      `  ${verdict.assessorId} / ${verdict.claim} = ${verdict.claimOutcome}: ` +
        `signature ${verdict.signatureStatus}, key ${verdict.authorization}, subject ${verdict.subjectBinding}, established ${String(verdict.established)}`,
    );
  }
  console.log(`  disagreements: ${String((twoSupporting.assessorDisagreement ?? []).length)}\n`);

  console.log(
    'Scenario 7: the two assessors CONTRADICT each other on identity-binding (expected: established disagreement, no winner)',
  );
  const disagreeing = await evaluateDelegation(verdictRequest, {
    ...verdictConfig,
    assessorVerdictPaths: [
      'fixtures/verdicts/assessor-a-identity-binding.json',
      'fixtures/verdicts/assessor-b-identity-binding.json',
    ],
  });
  for (const verdict of disagreeing.assessorVerdicts ?? []) {
    console.log(
      `  ${verdict.assessorId} / ${verdict.claim} = ${verdict.claimOutcome}: ` +
        `signature ${verdict.signatureStatus}, key ${verdict.authorization}, subject ${verdict.subjectBinding}, established ${String(verdict.established)}`,
    );
  }
  for (const disagreement of disagreeing.assessorDisagreement ?? []) {
    console.log(
      `  disagreement on ${disagreement.claim}: ${disagreement.state}; ` +
        `supports [${disagreement.supporters.join(', ')}] vs contradicts [${disagreement.contradictors.join(', ')}]; ` +
        `winner ${disagreement.winner}`,
    );
  }
  const disagreementStatement =
    (disagreeing.limitations.find((line) => line.includes('does not decide which assessor is authoritative')) ??
      '');
  console.log(`  ${disagreementStatement}\n`);

  // Asserted, not just printed: a scenario that only logs cannot fail.
  const scenario67ok =
    (twoSupporting.assessorVerdicts ?? []).length === 3 &&
    (twoSupporting.assessorVerdicts ?? []).every((verdict) => verdict.established === true) &&
    (twoSupporting.assessorDisagreement ?? []).length === 0 &&
    (disagreeing.assessorVerdicts ?? []).length === 2 &&
    (disagreeing.assessorVerdicts ?? []).every(
      (verdict) => verdict.established === true && verdict.signatureStatus === 'valid',
    ) &&
    disagreeing.assessorDisagreement?.length === 1 &&
    disagreeing.assessorDisagreement[0]?.state === 'established' &&
    disagreeing.assessorDisagreement[0]?.winner === 'none' &&
    disagreementStatement.length > 0 &&
    // The verdicts are supplementary: adding them must not change the decision
    // the same request produced in scenario 1.
    disagreeing.decision === accepted.decision &&
    twoSupporting.decision === accepted.decision;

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
  const policyContractOk = accepted.policyContract?.status === 'verified';
  const ok =
    policyContractOk &&
    decisionsMatch &&
    chainVerdict.valid &&
    records.length === decisions.length + profileOutcomes.length + 2 &&
    scenarios4and5ok &&
    scenario67ok;
  console.log(
    ok
      ? 'DEMO PASS: all seven scenarios demonstrated (five decisions + two assessor-verdict scenarios), with the policy contract verified.'
      : 'DEMO FAIL: unexpected decisions, verdict outcomes, or an unverified policy contract.',
  );
  if (!ok) {
    process.exitCode = 1;
  }
}

void main();
