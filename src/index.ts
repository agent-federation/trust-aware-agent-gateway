// Public API barrel for the gateway core (Slice 1).
// No CB/UIA imports; adapters arrive in Slices 2–3.

export type {
  ConformanceDelta,
  ConformanceDiff,
  ConformanceExplanation,
  ConformanceFinding,
  ExplainedConformance,
  UnexplainedConformance,
} from "./conformance.js";
export {
  CONFORMANCE_SOURCE,
  CONFORMANCE_VERSION,
  captureConformanceRun,
  conformanceDigest,
  describeDelta,
  diffConformance,
  explainConformance,
  formatConformance,
} from "./conformance.js";
export type { CheckInput } from "./evidence.js";
export { makeCheck } from "./evidence.js";
export type { PolicyEvaluation, PolicyRuleOutcome, RequiredCheck } from "./policy.js";
export { evaluatePolicy, POLICY_PROFILE, POLICY_REVISION, REQUIRED_CHECKS } from "./policy.js";
export type {
  AcceptanceLifecycleState,
  InvocationEntity,
  LifecycleTransitionRule,
  LocalAcceptanceProfile,
  PolicyProfileEntry,
  TargetEntry,
  TaskContractEntry,
} from "./registry.js";
export {
  DISALLOWED_CLAIMS,
  GATEWAY_DOMAIN,
  listTargetRefs,
  listTaskRefs,
  LOCAL_ACCEPTANCE_PROFILE,
  REQUIRED_CLAIMS,
  RegistryResolutionError,
  resolveLocalAcceptanceProfile,
  resolvePolicyProfile,
  resolveTargetRef,
  resolveTaskRef,
  TRUSTED_ASSESSOR,
} from "./registry.js";
export type { Decision, EvidenceCheck, EvidenceStatus } from "./types.js";
export { EVIDENCE_STATUSES, isRequiredStatusDeterminate, isUnestablishableStatus } from "./types.js";
export type { StoredAcceptanceRecord } from "./reviews.js";
export {
  applyAcceptanceLifecycle,
  buildAcceptanceRecord,
  buildLifecycleEvent,
  FileReviewStore,
  lifecyclePolicyFor,
  MemoryReviewStore,
  recordOperatorReview,
  revokeAcceptance,
} from "./reviews.js";
