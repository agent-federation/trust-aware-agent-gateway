// Shared trust-root material for tests (Issue #62).
//
// The operational keys are no longer compiled in: they come from the checked-in
// genesis snapshot. Tests that need "the demo trust root" verify that snapshot
// through the SAME code path production uses instead of hand-copying key ids.
//
// The environment is passed explicitly ("demo") so this helper does not depend
// on GATEWAY_ENVIRONMENT being set in the runner.

import { readFileSync } from "node:fs";
import path from "node:path";
import type { TrustedKey } from "../src/trustRoots.js";
import {
  EMPTY_TRUST_SNAPSHOT_HEAD,
  parseTrustSnapshot,
  type TrustConfigSnapshot,
  type TrustSnapshotVerification,
  verifyTrustSnapshot,
} from "../src/trustSnapshot.js";

export const TEST_REPO_ROOT = path.resolve(import.meta.dir, "..");
/** The instant the demo evaluates at (and the Wellknown fixture is pinned to). */
export const TEST_DEMO_NOW_ISO = "2023-11-14T22:13:20.000Z";

/** The checked-in genesis snapshot, parsed and boundary-validated. */
export function readGenesisSnapshot(): TrustConfigSnapshot {
  return parseTrustSnapshot(
    JSON.parse(readFileSync(path.join(TEST_REPO_ROOT, "fixtures/trust-snapshot.json"), "utf8")),
  );
}

/** Verifies the checked-in genesis snapshot against an empty head. */
export function verifyGenesisSnapshot(evaluationTime: string = TEST_DEMO_NOW_ISO): TrustSnapshotVerification {
  return verifyTrustSnapshot(readGenesisSnapshot(), EMPTY_TRUST_SNAPSHOT_HEAD, evaluationTime, {
    environment: "demo",
  });
}

/**
 * The operational keys the checked-in genesis snapshot carries at the demo
 * instant. Throws (rather than returning []) if the fixture stopped verifying:
 * a test silently running with no keys would "pass" by failing closed.
 */
export function demoTrustKeys(): readonly TrustedKey[] {
  const verification = verifyGenesisSnapshot();
  if (!verification.ok) {
    throw new Error(
      `the checked-in genesis snapshot is not valid in the demo environment: ${verification.code} ${verification.detail}`,
    );
  }
  return verification.keys;
}

export const DEMO_TRUST_KEYS: readonly TrustedKey[] = demoTrustKeys();
