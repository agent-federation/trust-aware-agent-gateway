// Signed trust-config snapshots (Issue #62).
//
// These tests protect the load-bearing distinction of the feature: a snapshot
// is a DECLARATION of which operational keys are active, and only a pinned,
// authentic, chain-continuous, fresh one may change what the gateway trusts.
// Every failure must yield NO keys and a structured code — never a fallback.
//
// The authority and operational key pairs are generated per test run: the
// repository ships public halves only, so a test that must produce a VERIFYING
// signature generates its own. Nothing secret lands on disk, and the signed
// fixture is the only document that uses the checked-in demo authority.

import { afterEach, describe, expect, test } from "bun:test";
import { generateKeyPairSync } from "node:crypto";
import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { defaultCbRepoRoot } from "../src/adapters/cbAdapter.js";
import { defaultUiaRoot } from "../src/adapters/uiaAdapter.js";
import { FileAuditLedger, readTrustSnapshotHeadFromLedger, verifyChain } from "../src/audit.js";
import { createHandler, MAX_TRUST_SNAPSHOT_BYTES } from "../src/demoServer.js";
import { evaluateDelegation } from "../src/orchestrator.js";
import { authorizeKey, type SnapshotAuthorityKey } from "../src/trustRoots.js";
import {
  DEFAULT_TRUST_SNAPSHOT_VALIDITY_MS,
  dssePae,
  EMPTY_TRUST_SNAPSHOT_HEAD,
  loadTrustSnapshotRuntime,
  parseTrustSnapshot,
  parseTrustSnapshotText,
  resolveTrustSnapshot,
  signTrustSnapshot,
  TRUST_SNAPSHOT_GENESIS_DIGEST,
  TRUST_SNAPSHOT_SCHEMA,
  type TrustConfigSnapshot,
  TrustSnapshotError,
  type TrustSnapshotHead,
  type TrustSnapshotKey,
  type TrustSnapshotPayload,
  type TrustSnapshotRuntime,
  trustSnapshotDigest,
  trustSnapshotTimesForNewEpoch,
  verifyTrustSnapshot,
} from "../src/trustSnapshot.js";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const NOW = "2023-11-14T22:13:20.000Z";
const DEMO_NOW_MS = 1_700_000_000_000;
const CB_ROOT = process.env.GATEWAY_CB_ROOT ?? defaultCbRepoRoot(REPO_ROOT);
const UIA_ROOT = process.env.GATEWAY_UIA_ROOT ?? defaultUiaRoot(REPO_ROOT);
const INTEGRATION = CB_ROOT !== null && UIA_ROOT !== null;
const integrationTest = INTEGRATION ? test : test.skip;

const temporaryDirs: string[] = [];
afterEach(() => {
  while (temporaryDirs.length > 0) {
    const dir = temporaryDirs.pop();
    if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
  }
});

function tempDirInsideRepo(): string {
  const dir = mkdtempSync(path.join(REPO_ROOT, ".trust-snapshot-test-"));
  temporaryDirs.push(dir);
  return dir;
}

function keyPair(): { publicKeyRaw: string; seed: Uint8Array } {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKeyRaw: (publicKey.export({ format: "jwk" }) as { x: string }).x,
    seed: new Uint8Array(Buffer.from((privateKey.export({ format: "jwk" }) as { d: string }).d, "base64url")),
  };
}

// One authority for the whole file. Deterministic within a run; the private half
// exists only in memory.
const AUTHORITY_PAIR = keyPair();
const AUTHORITY: SnapshotAuthorityKey = {
  keyId: "test:snapshot-authority",
  publicKeyRaw: AUTHORITY_PAIR.publicKeyRaw,
  environment: "demo",
  description: "test snapshot authority",
};
const OPERATIONAL_PAIR = keyPair();

const VERIFY_OPTIONS = { authorityKeys: [AUTHORITY], environment: "demo" as const };

function keyEntry(overrides: Partial<TrustSnapshotKey> = {}): TrustSnapshotKey {
  return {
    keyId: "demo:test-key",
    owner: "domain:test.owner",
    algorithm: "ed25519",
    publicKeyBase64: OPERATIONAL_PAIR.publicKeyRaw,
    scopes: ["target-evidence"],
    notBefore: "2023-01-01T00:00:00.000Z",
    notAfter: "2030-01-01T00:00:00.000Z",
    ...overrides,
  };
}

function payload(overrides: Partial<TrustSnapshotPayload> = {}): TrustSnapshotPayload {
  return {
    schema: TRUST_SNAPSHOT_SCHEMA,
    epoch: 1,
    previous_snapshot_digest: TRUST_SNAPSHOT_GENESIS_DIGEST,
    issued_at: "2023-11-01T00:00:00.000Z",
    expires_at: "2035-01-01T00:00:00.000Z",
    keys: [keyEntry()],
    revoked_key_ids: [],
    ...overrides,
  };
}

function signed(overrides: Partial<TrustSnapshotPayload> = {}): TrustConfigSnapshot {
  return signTrustSnapshot(payload(overrides), AUTHORITY.keyId, AUTHORITY_PAIR.seed);
}

function headOf(snapshot: TrustConfigSnapshot): TrustSnapshotHead {
  return { epoch: snapshot.epoch, digest: trustSnapshotDigest(snapshot) };
}

function verify(
  snapshot: TrustConfigSnapshot,
  head: TrustSnapshotHead = EMPTY_TRUST_SNAPSHOT_HEAD,
  evaluationTime: string = NOW,
) {
  return verifyTrustSnapshot(snapshot, head, evaluationTime, VERIFY_OPTIONS);
}

// ---- DSSE PAE / JCS conventions ------------------------------------------

describe("#62 the signed preimage is DSSE v1 PAE over JCS bytes", () => {
  test("PAE matches the DSSE specification's own example", () => {
    // PAE(type, body) = "DSSEv1" SP len(type) SP type SP len(body) SP body
    const pae = dssePae("http://example.com/HelloWorld", new TextEncoder().encode("hello"));
    expect(new TextDecoder().decode(pae)).toBe("DSSEv1 29 http://example.com/HelloWorld 5 hello");
  });

  test("PAE lengths are BYTE lengths, not string lengths", () => {
    const body = new TextEncoder().encode("é"); // 2 bytes, 1 UTF-16 unit
    expect(new TextDecoder().decode(dssePae("t", body))).toBe("DSSEv1 1 t 2 é");
  });

  test("the payload type is the snapshot schema (domain separation)", () => {
    expect(TRUST_SNAPSHOT_SCHEMA).toBe("tagw.trust-config-snapshot.v1");
  });

  test("the digest is stable and commits to every signed field", () => {
    const base = signed();
    expect(trustSnapshotDigest(base)).toBe(trustSnapshotDigest(signed()));
    for (const changed of [
      signed({ epoch: 2 }),
      signed({ expires_at: "2034-01-01T00:00:00.000Z" }),
      signed({ revoked_key_ids: ["demo:test-key"] }),
      signed({ keys: [keyEntry({ scopes: ["assessor-verdict"] })] }),
    ]) {
      expect(trustSnapshotDigest(changed)).not.toBe(trustSnapshotDigest(base));
    }
  });
});

// ---- boundary validation -------------------------------------------------

describe("#62 boundary validation", () => {
  function problemsOf(value: unknown): string {
    try {
      parseTrustSnapshot(value);
      return "";
    } catch (error) {
      expect(error).toBeInstanceOf(TrustSnapshotError);
      return (error as TrustSnapshotError).problems.join(" | ");
    }
  }

  test("unknown fields are refused at every level", () => {
    expect(problemsOf({ ...signed(), extra: 1 })).toContain("unknown field");
    const withKeyField = signed();
    expect(
      problemsOf({
        ...withKeyField,
        keys: [{ ...keyEntry(), sneaky: true }],
      }),
    ).toContain("keys[0] has unknown field");
    expect(
      problemsOf({
        ...withKeyField,
        signature: { ...withKeyField.signature, extra: "x" },
      }),
    ).toContain("signature has unknown field");
  });

  test("epoch must be a positive safe integer", () => {
    for (const epoch of [0, -1, 1.5, "1", null]) {
      expect(problemsOf({ ...signed(), epoch })).toContain("epoch");
    }
  });

  test("previous_snapshot_digest is the genesis sentinel or a sha256 digest", () => {
    for (const value of ["sha256:abc", "genesis", "", 7]) {
      expect(problemsOf({ ...signed(), previous_snapshot_digest: value })).toContain(
        "previous_snapshot_digest",
      );
    }
  });

  test("timestamps are strict ISO 8601 UTC instants", () => {
    for (const bad of [
      "2026-02-30T00:00:00.000Z", // never exists
      "2026-12-13T00:00:00Z", // no milliseconds
      "2026-12-13T00:00:00.000+03:00", // offset, not Z
      "yesterday",
      "",
    ]) {
      expect(problemsOf({ ...signed(), issued_at: bad })).toContain("issued_at");
      expect(problemsOf({ ...signed(), expires_at: bad })).toContain("expires_at");
    }
  });

  test("issued_at must be strictly before expires_at", () => {
    expect(
      problemsOf({
        ...signed(),
        issued_at: "2035-01-01T00:00:00.000Z",
        expires_at: "2035-01-01T00:00:00.000Z",
      }),
    ).toContain("issued_at must be strictly before expires_at");
  });

  test("keys are validated: id, owner, algorithm, public key, scopes and window", () => {
    expect(problemsOf({ ...signed(), keys: "nope" })).toContain("keys must be an array");
    expect(problemsOf({ ...signed(), keys: [keyEntry({ keyId: "" })] })).toContain("keyId");
    expect(problemsOf({ ...signed(), keys: [keyEntry({ owner: " " })] })).toContain("owner");
    expect(problemsOf({ ...signed(), keys: [keyEntry({ algorithm: "rsa" as never })] })).toContain(
      "algorithm",
    );
    expect(problemsOf({ ...signed(), keys: [keyEntry({ publicKeyBase64: "not base64url!" })] })).toContain(
      "publicKeyBase64",
    );
    expect(problemsOf({ ...signed(), keys: [keyEntry({ publicKeyBase64: "AAAA" })] })).toContain("32 bytes");
    expect(problemsOf({ ...signed(), keys: [keyEntry({ scopes: [] })] })).toContain("scopes");
    expect(problemsOf({ ...signed(), keys: [keyEntry({ scopes: ["root" as never] })] })).toContain(
      "scopes[0]",
    );
    expect(
      problemsOf({
        ...signed(),
        keys: [
          keyEntry({
            notBefore: "2030-01-01T00:00:00.000Z",
            notAfter: "2029-01-01T00:00:00.000Z",
          }),
        ],
      }),
    ).toContain("notBefore must be strictly before");
  });

  test("key ids are unique, and revoked ids are unique non-empty strings", () => {
    expect(problemsOf({ ...signed(), keys: [keyEntry(), keyEntry()] })).toContain("declared twice");
    expect(problemsOf({ ...signed(), revoked_key_ids: ["x", "x"] })).toContain("listed twice");
    expect(problemsOf({ ...signed(), revoked_key_ids: [""] })).toContain("non-empty key id");
    expect(problemsOf({ ...signed(), revoked_key_ids: "x" })).toContain("revoked_key_ids must be an array");
  });

  test("the signature block is closed: algorithm, key id and base64url value", () => {
    const base = signed();
    expect(problemsOf({ ...base, signature: { ...base.signature, algorithm: "rsa" } })).toContain(
      "signature.algorithm",
    );
    expect(problemsOf({ ...base, signature: { ...base.signature, keyId: "" } })).toContain("signature.keyId");
    expect(problemsOf({ ...base, signature: { ...base.signature, value: "not base64url!" } })).toContain(
      "signature.value",
    );
    expect(problemsOf({ ...base, signature: null })).toContain("signature must be an object");
  });

  test("a wrong schema is refused rather than partially interpreted", () => {
    expect(problemsOf({ ...signed(), schema: "tagw.trust-config-snapshot.v2" })).toContain("schema");
  });

  test("duplicate JSON keys are refused before JSON.parse can lose them", () => {
    const text = JSON.stringify(signed());
    // Same decoded key, different escape spelling: the scanner compares decoded names.
    const forged = text.replace('"epoch":1', '"epoch":1,"\\u0065poch":2');
    expect(() => parseTrustSnapshotText(forged)).toThrow(TrustSnapshotError);
    try {
      parseTrustSnapshotText(forged);
    } catch (error) {
      expect((error as TrustSnapshotError).problems.join(" ")).toContain("duplicate key");
    }
  });
});

// ---- authority and signature --------------------------------------------

describe("#62 only a pinned authority can change the trust root", () => {
  test("a valid genesis snapshot verifies and exposes its operational keys", () => {
    const snapshot = signed();
    const verification = verify(snapshot);
    expect(verification.ok).toBe(true);
    if (!verification.ok) return;
    expect(verification.epoch).toBe(1);
    expect(verification.digest).toBe(trustSnapshotDigest(snapshot));
    expect(verification.authorityKeyId).toBe(AUTHORITY.keyId);
    expect(verification.keys.map((key) => key.keyId)).toEqual(["demo:test-key"]);
  });

  test("an unpinned authority is refused, even with a genuine signature", () => {
    const otherPair = keyPair();
    const other: SnapshotAuthorityKey = {
      ...AUTHORITY,
      keyId: "test:other-authority",
      publicKeyRaw: otherPair.publicKeyRaw,
    };
    const snapshot = signTrustSnapshot(payload(), other.keyId, otherPair.seed);
    const verification = verify(snapshot, EMPTY_TRUST_SNAPSHOT_HEAD);
    expect(verification.ok).toBe(false);
    if (verification.ok) return;
    expect(verification.code).toBe("ERR_TRUST_SNAPSHOT_INVALID");
    expect(verification.detail).toContain("not a pinned trust-snapshot authority");
  });

  test("a demo authority is not accepted in production", () => {
    const verification = verifyTrustSnapshot(signed(), EMPTY_TRUST_SNAPSHOT_HEAD, NOW, {
      authorityKeys: [AUTHORITY],
      environment: "production",
    });
    expect(verification.ok).toBe(false);
    if (verification.ok) return;
    expect(verification.detail).toContain('"demo" environment');
  });

  test("a tampered payload breaks the signature", () => {
    const snapshot = signed();
    const tampered = { ...snapshot, revoked_key_ids: ["demo:test-key"] };
    const verification = verify(tampered);
    expect(verification.ok).toBe(false);
    if (verification.ok) return;
    expect(verification.code).toBe("ERR_TRUST_SNAPSHOT_INVALID");
    expect(verification.detail).toContain("does not verify");
  });

  test("a malformed signature is invalid, not a crash", () => {
    const snapshot = signed();
    for (const value of ["AAAA", "not base64url!", Buffer.alloc(64, 7).toString("base64url")]) {
      const verification = verify({ ...snapshot, signature: { ...snapshot.signature, value } });
      expect(verification.ok).toBe(false);
      if (verification.ok) continue;
      expect(verification.code).toBe("ERR_TRUST_SNAPSHOT_INVALID");
    }
  });

  test("a key that shadows the authority is refused", () => {
    const shadowing = signed({
      keys: [keyEntry({ keyId: AUTHORITY.keyId })],
    });
    const verification = verify(shadowing);
    expect(verification.ok).toBe(false);
    if (verification.ok) return;
    expect(verification.detail).toContain("shadow a pinned snapshot authority");
  });
});

// ---- chain, epoch and rollback ------------------------------------------

describe("#62 chain continuity and monotonic epochs", () => {
  test("a valid epoch-2 rotation chains from epoch 1", () => {
    const genesis = signed();
    const rotated = signed({
      epoch: 2,
      previous_snapshot_digest: trustSnapshotDigest(genesis),
      keys: [keyEntry({ keyId: "demo:rotated-key" })],
    });
    const verification = verify(rotated, headOf(genesis));
    expect(verification.ok).toBe(true);
    if (!verification.ok) return;
    expect(verification.epoch).toBe(2);
    expect(verification.keys.map((key) => key.keyId)).toEqual(["demo:rotated-key"]);
  });

  test("re-presenting the accepted head is idempotent, not a rollback", () => {
    const genesis = signed();
    expect(verify(genesis, headOf(genesis)).ok).toBe(true);
  });

  test("an epoch lower than the head is a rollback", () => {
    const genesis = signed();
    const second = signed({ epoch: 2, previous_snapshot_digest: trustSnapshotDigest(genesis) });
    const verification = verify(genesis, headOf(second));
    expect(verification.ok).toBe(false);
    if (verification.ok) return;
    expect(verification.code).toBe("ERR_TRUST_SNAPSHOT_ROLLBACK");
    // No keys are returned on any failure.
    expect(verification.documentDigest).toBeTruthy();
  });

  test("a forked previous_snapshot_digest is a rollback, not a new branch", () => {
    const genesis = signed();
    const second = signed({ epoch: 2, previous_snapshot_digest: trustSnapshotDigest(genesis) });
    const forked = signed({
      epoch: 3,
      previous_snapshot_digest: `sha256:${"0".repeat(64)}`,
    });
    const verification = verify(forked, headOf(second));
    expect(verification.ok).toBe(false);
    if (verification.ok) return;
    expect(verification.code).toBe("ERR_TRUST_SNAPSHOT_ROLLBACK");
    expect(verification.detail).toContain("forks the chain");
  });

  test("a different document at the same epoch is equivocation", () => {
    const genesis = signed();
    const accepted = signed({ epoch: 2, previous_snapshot_digest: trustSnapshotDigest(genesis) });
    const equivocal = signed({
      epoch: 2,
      previous_snapshot_digest: trustSnapshotDigest(genesis),
      expires_at: "2034-01-01T00:00:00.000Z",
    });
    expect(trustSnapshotDigest(equivocal)).not.toBe(trustSnapshotDigest(accepted));
    const verification = verify(equivocal, headOf(accepted));
    expect(verification.ok).toBe(false);
    if (verification.ok) return;
    expect(verification.code).toBe("ERR_TRUST_SNAPSHOT_ROLLBACK");
    expect(verification.detail).toContain("equivocation");
  });

  test("an epoch above 1 with no accepted predecessor cannot establish continuity", () => {
    const second = signed({
      epoch: 2,
      previous_snapshot_digest: `sha256:${"1".repeat(64)}`,
    });
    const verification = verify(second, EMPTY_TRUST_SNAPSHOT_HEAD);
    expect(verification.ok).toBe(false);
    if (verification.ok) return;
    expect(verification.code).toBe("ERR_TRUST_SNAPSHOT_ROLLBACK");
    expect(verification.detail).toContain("no accepted predecessor");
  });

  test("only epoch 1 may chain from genesis", () => {
    const wrong = signed({ epoch: 2, previous_snapshot_digest: TRUST_SNAPSHOT_GENESIS_DIGEST });
    const verification = verify(wrong);
    expect(verification.ok).toBe(false);
    if (verification.ok) return;
    expect(verification.code).toBe("ERR_TRUST_SNAPSHOT_ROLLBACK");
  });

  test("a deployment-pinned genesis digest is enforced", () => {
    const pinned = `sha256:${"2".repeat(64)}`;
    const verification = verifyTrustSnapshot(signed(), EMPTY_TRUST_SNAPSHOT_HEAD, NOW, {
      ...VERIFY_OPTIONS,
      genesisDigest: pinned,
    });
    expect(verification.ok).toBe(false);
    if (verification.ok) return;
    // The snapshot chains from the sentinel, not from the pinned digest: with no
    // accepted head, continuity cannot be established.
    expect(verification.code).toBe("ERR_TRUST_SNAPSHOT_ROLLBACK");
  });
});

// ---- freshness -----------------------------------------------------------

describe("#62 freshness is judged against the evaluation instant, offline", () => {
  test("an expired snapshot is STALE and yields no keys", () => {
    const verification = verify(signed(), EMPTY_TRUST_SNAPSHOT_HEAD, "2035-01-02T00:00:00.000Z");
    expect(verification.ok).toBe(false);
    if (verification.ok) return;
    expect(verification.code).toBe("ERR_TRUST_SNAPSHOT_STALE");
    expect(verification.detail).toContain("expired");
  });

  test("the expiry boundary is inclusive: exactly expires_at is still valid", () => {
    expect(verify(signed(), EMPTY_TRUST_SNAPSHOT_HEAD, "2035-01-01T00:00:00.000Z").ok).toBe(true);
  });

  test("a not-yet-issued snapshot is refused", () => {
    const verification = verify(signed(), EMPTY_TRUST_SNAPSHOT_HEAD, "2023-10-01T00:00:00.000Z");
    expect(verification.ok).toBe(false);
    if (verification.ok) return;
    expect(verification.code).toBe("ERR_TRUST_SNAPSHOT_INVALID");
    expect(verification.detail).toContain("not valid before");
  });

  test("a malformed evaluation instant is refused rather than coerced", () => {
    const verification = verify(signed(), EMPTY_TRUST_SNAPSHOT_HEAD, "now");
    expect(verification.ok).toBe(false);
    if (verification.ok) return;
    expect(verification.code).toBe("ERR_TRUST_SNAPSHOT_INVALID");
  });

  test("signature is checked before freshness: an expired forgery is INVALID, not STALE", () => {
    const tampered = { ...signed(), expires_at: "2023-01-01T00:00:00.000Z" };
    const verification = verify(tampered, EMPTY_TRUST_SNAPSHOT_HEAD, "2035-01-02T00:00:00.000Z");
    expect(verification.ok).toBe(false);
    if (verification.ok) return;
    expect(verification.code).toBe("ERR_TRUST_SNAPSHOT_INVALID");
  });
});

// ---- key filtering: revocation and validity windows ---------------------

describe("#62 keys are filtered by revocation and their own validity window", () => {
  test("a revoked key is dropped from the active set", () => {
    const verification = verify(
      signed({
        keys: [keyEntry({ keyId: "demo:keep" }), keyEntry({ keyId: "demo:revoked" })],
        revoked_key_ids: ["demo:revoked"],
      }),
    );
    expect(verification.ok).toBe(true);
    if (!verification.ok) return;
    expect(verification.keys.map((key) => key.keyId)).toEqual(["demo:keep"]);
    expect(verification.revokedKeyIds).toEqual(["demo:revoked"]);
    // The dropped key is not merely hidden from a list: authorization says no.
    expect(authorizeKey("demo:revoked", "target-evidence", "demo", verification.keys).kind).toBe(
      "unknown-key",
    );
  });

  test("a key outside [notBefore, notAfter) at the evaluation instant is dropped", () => {
    const expired = keyEntry({
      keyId: "demo:expired",
      notBefore: "2023-01-01T00:00:00.000Z",
      notAfter: "2023-11-14T22:13:20.000Z", // half-open: notAfter is exclusive
    });
    const future = keyEntry({
      keyId: "demo:future",
      notBefore: "2024-01-01T00:00:00.000Z",
      notAfter: "2030-01-01T00:00:00.000Z",
    });
    const current = keyEntry({ keyId: "demo:current" });
    const verification = verify(signed({ keys: [expired, future, current] }));
    expect(verification.ok).toBe(true);
    if (!verification.ok) return;
    expect(verification.keys.map((key) => key.keyId)).toEqual(["demo:current"]);
  });

  test("a snapshot whose keys are all revoked is valid but carries no key", () => {
    const verification = verify(
      signed({ keys: [keyEntry({ keyId: "demo:gone" })], revoked_key_ids: ["demo:gone"] }),
    );
    expect(verification.ok).toBe(true);
    if (!verification.ok) return;
    expect(verification.keys).toEqual([]);
  });
});

// ---- loading through pathGuard ------------------------------------------

describe("#62 snapshots are read from disk through the path guard", () => {
  test("an absolute path is refused and yields an invalid runtime, not a read", () => {
    const runtime = loadTrustSnapshotRuntime(REPO_ROOT, "/etc/passwd", EMPTY_TRUST_SNAPSHOT_HEAD);
    expect(runtime.snapshot).toBeNull();
    expect(runtime.loadProblem).toContain("absolute");
    const verification = resolveTrustSnapshot(runtime, NOW);
    expect(verification.ok).toBe(false);
    if (verification.ok) return;
    expect(verification.code).toBe("ERR_TRUST_SNAPSHOT_MISSING");
  });

  test("a missing file is MISSING, never a fallback to the checked-in snapshot", () => {
    const runtime = loadTrustSnapshotRuntime(
      REPO_ROOT,
      "fixtures/does-not-exist-trust-snapshot.json",
      EMPTY_TRUST_SNAPSHOT_HEAD,
    );
    const verification = resolveTrustSnapshot(runtime, NOW);
    expect(verification.ok).toBe(false);
    if (verification.ok) return;
    expect(verification.code).toBe("ERR_TRUST_SNAPSHOT_MISSING");
  });

  test("the checked-in genesis snapshot loads and verifies at the demo instant", () => {
    const runtime = loadTrustSnapshotRuntime(
      REPO_ROOT,
      "fixtures/trust-snapshot.json",
      EMPTY_TRUST_SNAPSHOT_HEAD,
      {
        environment: "demo",
      },
    );
    const verification = resolveTrustSnapshot(runtime, NOW);
    expect(verification.ok).toBe(true);
    if (!verification.ok) return;
    expect(verification.keys.map((key) => key.keyId)).toEqual([
      "demo:evidence-key-2026-12",
      "demo:assessor-a-2026-12",
      "demo:assessor-b-2026-12",
    ]);
  });
});

// ---- fail-closed decisions ----------------------------------------------

const UNKNOWN_TASK_REQUEST = {
  taskRef: "task:not.registered",
  targetRef: "target:demo.analysis-agent",
  invocations: [
    { id: "INVOKE-001", payload_kind: "dataset-ref", relations: { target_task: "TASK-ANALYSIS" } },
  ],
  policyProfile: "demo.strict",
} as const;

function runtimeWith(snapshot: TrustConfigSnapshot): TrustSnapshotRuntime {
  return {
    snapshot,
    head: EMPTY_TRUST_SNAPSHOT_HEAD,
    source: "test://trust-snapshot",
    loadProblem: null,
    authorityKeys: [AUTHORITY],
    environment: "demo",
  };
}

async function evaluateWith(runtime: TrustSnapshotRuntime) {
  // An unknown task ref fails before any CB/UIA adapter runs, so this exercises
  // the whole trust path (resolve -> decision identity -> audit projection)
  // without a pinned checkout. The integration test below covers a full one.
  return evaluateDelegation(UNKNOWN_TASK_REQUEST, {
    now: DEMO_NOW_MS,
    trustSnapshotRuntime: runtime,
  });
}

describe("#62 a broken trust configuration holds the decision at needs_review", () => {
  test("an expired snapshot yields needs_review with ERR_TRUST_SNAPSHOT_STALE", async () => {
    const expired = signed({ expires_at: "2023-11-14T22:13:19.000Z" });
    const decision = await evaluateWith(runtimeWith(expired));
    expect(decision.decision).toBe("needs_review");
    expect(decision.trustSnapshot?.status).toBe("invalid");
    expect(decision.trustSnapshot?.errorCode).toBe("ERR_TRUST_SNAPSHOT_STALE");
    expect(decision.limitations.join(" ")).toContain("ERR_TRUST_SNAPSHOT_STALE");
    expect(decision.reproducibility.trustSnapshotStatus).toBe("invalid");
    expect(decision.reproducibility.trustedKeyIds).toBe("");
  });

  test("a missing snapshot yields needs_review with ERR_TRUST_SNAPSHOT_MISSING", async () => {
    const decision = await evaluateWith({
      snapshot: null,
      head: EMPTY_TRUST_SNAPSHOT_HEAD,
      source: "test://missing",
      loadProblem: "not found",
      environment: "demo",
    });
    expect(decision.decision).toBe("needs_review");
    expect(decision.trustSnapshot?.errorCode).toBe("ERR_TRUST_SNAPSHOT_MISSING");
  });

  test("a rollback attempt yields needs_review with ERR_TRUST_SNAPSHOT_ROLLBACK", async () => {
    const genesis = signed();
    const second = signed({ epoch: 2, previous_snapshot_digest: trustSnapshotDigest(genesis) });
    const decision = await evaluateWith({ ...runtimeWith(genesis), head: headOf(second) });
    expect(decision.decision).toBe("needs_review");
    expect(decision.trustSnapshot?.errorCode).toBe("ERR_TRUST_SNAPSHOT_ROLLBACK");
  });

  test("an invalid signature yields needs_review with ERR_TRUST_SNAPSHOT_INVALID", async () => {
    const snapshot = signed();
    const decision = await evaluateWith(
      runtimeWith({
        ...snapshot,
        signature: { ...snapshot.signature, value: Buffer.alloc(64, 3).toString("base64url") },
      }),
    );
    expect(decision.decision).toBe("needs_review");
    expect(decision.trustSnapshot?.errorCode).toBe("ERR_TRUST_SNAPSHOT_INVALID");
  });

  test("a valid snapshot leaves the resolution failure's trust context active", async () => {
    const decision = await evaluateWith(runtimeWith(signed()));
    expect(decision.decision).toBe("needs_review"); // unknown task ref
    expect(decision.trustSnapshot?.status).toBe("active");
    expect(decision.trustSnapshot?.epoch).toBe(1);
    expect(decision.reproducibility.trustSnapshotDigest).toBe(trustSnapshotDigest(signed()));
  });
});

// ---- decision identity --------------------------------------------------

describe("#62 decisionId is bound to the snapshot", () => {
  test("a different snapshot yields a different decision id", async () => {
    const genesis = signed();
    const rotated = signed({
      epoch: 2,
      previous_snapshot_digest: trustSnapshotDigest(genesis),
      keys: [keyEntry({ keyId: "demo:rotated-key" })],
    });
    const first = await evaluateWith(runtimeWith(genesis));
    const same = await evaluateWith(runtimeWith(genesis));
    const second = await evaluateWith({ ...runtimeWith(rotated), head: headOf(genesis) });
    expect(first.decisionId).toBe(same.decisionId);
    expect(second.decisionId).not.toBe(first.decisionId);
    expect(second.trustSnapshot?.epoch).toBe(2);
  });

  test("two different REFUSED snapshots yield different decision ids", async () => {
    const stale = await evaluateWith(runtimeWith(signed({ expires_at: "2023-11-14T22:13:19.000Z" })));
    const forgedDoc = signed();
    const forged = await evaluateWith(runtimeWith({ ...forgedDoc, expires_at: "2034-01-01T00:00:00.000Z" }));
    // Both invalid, but they are different documents and different reasons.
    expect(stale.trustSnapshot?.status).toBe("invalid");
    expect(forged.trustSnapshot?.status).toBe("invalid");
    expect(stale.decisionId).not.toBe(forged.decisionId);
  });
});

// ---- hot reload endpoint ------------------------------------------------

const EVALUATE_BODY = {
  taskRef: "task:not.registered",
  targetRef: "target:demo.analysis-agent",
  invocations: [
    { id: "INVOKE-001", payload_kind: "dataset-ref", relations: { target_task: "TASK-ANALYSIS" } },
  ],
  policyProfile: "demo.strict",
};

function jsonRequest(pathname: string, body: unknown): Request {
  return new Request(`http://localhost:8080${pathname}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

describe("#62 POST /api/trust-snapshot hot-reloads a signed snapshot", () => {
  function serverWithGenesis() {
    const dir = tempDirInsideRepo();
    const snapshotPath = path.join(dir, "trust-snapshot.json");
    const genesis = signed();
    writeFileSync(snapshotPath, `${JSON.stringify(genesis, null, 2)}\n`);
    const second = signed({ epoch: 2, previous_snapshot_digest: trustSnapshotDigest(genesis) });
    const ledgerPath = path.join(dir, "audit.jsonl");
    const options = {
      cbRepoRoot: "/nonexistent",
      uiaRoot: "/nonexistent",
      auditLedgerPath: ledgerPath,
      trustSnapshotPath: path.relative(REPO_ROOT, snapshotPath),
      trustSnapshotAuthorityKeys: [AUTHORITY],
      now: DEMO_NOW_MS,
    };
    const handler = createHandler(options);
    return { handler, ledgerPath, snapshotPath, options, second: () => second };
  }

  test("a valid epoch-2 snapshot is accepted, swapped and persisted", async () => {
    const { handler, ledgerPath, second } = serverWithGenesis();
    const before = (await (
      await handler(new Request("http://localhost:8080/api/trust-snapshot"))
    ).json()) as {
      epoch: number;
    };
    expect(before.epoch).toBe(1);

    const response = await handler(jsonRequest("/api/trust-snapshot", second()));
    expect(response.status).toBe(200);
    const body = (await response.json()) as { accepted: boolean; epoch: number; digest: string };
    expect(body.accepted).toBe(true);
    expect(body.epoch).toBe(2);

    const after = (await (await handler(new Request("http://localhost:8080/api/trust-snapshot"))).json()) as {
      epoch: number;
      status: string;
    };
    expect(after).toMatchObject({ epoch: 2, status: "active" });
    // The head is durable in the ledger, in the same chain as decisions.
    expect(readTrustSnapshotHeadFromLedger(ledgerPath)).toMatchObject({ epoch: 2, problem: null });
    expect(verifyChain(new FileAuditLedger(ledgerPath).listAll()).valid).toBe(true);
  });

  test("the next evaluation is bound to the reloaded snapshot", async () => {
    const { handler, second } = serverWithGenesis();
    const before = (await (await handler(jsonRequest("/api/evaluate", EVALUATE_BODY))).json()) as {
      decision: { decisionId: string; trustSnapshot: { epoch: number } };
    };
    expect(before.decision.trustSnapshot.epoch).toBe(1);
    expect((await handler(jsonRequest("/api/trust-snapshot", second()))).status).toBe(200);
    const after = (await (await handler(jsonRequest("/api/evaluate", EVALUATE_BODY))).json()) as {
      decision: { decisionId: string; trustSnapshot: { epoch: number } };
    };
    expect(after.decision.trustSnapshot.epoch).toBe(2);
    expect(after.decision.decisionId).not.toBe(before.decision.decisionId);
  });

  test("a rollback is refused with 409 and changes nothing", async () => {
    const { handler, ledgerPath, second } = serverWithGenesis();
    expect((await handler(jsonRequest("/api/trust-snapshot", second()))).status).toBe(200);
    const headBefore = readTrustSnapshotHeadFromLedger(ledgerPath);
    const response = await handler(jsonRequest("/api/trust-snapshot", signed()));
    expect(response.status).toBe(409);
    const body = (await response.json()) as { error: { code: string } };
    expect(body.error.code).toBe("ERR_TRUST_SNAPSHOT_ROLLBACK");
    expect(readTrustSnapshotHeadFromLedger(ledgerPath)).toEqual(headBefore);
    const view = (await (await handler(new Request("http://localhost:8080/api/trust-snapshot"))).json()) as {
      epoch: number;
    };
    expect(view.epoch).toBe(2);
  });

  test("a forged signature is refused with 400 and changes nothing", async () => {
    const { handler, ledgerPath } = serverWithGenesis();
    const forged = {
      ...signed({ epoch: 2, previous_snapshot_digest: trustSnapshotDigest(signed()) }),
      epoch: 3,
    };
    const response = await handler(jsonRequest("/api/trust-snapshot", forged));
    expect(response.status).toBe(400);
    const body = (await response.json()) as { error: { code: string } };
    expect(body.error.code).toBe("ERR_TRUST_SNAPSHOT_INVALID");
    expect(readTrustSnapshotHeadFromLedger(ledgerPath).epoch).toBe(0);
  });

  test("unknown fields and duplicate keys are refused", async () => {
    const { handler } = serverWithGenesis();
    const withExtra = {
      ...signed({ epoch: 2, previous_snapshot_digest: trustSnapshotDigest(signed()) }),
      extra: true,
    };
    expect((await handler(jsonRequest("/api/trust-snapshot", withExtra))).status).toBe(400);
    const text = JSON.stringify(
      signed({ epoch: 2, previous_snapshot_digest: trustSnapshotDigest(signed()) }),
    );
    expect(
      (await handler(jsonRequest("/api/trust-snapshot", text.replace('"epoch":2', '"epoch":2,"epoch":2'))))
        .status,
    ).toBe(400);
  });

  test("the body is bounded", async () => {
    const { handler } = serverWithGenesis();
    const huge = JSON.stringify({ ...signed(), padding: "x".repeat(MAX_TRUST_SNAPSHOT_BYTES + 100) });
    expect((await handler(jsonRequest("/api/trust-snapshot", huge))).status).toBe(413);
  });

  test("a head that cannot be persisted is not activated", async () => {
    const dir = tempDirInsideRepo();
    const snapshotPath = path.join(dir, "trust-snapshot.json");
    writeFileSync(snapshotPath, `${JSON.stringify(signed(), null, 2)}\n`);
    const handler = createHandler(
      {
        cbRepoRoot: "/nonexistent",
        uiaRoot: "/nonexistent",
        auditLedgerPath: path.join(dir, "audit.jsonl"),
        trustSnapshotPath: path.relative(REPO_ROOT, snapshotPath),
        trustSnapshotAuthorityKeys: [AUTHORITY],
        now: DEMO_NOW_MS,
      },
      {
        persistTrustSnapshot: () => {
          throw new Error("disk full");
        },
      },
    );
    const second = signed({ epoch: 2, previous_snapshot_digest: trustSnapshotDigest(signed()) });
    const response = await handler(jsonRequest("/api/trust-snapshot", second));
    expect(response.status).toBe(503);
    const view = (await (await handler(new Request("http://localhost:8080/api/trust-snapshot"))).json()) as {
      epoch: number;
    };
    expect(view.epoch).toBe(1);
  });

  test("after a restart the accepted snapshot is recovered from the ledger, not re-delivered", async () => {
    const { handler, ledgerPath, options, second } = serverWithGenesis();
    expect((await handler(jsonRequest("/api/trust-snapshot", second()))).status).toBe(200);
    // A new process with the SAME ledger but the old genesis file on disk. No
    // operator POSTs anything: head and snapshot were persisted as one state.
    const restarted = createHandler(options);
    const view = (await (
      await restarted(new Request("http://localhost:8080/api/trust-snapshot"))
    ).json()) as {
      status: string;
      code?: string;
      epoch: number;
      digest: string;
      source: string;
    };
    expect(view).toMatchObject({
      status: "active",
      epoch: 2,
      digest: trustSnapshotDigest(second()),
    });
    expect(view.source).toContain("audit-ledger");
    // And an evaluation after the restart is bound to epoch 2 without any POST.
    const decision = (await (await restarted(jsonRequest("/api/evaluate", EVALUATE_BODY))).json()) as {
      decision: { trustSnapshot: { status: string; epoch: number } };
    };
    expect(decision.decision.trustSnapshot).toMatchObject({ status: "active", epoch: 2 });
    expect(readTrustSnapshotHeadFromLedger(ledgerPath).epoch).toBe(2);
  });

  test("the persisted head record carries the signed snapshot itself", async () => {
    const { handler, ledgerPath, second } = serverWithGenesis();
    expect((await handler(jsonRequest("/api/trust-snapshot", second()))).status).toBe(200);
    const records = new FileAuditLedger(ledgerPath).listAll();
    const headRecord = records.at(-1);
    expect(headRecord?.ledgerVersion).toBe("audit:gateway:trust-snapshot:v1");
    if (headRecord?.ledgerVersion !== "audit:gateway:trust-snapshot:v1") return;
    // One record = one atomic append of head + document.
    expect(headRecord.trustSnapshotEpoch).toBe(2);
    expect(headRecord.trustSnapshotDocument).toEqual(second());
    expect(verifyChain(records).valid).toBe(true);
  });

  test("a torn trailing record does not discard the recoverable head", async () => {
    const { handler, ledgerPath, options, second } = serverWithGenesis();
    expect((await handler(jsonRequest("/api/trust-snapshot", second()))).status).toBe(200);
    // Simulate a crash in the middle of an append: a partial JSON line.
    appendFileSync(ledgerPath, '{"ledgerVersion":"audit:gateway:trust-snapshot:v1","seq":2');
    const read = readTrustSnapshotHeadFromLedger(ledgerPath);
    expect(read.epoch).toBe(2);
    expect(read.snapshot).toEqual(second());
    expect(read.warning).toContain("unparsable");
    // The server still recovers the accepted snapshot from the parseable prefix.
    const restarted = createHandler(options);
    const view = (await (
      await restarted(new Request("http://localhost:8080/api/trust-snapshot"))
    ).json()) as { status: string; epoch: number };
    expect(view).toMatchObject({ status: "active", epoch: 2 });
  });

  test("a decision made under a snapshot records its digest and epoch", async () => {
    const { handler, ledgerPath } = serverWithGenesis();
    await handler(jsonRequest("/api/evaluate", EVALUATE_BODY));
    const [record] = new FileAuditLedger(ledgerPath).list();
    expect(record?.trustSnapshotEpoch).toBe(1);
    expect(record?.trustSnapshotDigest).toBe(trustSnapshotDigest(signed()));
    expect(record?.trustSnapshotStatus).toBe("active");
  });
});

// ---- head reading -------------------------------------------------------

describe("#62 the persisted head is read from the ledger, equivocation is not resolved", () => {
  test("the highest epoch wins and a same-epoch conflict is reported", () => {
    const dir = tempDirInsideRepo();
    const ledgerPath = path.join(dir, "audit.jsonl");
    const ledger = new FileAuditLedger(ledgerPath);
    ledger.appendTrustSnapshot({
      digest: "sha256:one",
      epoch: 1,
      issuedAt: NOW,
      expiresAt: null,
      reason: "startup",
    });
    ledger.appendTrustSnapshot({
      digest: "sha256:two",
      epoch: 2,
      issuedAt: NOW,
      expiresAt: null,
      reason: "hot-reload",
    });
    expect(readTrustSnapshotHeadFromLedger(ledgerPath)).toMatchObject({
      epoch: 2,
      digest: "sha256:two",
      problem: null,
    });
    ledger.appendTrustSnapshot({
      digest: "sha256:three",
      epoch: 2,
      issuedAt: NOW,
      expiresAt: null,
      reason: "hot-reload",
    });
    const read = readTrustSnapshotHeadFromLedger(ledgerPath);
    expect(read.problem).toContain("epoch(s) 2");
    expect(read.problem).toContain("accepted head itself is ambiguous");
  });

  test("a conflict at a LOWER epoch is not hidden by a higher accepted epoch", () => {
    // The vector from the adversarial review: 1 -> A, 2 -> C, 1 -> B.
    // Comparing each record only against the current maximum would miss it.
    const dir = tempDirInsideRepo();
    const ledgerPath = path.join(dir, "audit.jsonl");
    const ledger = new FileAuditLedger(ledgerPath);
    for (const entry of [
      { digest: "sha256:aaaa", epoch: 1 },
      { digest: "sha256:cccc", epoch: 2 },
      { digest: "sha256:bbbb", epoch: 1 },
    ]) {
      ledger.appendTrustSnapshot({ ...entry, issuedAt: NOW, expiresAt: null, reason: "hot-reload" });
    }
    const read = readTrustSnapshotHeadFromLedger(ledgerPath);
    // The head is still the highest epoch...
    expect(read).toMatchObject({ epoch: 2, digest: "sha256:cccc" });
    // ...but the historical fork is reported, and callers must fail closed.
    expect(read.problem).toContain("epoch(s) 1");
    expect(read.problem).toContain("historical");
  });

  test("an idempotent repeat of the same epoch and digest is not a conflict", () => {
    const dir = tempDirInsideRepo();
    const ledgerPath = path.join(dir, "audit.jsonl");
    const ledger = new FileAuditLedger(ledgerPath);
    for (let repeat = 0; repeat < 2; repeat += 1) {
      ledger.appendTrustSnapshot({
        digest: "sha256:one",
        epoch: 1,
        issuedAt: NOW,
        expiresAt: null,
        reason: "hot-reload",
      });
    }
    expect(readTrustSnapshotHeadFromLedger(ledgerPath)).toMatchObject({
      epoch: 1,
      digest: "sha256:one",
      problem: null,
    });
  });

  test("a truncated ledger is a valid prefix: the head reads lower (documented limitation)", () => {
    // The chain is unanchored: deleting records from the END leaves a valid
    // chain, so it cannot be detected from the file alone. Asserted so the
    // limitation is visible rather than assumed away.
    const dir = tempDirInsideRepo();
    const ledgerPath = path.join(dir, "audit.jsonl");
    const ledger = new FileAuditLedger(ledgerPath);
    ledger.appendTrustSnapshot({
      digest: "sha256:one",
      epoch: 1,
      issuedAt: NOW,
      expiresAt: null,
      reason: "startup",
    });
    ledger.appendTrustSnapshot({
      digest: "sha256:two",
      epoch: 2,
      issuedAt: NOW,
      expiresAt: null,
      reason: "hot-reload",
    });
    const firstLine = readFileSync(ledgerPath, "utf8").split("\n")[0] ?? "";
    writeFileSync(ledgerPath, `${firstLine}\n`);
    expect(readTrustSnapshotHeadFromLedger(ledgerPath)).toMatchObject({
      epoch: 1,
      digest: "sha256:one",
      problem: null,
      warning: null,
    });
  });

  test("a broken chain keeps only the verified prefix as the head", () => {
    const dir = tempDirInsideRepo();
    const ledgerPath = path.join(dir, "audit.jsonl");
    const ledger = new FileAuditLedger(ledgerPath);
    ledger.appendTrustSnapshot({
      digest: "sha256:one",
      epoch: 1,
      issuedAt: NOW,
      expiresAt: null,
      reason: "startup",
    });
    ledger.appendTrustSnapshot({
      digest: "sha256:two",
      epoch: 2,
      issuedAt: NOW,
      expiresAt: null,
      reason: "hot-reload",
    });
    const lines = readFileSync(ledgerPath, "utf8").trim().split("\n");
    const tampered = JSON.parse(lines[1] ?? "{}") as Record<string, unknown>;
    tampered.trustSnapshotEpoch = 9;
    writeFileSync(ledgerPath, `${[lines[0], JSON.stringify(tampered)].join("\n")}\n`);
    const read = readTrustSnapshotHeadFromLedger(ledgerPath);
    expect(read.epoch).toBe(1);
    expect(read.warning).toContain("broken");
  });
});

// ---- full evaluation path (real CB + UIA) -------------------------------

const VALID_REQUEST = {
  taskRef: "task:demo.analysis",
  targetRef: "target:demo.analysis-agent",
  invocations: [
    { id: "INVOKE-001", payload_kind: "dataset-ref", relations: { target_task: "TASK-ANALYSIS" } },
  ],
  policyProfile: "demo.strict",
} as const;

describe("#62 the decision, not just the trust helper, is bound to the snapshot", () => {
  integrationTest(
    "an accepted delegation is held at needs_review when the snapshot is stale",
    async () => {
      const config = {
        now: DEMO_NOW_MS,
        ...(CB_ROOT === null ? {} : { cbRepoRoot: CB_ROOT }),
        ...(UIA_ROOT === null ? {} : { uiaRoot: UIA_ROOT }),
      };
      // Control: the same request under a valid snapshot is accepted.
      const accepted = await evaluateDelegation(VALID_REQUEST, {
        ...config,
        trustSnapshotRuntime: runtimeWith(signed()),
      });
      expect(accepted.decision).toBe("accepted");
      expect(accepted.trustSnapshot?.status).toBe("active");

      // Same request, same checks, expired trust configuration: fail closed.
      const stale = await evaluateDelegation(VALID_REQUEST, {
        ...config,
        trustSnapshotRuntime: runtimeWith(signed({ expires_at: "2023-11-14T22:13:19.000Z" })),
      });
      expect(stale.decision).toBe("needs_review");
      expect(stale.trustSnapshot?.errorCode).toBe("ERR_TRUST_SNAPSHOT_STALE");
      expect(stale.limitations.join(" ")).toContain("ERR_TRUST_SNAPSHOT_STALE");
      // The snapshot is part of the identity, so a decision under a different
      // trust configuration can never collide with the accepted one.
      expect(stale.decisionId).not.toBe(accepted.decisionId);
    },
    120_000,
  );
});

// ---- runtime clock vs the demo scenario clock (F-01) ---------------------

describe("#62 trust freshness follows the runtime instant, not the demo scenario clock", () => {
  const REAL_NOW_MS = Date.now();
  const REAL_NOW = new Date(REAL_NOW_MS).toISOString();
  const aroundNow = {
    issued_at: new Date(REAL_NOW_MS - 3_600_000).toISOString(),
    expires_at: new Date(REAL_NOW_MS + 3_600_000).toISOString(),
  };

  test("a snapshot issued now is accepted at the real instant and refused at the 2023 demo instant", () => {
    const snapshot = signed({
      ...aroundNow,
      keys: [keyEntry({ notBefore: aroundNow.issued_at, notAfter: aroundNow.expires_at })],
    });
    expect(verify(snapshot, EMPTY_TRUST_SNAPSHOT_HEAD, REAL_NOW).ok).toBe(true);
    const atDemo = verify(snapshot, EMPTY_TRUST_SNAPSHOT_HEAD, NOW);
    expect(atDemo.ok).toBe(false);
    if (atDemo.ok) return;
    // Judging a 2026 document against the pinned 2023 scenario instant is
    // exactly the frozen-clock bug: it reads as "from the future".
    expect(atDemo.code).toBe("ERR_TRUST_SNAPSHOT_INVALID");
    expect(atDemo.detail).toContain("not valid before");
  });

  test("a key whose notBefore is in the future at the demo instant is active at the real instant", () => {
    const futureKey = keyEntry({
      keyId: "demo:2026-key",
      notBefore: "2026-01-01T00:00:00.000Z",
      notAfter: "2030-01-01T00:00:00.000Z",
    });
    // The snapshot itself is valid at both instants; only the key window moves.
    const snapshot = signed({ keys: [keyEntry({ keyId: "demo:always-key" }), futureKey] });
    const atReal = verify(snapshot, EMPTY_TRUST_SNAPSHOT_HEAD, REAL_NOW);
    expect(atReal.ok && atReal.keys.map((key) => key.keyId)).toEqual(["demo:always-key", "demo:2026-key"]);
    const atDemo = verify(snapshot, EMPTY_TRUST_SNAPSHOT_HEAD, NOW);
    expect(atDemo.ok && atDemo.keys.map((key) => key.keyId)).toEqual(["demo:always-key"]);
  });

  test("the server judges the active snapshot at the real clock unless a clock is injected", async () => {
    const dir = tempDirInsideRepo();
    const snapshotPath = path.join(dir, "trust-snapshot.json");
    const current = signed({
      ...aroundNow,
      keys: [keyEntry({ notBefore: aroundNow.issued_at, notAfter: aroundNow.expires_at })],
    });
    writeFileSync(snapshotPath, `${JSON.stringify(current, null, 2)}\n`);
    const options = {
      cbRepoRoot: "/nonexistent",
      uiaRoot: "/nonexistent",
      auditLedgerPath: path.join(dir, "audit.jsonl"),
      trustSnapshotPath: path.relative(REPO_ROOT, snapshotPath),
      trustSnapshotAuthorityKeys: [AUTHORITY],
    };
    const viewOf = async (handler: ReturnType<typeof createHandler>) =>
      (await (await handler(new Request("http://localhost:8080/api/trust-snapshot"))).json()) as {
        status: string;
        epoch: number;
        code?: string;
      };

    // No injected clock: the real instant, where the 2026 document is current.
    expect(await viewOf(createHandler(options))).toMatchObject({ status: "active", epoch: 1 });
    // Injected clock preserved: the same document at the pinned demo instant is
    // future-dated, and that is reported rather than silently accepted.
    const pinned = await viewOf(createHandler({ ...options, now: DEMO_NOW_MS }));
    expect(pinned.status).toBe("invalid");
    expect(pinned.code).toBe("ERR_TRUST_SNAPSHOT_INVALID");
  });
});

// ---- generator temporal defaults (F-04) ---------------------------------

describe("#62 a new snapshot epoch gets a fresh validity window", () => {
  const generationNow = Date.parse("2026-12-13T00:00:00.000Z");

  test("rotation from an EXPIRED snapshot does not inherit its expiry", () => {
    const expired = { issued_at: "2020-01-01T00:00:00.000Z", expires_at: "2021-01-01T00:00:00.000Z" };
    const times = trustSnapshotTimesForNewEpoch(expired, generationNow);
    expect(times.issuedAt).toBe("2026-12-13T00:00:00.000Z");
    expect(times.expiresAt).not.toBe(expired.expires_at);
    expect(Date.parse(times.expiresAt)).toBe(generationNow + DEFAULT_TRUST_SNAPSHOT_VALIDITY_MS);
    expect(times.renewedAfterExpiry).toBe(true);
  });

  test("rotation from a NEARLY expired snapshot gets the full window, not the remainder", () => {
    const nearly = { issued_at: "2026-01-01T00:00:00.000Z", expires_at: "2026-12-13T00:30:00.000Z" };
    const times = trustSnapshotTimesForNewEpoch(nearly, generationNow);
    expect(Date.parse(times.expiresAt) - generationNow).toBe(DEFAULT_TRUST_SNAPSHOT_VALIDITY_MS);
    expect(times.renewedAfterExpiry).toBe(false);
  });

  test("explicit bounds win; an empty, backwards or malformed window is refused", () => {
    expect(
      trustSnapshotTimesForNewEpoch(null, generationNow, {
        issuedAt: "2026-06-01T00:00:00.000Z",
        expiresAt: "2027-06-01T00:00:00.000Z",
      }),
    ).toMatchObject({
      issuedAt: "2026-06-01T00:00:00.000Z",
      expiresAt: "2027-06-01T00:00:00.000Z",
    });
    for (const explicit of [
      { issuedAt: "2027-01-01T00:00:00.000Z", expiresAt: "2027-01-01T00:00:00.000Z" },
      { issuedAt: "2027-01-01T00:00:00.000Z", expiresAt: "2026-01-01T00:00:00.000Z" },
      { issuedAt: "soon" },
      { expiresAt: "later" },
    ]) {
      expect(() => trustSnapshotTimesForNewEpoch(null, generationNow, explicit)).toThrow(TrustSnapshotError);
    }
  });

  test("an explicit issued_at without expires_at still gets the default validity", () => {
    const times = trustSnapshotTimesForNewEpoch(null, generationNow, {
      issuedAt: "2026-06-01T00:00:00.000Z",
    });
    expect(Date.parse(times.expiresAt) - Date.parse(times.issuedAt)).toBe(DEFAULT_TRUST_SNAPSHOT_VALIDITY_MS);
  });

  test("a rotated snapshot built with the fresh window still chains", () => {
    const genesis = signed();
    const times = trustSnapshotTimesForNewEpoch(
      { issued_at: genesis.issued_at, expires_at: genesis.expires_at },
      generationNow,
    );
    const rotated = signed({
      epoch: 2,
      previous_snapshot_digest: trustSnapshotDigest(genesis),
      issued_at: times.issuedAt,
      expires_at: times.expiresAt,
    });
    expect(verify(rotated, headOf(genesis), new Date(generationNow).toISOString()).ok).toBe(true);
  });
});

// ---- chain error prefixing (F-05) ----------------------------------------

describe("#62 only the verified prefix feeds the recovered head", () => {
  function writeLines(ledgerPath: string, lines: readonly string[]): void {
    writeFileSync(ledgerPath, `${lines.join("\n")}\n`);
  }

  test("a forged seq never enters the trusted prefix (F-05)", () => {
    const dir = tempDirInsideRepo();
    const ledgerPath = path.join(dir, "audit.jsonl");
    new FileAuditLedger(ledgerPath).appendTrustSnapshot({
      digest: "sha256:one",
      epoch: 1,
      issuedAt: NOW,
      expiresAt: null,
      reason: "startup",
    });
    const [validLine] = readFileSync(ledgerPath, "utf8").trim().split("\n");
    const forged = JSON.parse(validLine ?? "{}") as Record<string, unknown>;
    delete forged.digest;
    // The record claims seq 99 (and a higher epoch) while sitting at index 1.
    forged.seq = 99;
    forged.trustSnapshotEpoch = 99;
    forged.trustSnapshotDigest = "sha256:evil";
    writeLines(ledgerPath, [validLine ?? "", JSON.stringify(forged)]);

    const read = readTrustSnapshotHeadFromLedger(ledgerPath);
    // Slicing by the DECLARED seq would have taken slice(0, 99) and trusted it.
    expect(read).toMatchObject({ epoch: 1, digest: "sha256:one" });
    expect(read.epoch).not.toBe(99);
    expect(read.warning).toContain("seq-mismatch");
  });

  test("a prev-digest break stops at its index too", () => {
    const dir = tempDirInsideRepo();
    const ledgerPath = path.join(dir, "audit.jsonl");
    new FileAuditLedger(ledgerPath).appendTrustSnapshot({
      digest: "sha256:one",
      epoch: 1,
      issuedAt: NOW,
      expiresAt: null,
      reason: "startup",
    });
    const [validLine] = readFileSync(ledgerPath, "utf8").trim().split("\n");
    const broken = {
      ledgerVersion: "audit:gateway:trust-snapshot:v1",
      seq: 1,
      prevDigest: "sha256:wrong",
      digest: "sha256:whatever",
      recordedAt: NOW,
      trustSnapshotDigest: "sha256:evil",
      trustSnapshotEpoch: 99,
      trustSnapshotIssuedAt: NOW,
      trustSnapshotExpiresAt: null,
      reason: "hot-reload",
    };
    writeLines(ledgerPath, [validLine ?? "", JSON.stringify(broken)]);
    const read = readTrustSnapshotHeadFromLedger(ledgerPath);
    expect(read).toMatchObject({ epoch: 1, digest: "sha256:one" });
    expect(read.warning).toContain("prev-digest-mismatch");
  });

  test("a tampered record digest stops at its index too", () => {
    const dir = tempDirInsideRepo();
    const ledgerPath = path.join(dir, "audit.jsonl");
    const ledger = new FileAuditLedger(ledgerPath);
    ledger.appendTrustSnapshot({
      digest: "sha256:one",
      epoch: 1,
      issuedAt: NOW,
      expiresAt: null,
      reason: "startup",
    });
    ledger.appendTrustSnapshot({
      digest: "sha256:two",
      epoch: 2,
      issuedAt: NOW,
      expiresAt: null,
      reason: "hot-reload",
    });
    const lines = readFileSync(ledgerPath, "utf8").trim().split("\n");
    const tampered = JSON.parse(lines[1] ?? "{}") as Record<string, unknown>;
    tampered.trustSnapshotEpoch = 99;
    writeLines(ledgerPath, [lines[0] ?? "", JSON.stringify(tampered)]);
    const read = readTrustSnapshotHeadFromLedger(ledgerPath);
    expect(read).toMatchObject({ epoch: 1, digest: "sha256:one" });
    expect(read.warning).toContain("record-digest-mismatch");
  });
});
