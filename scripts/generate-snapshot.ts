#!/usr/bin/env bun
// Generates and signs a trust-config snapshot (Issue #62). OFFLINE TOOL: the
// gateway verifies snapshots and never holds the authority's private key, so a
// compromised gateway cannot mint a new trust configuration.
//
// Two uses:
//
//   genesis   from an explicit key list:
//     bun run scripts/generate-snapshot.ts --key /tmp/authority.json \
//       --keys /tmp/genesis-keys.json --epoch 1 \
//       --issued-at 2023-11-01T00:00:00.000Z --expires-at 2035-01-01T00:00:00.000Z \
//       --out fixtures/trust-snapshot.json
//
//   rotation  from the current snapshot (bumps the epoch, chains the digest):
//     bun run scripts/generate-snapshot.ts --key /tmp/authority.json \
//       --from fixtures/trust-snapshot.json --revoke demo:old-key \
//       --out /tmp/trust-snapshot-2.json
//
// The authority key file is the JSON written by scripts/generate-key.ts
// ({ keyId, publicKeyRaw, privateRaw }); it is read from a path, never from the
// repository, and never printed.

import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import {
  signTrustSnapshot,
  TRUST_SNAPSHOT_GENESIS_DIGEST,
  TRUST_SNAPSHOT_SCHEMA,
  trustSnapshotDigest,
  type TrustSnapshotKey,
  type TrustSnapshotPayload,
  parseTrustSnapshot,
} from "../src/trustSnapshot.js";

function arg(name: string): string | undefined {
  const index = process.argv.indexOf(`--${name}`);
  return index === -1 ? undefined : process.argv[index + 1];
}

function required(name: string): string {
  const value = arg(name);
  if (value === undefined) throw new Error(`missing --${name}`);
  return value;
}

function repeated(name: string): string[] {
  const out: string[] = [];
  for (let index = 0; index < process.argv.length; index += 1) {
    if (process.argv[index] === `--${name}`) {
      const value = process.argv[index + 1];
      if (value === undefined) throw new Error(`missing value for --${name}`);
      out.push(value);
    }
  }
  return out;
}

const authority = JSON.parse(readFileSync(required("key"), "utf8")) as {
  keyId: string;
  privateRaw: string;
};

const fromPath = arg("from");
const previous =
  fromPath === undefined
    ? null
    : parseTrustSnapshot(
        JSON.parse(readFileSync(path.resolve(fromPath), "utf8")),
      );

const keysPath = arg("keys");
const keys: TrustSnapshotKey[] =
  keysPath === undefined
    ? [...(previous?.keys ?? [])]
    : (JSON.parse(readFileSync(path.resolve(keysPath), "utf8")) as TrustSnapshotKey[]);

const drop = new Set(repeated("drop"));
const kept = keys.filter((key) => !drop.has(key.keyId));
const notBefore = arg("not-before");
const notAfter = arg("not-after");
const windowed = kept.map((key) => ({
  ...key,
  ...(notBefore === undefined ? {} : { notBefore }),
  ...(notAfter === undefined ? {} : { notAfter }),
}));

const revoked = [...new Set([...(previous?.revoked_key_ids ?? []), ...repeated("revoke")])];
const epoch = Number(arg("epoch") ?? (previous === null ? 1 : previous.epoch + 1));
const previousDigest =
  arg("previous-snapshot-digest") ??
  (previous === null ? TRUST_SNAPSHOT_GENESIS_DIGEST : trustSnapshotDigest(previous));
const issuedAt = arg("issued-at") ?? previous?.issued_at ?? "2023-11-01T00:00:00.000Z";
const expiresAt = arg("expires-at") ?? previous?.expires_at ?? "2035-01-01T00:00:00.000Z";

const payload: TrustSnapshotPayload = {
  schema: TRUST_SNAPSHOT_SCHEMA,
  epoch,
  previous_snapshot_digest: previousDigest,
  issued_at: issuedAt,
  expires_at: expiresAt,
  keys: windowed,
  revoked_key_ids: revoked,
};

const snapshot = signTrustSnapshot(
  payload,
  authority.keyId,
  new Uint8Array(Buffer.from(authority.privateRaw, "base64url")),
);
const out = required("out");
writeFileSync(path.resolve(out), `${JSON.stringify(snapshot, null, 2)}\n`);

console.log(`epoch ${String(snapshot.epoch)} -> ${out}`);
console.log(`previous: ${snapshot.previous_snapshot_digest}`);
console.log(`digest:   ${trustSnapshotDigest(snapshot)}`);
console.log(`keys:     ${snapshot.keys.map((key) => key.keyId).join(", ") || "(none)"}`);
console.log(`revoked:  ${snapshot.revoked_key_ids.join(", ") || "(none)"}`);
