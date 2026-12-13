#!/usr/bin/env bun
// Signs an evidence bundle with a local Ed25519 key (Issue #23).
//
// THIS IS A DEMO/OFFLINE TOOL. The private key is supplied as a FILE PATH via
// --key and is never read from the repository, never logged, and never sent
// anywhere. The server never signs anything: verification is the gateway's only
// cryptographic operation, so a compromised gateway can refuse evidence but
// cannot mint it.
//
// Usage:
//   bun run scripts/sign-bundle.ts \
//     --key /path/to/private-key.json \
//     --target fixtures/registry/demo-signed-target.json \
//     --evidence fixtures/targets/demo-analysis-agent.json \
//     --out fixtures/evidence/demo-analysis-agent.bundle.json
//
// The private-key file is the JSON written by `bun run scripts/generate-key.ts`.

import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { BUNDLE_FORMAT_VERSION, type BundlePayload, signBundle } from "../src/signedBundle.js";
import { BUNDLE_PURPOSE } from "../src/trustRoots.js";

function arg(name: string): string {
  const index = process.argv.indexOf(`--${name}`);
  const value = index === -1 ? undefined : process.argv[index + 1];
  if (value === undefined) throw new Error(`missing --${name}`);
  return value;
}

const keyFile = arg("key");
const evidencePath = arg("evidence");
const outPath = arg("out");
const targetRef = arg("targetRef");
const participantId = arg("participantId");
const identityVersionId = arg("identityVersionId");
const originVersionId = arg("originVersionId");

const key = JSON.parse(readFileSync(keyFile, "utf8")) as {
  keyId: string;
  privateRaw: string;
};
const evidence = JSON.parse(readFileSync(evidencePath, "utf8")) as unknown;

const payload: BundlePayload = {
  purpose: BUNDLE_PURPOSE,
  formatVersion: BUNDLE_FORMAT_VERSION,
  targetRef,
  participantId,
  identityVersionId,
  originVersionId,
  evidence,
};

const bundle = signBundle(
  payload,
  key.keyId,
  new Uint8Array(Buffer.from(key.privateRaw, "base64url")),
);
writeFileSync(path.resolve(outPath), `${JSON.stringify(bundle, null, 2)}\n`);
console.log(`signed ${targetRef} with ${key.keyId} -> ${outPath}`);
