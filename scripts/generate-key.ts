#!/usr/bin/env bun
// Generates an Ed25519 key pair for signing evidence bundles (Issue #23).
//
// Writes the PRIVATE key to a path outside the repository (default /tmp) and
// prints the PUBLIC half to paste into src/trustRoots.ts. Adding a key to the
// trust root is therefore a reviewed source change, never a runtime operation.
//
// Usage: bun run scripts/generate-key.ts --keyId dev:my-key-2026-12 [--out /tmp/key.json]

import { generateKeyPairSync } from "node:crypto";
import { writeFileSync } from "node:fs";

function arg(name: string, fallback?: string): string {
  const index = process.argv.indexOf(`--${name}`);
  const value = index === -1 ? undefined : process.argv[index + 1];
  if (value === undefined) {
    if (fallback === undefined) throw new Error(`missing --${name}`);
    return fallback;
  }
  return value;
}

const keyId = arg("keyId");
const out = arg("out", "/tmp/evidence-signing-key.json");

const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const publicRaw = (publicKey.export({ format: "jwk" }) as { x: string }).x;
const privateRaw = (privateKey.export({ format: "jwk" }) as { d: string }).d;

writeFileSync(out, JSON.stringify({ keyId, publicKeyRaw: publicRaw, privateRaw }, null, 2), {
  mode: 0o600,
});

console.log(`private key written to ${out} (mode 600) — do NOT commit it`);
console.log(`public half for src/trustRoots.ts:\n  keyId: "${keyId}",\n  publicKeyRaw: "${publicRaw}",`);
