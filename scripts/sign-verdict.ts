#!/usr/bin/env bun
// Signs one assessor verdict (Issue #57). OFFLINE TOOL — the gateway verifies and
// never holds an assessor's key, so a compromised gateway cannot mint verdicts in
// an assessor's name.
//
//   bun run scripts/sign-verdict.ts --key /tmp/assessor-keys.json --which a1 \
//     --assessor domain:assessor.a --claim identity-binding --outcome supports \
//     --out fixtures/verdicts/assessor-a-identity-binding.json

import { readFileSync, writeFileSync } from "node:fs";
import {
  type VerdictClaim,
  signVerdict,
  VERDICT_FORMAT_VERSION,
  VERDICT_PURPOSE,
} from "../src/assessorVerdict.js";

function arg(name: string): string {
  const index = process.argv.indexOf(`--${name}`);
  const value = index === -1 ? undefined : process.argv[index + 1];
  if (value === undefined) throw new Error(`missing --${name}`);
  return value;
}

const keys = JSON.parse(readFileSync(arg("key"), "utf8")) as Record<
  string,
  { keyId: string; privateRaw: string }
>;
const which = arg("which");
const key = keys[which];
if (key === undefined) throw new Error(`no key "${which}" in ${arg("key")}`);

const verdict = signVerdict(
  {
    purpose: VERDICT_PURPOSE,
    formatVersion: VERDICT_FORMAT_VERSION,
    assessorId: arg("assessor"),
    // The demo subject: the one target the demo evaluates.
    targetRef: arg("targetRef"),
    participantId: arg("participantId"),
    identityVersionId: arg("identityVersionId"),
    originVersionId: arg("originVersionId"),
    claim: arg("claim") as VerdictClaim,
    claimOutcome: arg("outcome") as "supports" | "contradicts",
    assertedAt: arg("assertedAt"),
  },
  key.keyId,
  new Uint8Array(Buffer.from(key.privateRaw, "base64url")),
);
writeFileSync(arg("out"), `${JSON.stringify(verdict, null, 2)}\n`);
console.log(`signed ${verdict.payload.assessorId} / ${verdict.payload.claim} -> ${arg("out")}`);
