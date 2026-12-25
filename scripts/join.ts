#!/usr/bin/env bun
// Thin CLI for the offline participant join init generator (Issue #103, S1).
//
//   bun scripts/join.ts init --domain agent.example.com \
//     --out .well-known/agent-federation --profile ./profile.json \
//     (--key ./participant-ed25519.pem | --generate-key ./participant-ed25519.pem)
//
// `join init` performs no network I/O and calls no gateway endpoint. It writes
// `identity.json` and the RFC 8785 JCS `profile.json` into --out, and prints the
// computed profile digest and descriptor hash. A generated private key is written
// only to the explicit --generate-key path (mode 0600, never overwritten, never
// inside the public --out directory). Refusals are a closed static reason code
// and fixed message; no path, key material or exception text is echoed.

import { existsSync, mkdirSync, readFileSync, realpathSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";
import { defaultUiaRoot, loadUia } from "../src/adapters/uiaAdapter.js";
import {
  buildJoinInit,
  generateEd25519KeyPair,
  JOIN_IDENTITY_FILE_NAME,
  JOIN_PROFILE_FILE_NAME,
  joinInitRefusal,
  type JoinInitRefusal,
} from "../src/joinInit.js";
import { PROFILE_MAX_BYTES } from "../src/participantProfile.js";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const USAGE =
  "Usage: bun scripts/join.ts init --domain <home_domain> --out <dir> --profile <file> " +
  "(--key <key-file> | --generate-key <key-file>)";
const KEY_FILE_MAX_BYTES = 16_384;

interface InitArgs {
  readonly domain: string;
  readonly out: string;
  readonly profile: string;
  readonly key?: string;
  readonly generateKey?: string;
}

interface JoinInitSummary {
  readonly ok: true;
  readonly domain: string;
  readonly participant_id: string;
  readonly identity_version_id: string;
  readonly descriptor_hash: string;
  readonly profile_sha256: string;
  readonly profile_hash_ref: string;
  readonly identity_file: string;
  readonly profile_file: string;
  readonly key_file: string;
  readonly key_generated: boolean;
  readonly public_key_canonical: string;
}

interface CliFailure {
  readonly ok: false;
  readonly refusal: JoinInitRefusal;
  readonly exitCode: number;
}

type CliOutcome = { readonly ok: true; readonly summary: JoinInitSummary } | CliFailure;
type ParseOutcome = { readonly ok: true; readonly args: InitArgs } | CliFailure;
type ReadOutcome = { readonly ok: true; readonly bytes: Uint8Array } | CliFailure;

function fail(refusal: JoinInitRefusal, exitCode?: number): CliFailure {
  return {
    ok: false,
    refusal,
    exitCode: exitCode ?? (refusal.reason === "invalid_request" ? 64 : 1),
  };
}

const INIT_FLAGS = new Set(["domain", "out", "profile", "key", "generate-key"]);

function parseInitArgs(argv: string[]): ParseOutcome {
  if (argv[0] === "register") {
    return fail(
      joinInitRefusal(
        "invalid_request",
        "join register is not implemented in this slice; only offline join init is supported.",
      ),
    );
  }
  if (argv[0] !== "init") {
    return fail(joinInitRefusal("invalid_request", USAGE));
  }
  const values = new Map<string, string>();
  let index = 1;
  while (index < argv.length) {
    const raw = argv[index] ?? "";
    if (!raw.startsWith("--")) {
      return fail(joinInitRefusal("invalid_request", "The join init arguments are invalid."));
    }
    let name: string;
    let value: string | undefined;
    const equals = raw.indexOf("=");
    if (equals >= 0) {
      name = raw.slice(2, equals);
      value = raw.slice(equals + 1);
    } else {
      name = raw.slice(2);
      value = argv[index + 1];
      if (value === undefined) {
        return fail(joinInitRefusal("invalid_request", "The join init arguments are invalid."));
      }
      index += 1;
    }
    if (
      !INIT_FLAGS.has(name) ||
      value === undefined ||
      value.length === 0 ||
      values.has(name)
    ) {
      return fail(joinInitRefusal("invalid_request", "The join init arguments are invalid."));
    }
    values.set(name, value);
    index += 1;
  }

  const domain = values.get("domain");
  if (domain === undefined) {
    return fail(joinInitRefusal("invalid_request", "Missing required --domain argument."));
  }
  const out = values.get("out");
  if (out === undefined) {
    return fail(joinInitRefusal("invalid_request", "Missing required --out argument."));
  }
  const profile = values.get("profile");
  if (profile === undefined) {
    return fail(
      joinInitRefusal("invalid_request", "Missing required --profile argument; join init does not invent a profile."),
    );
  }
  const key = values.get("key");
  const generateKey = values.get("generate-key");
  if ((key === undefined) === (generateKey === undefined)) {
    return fail(
      joinInitRefusal("invalid_request", "Provide exactly one of --key <file> or --generate-key <file>."),
    );
  }
  return {
    ok: true,
    args: {
      domain,
      out,
      profile,
      ...(key === undefined ? {} : { key }),
      ...(generateKey === undefined ? {} : { generateKey }),
    },
  };
}

function realPathForComparison(target: string): string {
  const absolute = path.resolve(target);
  const missing: string[] = [];
  let current = absolute;
  while (true) {
    try {
      const resolved = realpathSync(current);
      return missing.length === 0 ? resolved : path.join(resolved, ...missing.reverse());
    } catch {
      const parent = path.dirname(current);
      if (parent === current) return absolute;
      missing.push(path.basename(current));
      current = parent;
    }
  }
}

function isInsideDirectory(directory: string, candidate: string): boolean {
  const relative = path.relative(directory, candidate);
  return (
    relative === "" ||
    (!path.isAbsolute(relative) && relative !== ".." && !relative.startsWith(`..${path.sep}`))
  );
}

function readProfileBytes(profilePath: string): ReadOutcome {
  try {
    const info = statSync(profilePath);
    if (!info.isFile()) {
      return fail(joinInitRefusal("invalid_request", "The profile file could not be read."));
    }
    if (info.size > PROFILE_MAX_BYTES) return fail(joinInitRefusal("profile_body_too_large"));
    return { ok: true, bytes: new Uint8Array(readFileSync(profilePath)) };
  } catch {
    return fail(joinInitRefusal("invalid_request", "The profile file could not be read."));
  }
}

function readExistingKeyBytes(keyPath: string): ReadOutcome {
  try {
    const info = statSync(keyPath);
    if (!info.isFile() || info.size > KEY_FILE_MAX_BYTES) return fail(joinInitRefusal("no_verification_key"));
    return { ok: true, bytes: new Uint8Array(readFileSync(keyPath)) };
  } catch {
    return fail(joinInitRefusal("no_verification_key"));
  }
}

async function runInit(argv: string[]): Promise<CliOutcome> {
  const parsed = parseInitArgs(argv);
  if (!parsed.ok) return parsed;
  const args = parsed.args;

  const outDir = path.resolve(args.out);
  const profilePath = path.resolve(args.profile);
  const keyPath = path.resolve(args.generateKey ?? args.key ?? "");
  // Resolve real paths so a symlinked --out, key or profile cannot bypass the
  // public-output and input/output collision checks.
  const realOutDir = realPathForComparison(outDir);
  const realProfilePath = realPathForComparison(profilePath);
  const realKeyPath = realPathForComparison(keyPath);
  const outputPaths = [
    realPathForComparison(path.join(outDir, JOIN_IDENTITY_FILE_NAME)),
    realPathForComparison(path.join(outDir, JOIN_PROFILE_FILE_NAME)),
  ];

  if (outputPaths.includes(realProfilePath)) {
    return fail(
      joinInitRefusal("invalid_request", "The profile file must not be one of the output files."),
    );
  }
  if (outputPaths.includes(realKeyPath)) {
    return fail(
      joinInitRefusal("invalid_request", "The key file must not be one of the output files."),
    );
  }
  if (isInsideDirectory(realOutDir, realKeyPath)) {
    return fail(
      joinInitRefusal("invalid_request", "The key file must be outside the public output directory."),
    );
  }

  if (args.generateKey !== undefined && existsSync(keyPath)) {
    return fail(
      joinInitRefusal("invalid_request", "The generated key file already exists; refusing to overwrite it."),
    );
  }

  const profile = readProfileBytes(profilePath);
  if (!profile.ok) return profile;

  let keyBytes: Uint8Array;
  let generatedPrivateKeyPem: string | null = null;
  if (args.generateKey !== undefined) {
    try {
      const generated = generateEd25519KeyPair();
      generatedPrivateKeyPem = generated.privateKeyPem;
      keyBytes = new TextEncoder().encode(generated.privateKeyPem);
    } catch {
      return fail(joinInitRefusal("internal_error", "The ed25519 key pair could not be generated."));
    }
  } else {
    const existing = readExistingKeyBytes(keyPath);
    if (!existing.ok) return existing;
    keyBytes = existing.bytes;
  }

  const envUiaRoot = process.env.GATEWAY_UIA_ROOT;
  const uiaRoot = envUiaRoot !== undefined && envUiaRoot.length > 0 ? envUiaRoot : defaultUiaRoot(REPO_ROOT);
  if (uiaRoot === null) {
    return fail(joinInitRefusal("internal_error", "The pinned UIA library could not be loaded."));
  }
  let uia;
  try {
    uia = await loadUia(REPO_ROOT, { uiaRoot });
  } catch {
    return fail(joinInitRefusal("internal_error", "The pinned UIA library could not be loaded."));
  }

  const built = buildJoinInit(
    { homeDomain: args.domain, profileBytes: profile.bytes, key: keyBytes, now: Date.now() },
    uia,
  );
  if (!built.ok) return fail(built);

  if (args.generateKey !== undefined) {
    const pem = built.privateKeyPem ?? generatedPrivateKeyPem;
    if (pem === null || pem === undefined) {
      return fail(joinInitRefusal("internal_error", "The generated key file could not be written."));
    }
    try {
      mkdirSync(path.dirname(keyPath), { recursive: true, mode: 0o700 });
      writeFileSync(keyPath, pem, { mode: 0o600, flag: "wx" });
    } catch (error) {
      const code = (error as { readonly code?: unknown }).code;
      if (code === "EEXIST") {
        return fail(
          joinInitRefusal("invalid_request", "The generated key file already exists; refusing to overwrite it."),
        );
      }
      return fail(joinInitRefusal("internal_error", "The generated key file could not be written."));
    }
  }

  const identityFile = path.join(outDir, JOIN_IDENTITY_FILE_NAME);
  const profileFile = path.join(outDir, JOIN_PROFILE_FILE_NAME);
  try {
    mkdirSync(outDir, { recursive: true });
    writeFileSync(profileFile, built.canonicalProfileBytes);
    writeFileSync(identityFile, built.identityBytes);
  } catch {
    return fail(joinInitRefusal("internal_error", "The join init outputs could not be written."));
  }

  return {
    ok: true,
    summary: {
      ok: true,
      domain: built.homeDomain,
      participant_id: built.participantId,
      identity_version_id: built.identityVersionId,
      descriptor_hash: built.descriptorHash,
      profile_sha256: built.profileSha256,
      profile_hash_ref: built.profileUrn,
      identity_file: identityFile,
      profile_file: profileFile,
      key_file: keyPath,
      key_generated: args.generateKey !== undefined,
      public_key_canonical: built.publicKeyCanonical,
    },
  };
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  if (argv.includes("--help") || argv.includes("-h")) {
    console.log(USAGE);
    return;
  }
  const outcome = await runInit(argv);
  if (outcome.ok) {
    console.log(JSON.stringify(outcome.summary, null, 2));
    return;
  }
  console.error(
    JSON.stringify(
      { error: { code: outcome.refusal.reason, message: outcome.refusal.message } },
      null,
      2,
    ),
  );
  process.exitCode = outcome.exitCode;
}

try {
  await main();
} catch {
  const refusal = joinInitRefusal("internal_error");
  console.error(
    JSON.stringify({ error: { code: refusal.reason, message: refusal.message } }, null, 2),
  );
  process.exitCode = 1;
}
