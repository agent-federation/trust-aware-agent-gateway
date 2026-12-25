#!/usr/bin/env bun
// Thin CLI for the participant join path (Issues #103/#108, S1 + S2).
//
//   bun scripts/join.ts init --domain agent.example.com \
//     --out .well-known/agent-federation --profile ./profile.json \
//     (--key ./participant-ed25519.pem | --generate-key ./participant-ed25519.pem)
//   bun scripts/join.ts register --domain agent.example.com \
//     --dir .well-known/agent-federation --key ./participant-ed25519.pem \
//     --gateway https://gateway.example [--idempotency-key <key>] [--record-out <file>]
//
// `join init` performs no network I/O and calls no gateway endpoint. It writes
// `identity.json` and the RFC 8785 JCS `profile.json` into --out, and prints the
// computed profile digest and descriptor hash. A generated private key is written
// only to the explicit --generate-key path (mode 0600, never overwritten, never
// inside the public --out directory). `join register` delegates the challenge /
// sign / register protocol to src/joinRegister.ts and contacts only the two
// fixed federation endpoints on the explicit gateway origin. Refusals are a
// closed static reason code and fixed message; no path, key material, signature
// or exception text is echoed.

import { existsSync, mkdirSync, readFileSync, realpathSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";
import { defaultUiaRoot, loadUia, type UiaModule } from "../src/adapters/uiaAdapter.js";
import { IDENTITY_PUBLICATION_MAX_BYTES } from "../src/identityPublication.js";
import {
  buildJoinInit,
  generateEd25519KeyPair,
  JOIN_IDENTITY_FILE_NAME,
  JOIN_PROFILE_FILE_NAME,
  joinInitRefusal,
  type JoinInitRefusal,
} from "../src/joinInit.js";
import { joinRegisterRefusal, registerJoin } from "../src/joinRegister.js";
import { PROFILE_MAX_BYTES } from "../src/participantProfile.js";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const USAGE = [
  "Usage:",
  "  bun scripts/join.ts init --domain <home_domain> --out <dir> --profile <file> " +
    "(--key <key-file> | --generate-key <key-file>)",
  "  bun scripts/join.ts register --domain <home_domain> --dir <well-known-dir> " +
    "--key <key-file> --gateway <origin> [--idempotency-key <key>] [--record-out <file>]",
].join("\n");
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

interface RegisterArgs {
  readonly domain: string;
  readonly dir: string;
  readonly key: string;
  readonly gateway: string;
  readonly idempotencyKey?: string;
  readonly recordOut?: string;
}

interface JoinRegisterSummary {
  readonly ok: true;
  readonly gateway: string;
  readonly domain: string;
  readonly participant_id: string;
  readonly identity_version_id: string;
  readonly descriptor_hash: string;
  readonly record: unknown;
  readonly record_file?: string;
}

interface CliFailure {
  readonly ok: false;
  readonly refusal: { readonly ok: false; readonly reason: string; readonly message: string };
  readonly exitCode: number;
}

type CliOutcome =
  | { readonly ok: true; readonly summary: JoinInitSummary | JoinRegisterSummary }
  | CliFailure;
type ParseOutcome = { readonly ok: true; readonly args: InitArgs } | CliFailure;
type ParseRegisterOutcome = { readonly ok: true; readonly args: RegisterArgs } | CliFailure;
type ReadOutcome = { readonly ok: true; readonly bytes: Uint8Array } | CliFailure;

function fail(
  refusal: JoinInitRefusal | { readonly ok: false; readonly reason: string; readonly message: string },
  exitCode?: number,
): CliFailure {
  return {
    ok: false,
    refusal,
    exitCode: exitCode ?? (refusal.reason === "invalid_request" ? 64 : 1),
  };
}

const INIT_FLAGS = new Set(["domain", "out", "profile", "key", "generate-key"]);

function parseInitArgs(argv: string[]): ParseOutcome {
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

const REGISTER_FLAGS = new Set(["domain", "dir", "key", "gateway", "idempotency-key", "record-out"]);

function parseRegisterArgs(argv: string[]): ParseRegisterOutcome {
  if (argv[0] !== "register") {
    return fail(joinRegisterRefusal("invalid_request", USAGE));
  }
  const values = new Map<string, string>();
  let index = 1;
  while (index < argv.length) {
    const raw = argv[index] ?? "";
    if (!raw.startsWith("--")) {
      return fail(joinRegisterRefusal("invalid_request", "The join register arguments are invalid."));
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
        return fail(joinRegisterRefusal("invalid_request", "The join register arguments are invalid."));
      }
      index += 1;
    }
    if (!REGISTER_FLAGS.has(name) || value === undefined || value.length === 0 || values.has(name)) {
      return fail(joinRegisterRefusal("invalid_request", "The join register arguments are invalid."));
    }
    values.set(name, value);
    index += 1;
  }

  const domain = values.get("domain");
  const dir = values.get("dir");
  const key = values.get("key");
  const gateway = values.get("gateway");
  if (domain === undefined) {
    return fail(joinRegisterRefusal("invalid_request", "Missing required --domain argument."));
  }
  if (dir === undefined) {
    return fail(joinRegisterRefusal("invalid_request", "Missing required --dir argument."));
  }
  if (key === undefined) {
    return fail(joinRegisterRefusal("invalid_request", "Missing required --key argument."));
  }
  if (gateway === undefined) {
    return fail(joinRegisterRefusal("invalid_request", "Missing required --gateway argument."));
  }
  const idempotencyKey = values.get("idempotency-key");
  const recordOut = values.get("record-out");
  return {
    ok: true,
    args: {
      domain,
      dir,
      key,
      gateway,
      ...(idempotencyKey === undefined ? {} : { idempotencyKey }),
      ...(recordOut === undefined ? {} : { recordOut }),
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

function readRegisterFile(
  filePath: string,
  maxBytes: number,
  tooLarge: { readonly ok: false; readonly reason: string; readonly message: string },
  unreadableMessage: string,
): ReadOutcome {
  try {
    const info = statSync(filePath);
    if (!info.isFile()) return fail(joinRegisterRefusal("invalid_request", unreadableMessage));
    if (info.size > maxBytes) return fail(tooLarge);
    return { ok: true, bytes: new Uint8Array(readFileSync(filePath)) };
  } catch {
    return fail(joinRegisterRefusal("invalid_request", unreadableMessage));
  }
}

async function loadJoinUia(): Promise<{ readonly ok: true; readonly uia: UiaModule } | CliFailure> {
  const envUiaRoot = process.env.GATEWAY_UIA_ROOT;
  const uiaRoot = envUiaRoot !== undefined && envUiaRoot.length > 0 ? envUiaRoot : defaultUiaRoot(REPO_ROOT);
  if (uiaRoot === null) {
    return fail(joinInitRefusal("internal_error", "The pinned UIA library could not be loaded."));
  }
  try {
    return { ok: true, uia: await loadUia(REPO_ROOT, { uiaRoot }) };
  } catch {
    return fail(joinInitRefusal("internal_error", "The pinned UIA library could not be loaded."));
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

  const loadedUia = await loadJoinUia();
  if (!loadedUia.ok) return loadedUia;

  const built = buildJoinInit(
    { homeDomain: args.domain, profileBytes: profile.bytes, key: keyBytes, now: Date.now() },
    loadedUia.uia,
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

async function runRegister(argv: string[]): Promise<CliOutcome> {
  const parsed = parseRegisterArgs(argv);
  if (!parsed.ok) return parsed;
  const args = parsed.args;

  const dir = path.resolve(args.dir);
  const identityPath = path.join(dir, JOIN_IDENTITY_FILE_NAME);
  const profilePath = path.join(dir, JOIN_PROFILE_FILE_NAME);
  const keyPath = path.resolve(args.key);
  const recordOutPath = args.recordOut === undefined ? undefined : path.resolve(args.recordOut);

  if (recordOutPath !== undefined) {
    const realRecordOut = realPathForComparison(recordOutPath);
    const inputPaths = [
      realPathForComparison(identityPath),
      realPathForComparison(profilePath),
      realPathForComparison(keyPath),
    ];
    if (inputPaths.includes(realRecordOut)) {
      return fail(
        joinRegisterRefusal("invalid_request", "The record file must not be one of the input files."),
      );
    }
  }

  // Read identity/profile/key locally (bounded) before any network I/O. The
  // library validates shape, binding, profile hash and key/credential parity.
  const identity = readRegisterFile(
    identityPath,
    IDENTITY_PUBLICATION_MAX_BYTES,
    joinRegisterRefusal("identity_publication_invalid"),
    "The identity publication file could not be read.",
  );
  if (!identity.ok) return identity;
  const profile = readRegisterFile(
    profilePath,
    PROFILE_MAX_BYTES,
    joinRegisterRefusal("profile_body_too_large"),
    "The profile file could not be read.",
  );
  if (!profile.ok) return profile;
  const key = readRegisterFile(
    keyPath,
    KEY_FILE_MAX_BYTES,
    joinRegisterRefusal("no_verification_key"),
    "The key file could not be read.",
  );
  if (!key.ok) return key;

  const loadedUia = await loadJoinUia();
  if (!loadedUia.ok) return loadedUia;

  const outcome = await registerJoin({
    gatewayUrl: args.gateway,
    homeDomain: args.domain,
    identityBytes: identity.bytes,
    profileBytes: profile.bytes,
    key: key.bytes,
    ...(args.idempotencyKey === undefined ? {} : { idempotencyKey: args.idempotencyKey }),
    uia: loadedUia.uia,
    now: Date.now,
  });
  if (!outcome.ok) return fail(outcome);

  if (recordOutPath !== undefined) {
    try {
      writeFileSync(recordOutPath, `${JSON.stringify(outcome.record, null, 2)}\n`);
    } catch {
      return fail(
        joinRegisterRefusal("internal_error", "The acceptance record file could not be written."),
      );
    }
  }

  return {
    ok: true,
    summary: {
      ok: true,
      gateway: outcome.gateway,
      domain: outcome.homeDomain,
      participant_id: outcome.participantId,
      identity_version_id: outcome.identityVersionId,
      descriptor_hash: outcome.descriptorHash,
      record: outcome.record,
      ...(recordOutPath === undefined ? {} : { record_file: recordOutPath }),
    },
  };
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  if (argv.includes("--help") || argv.includes("-h")) {
    console.log(USAGE);
    return;
  }
  const outcome = argv[0] === "register" ? await runRegister(argv) : await runInit(argv);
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
  const refusal = process.argv[2] === "register"
    ? joinRegisterRefusal("internal_error", "The join register operation could not be completed.")
    : joinInitRefusal("internal_error");
  console.error(
    JSON.stringify({ error: { code: refusal.reason, message: refusal.message } }, null, 2),
  );
  process.exitCode = 1;
}
