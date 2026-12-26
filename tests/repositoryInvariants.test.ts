// Repository invariants as executable checks (Issue #74).
//
// The rules this file enforces are written in AGENTS.md and in the public docs.
// Prose is read once and forgotten; several of these rules had already been
// broken repeatedly while the sentence saying so sat in the working guide.
//
// WHAT THIS FILE IS NOT
//
// It does not check that the documentation is TRUE. Most of what AGENTS.md says
// ("accepted only when every required rule is satisfied") cannot be checked by
// reading a file, and pretending otherwise would be worse than skipping it —
// a check that passes regardless is a guarantee on paper.
//
// It checks the mechanically checkable subset, and the cases that are
// deliberately NOT here are listed at the bottom so nobody assumes coverage that
// does not exist.

import { describe, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";

const REPO_ROOT = path.resolve(import.meta.dir, "..");

/** Every file git tracks in this repository. */
function trackedFiles(): string[] {
  const out = execFileSync("git", ["ls-files"], { cwd: REPO_ROOT, encoding: "utf8" });
  return out.split("\n").filter((line) => line !== "");
}

function readRepoFile(relative: string): string {
  return readFileSync(path.join(REPO_ROOT, relative), "utf8");
}

// ---- the trust root holds public keys, never seeds ------------------------

/**
 * The trust root moved into a SIGNED SNAPSHOT (`fixtures/trust-snapshot.json`,
 * Issue #62) while this file was being written, so the check reads the snapshot
 * rather than a code constant. That is the better home for it: the keys are now
 * part of an artifact with its own epoch, digest and signature instead of being
 * a value compiled into the binary.
 */
const snapshot = JSON.parse(readRepoFile("fixtures/trust-snapshot.json")) as {
  keys: { keyId: string; publicKeyBase64: string; scopes: string[] }[];
  epoch: number;
  signature: unknown;
};

describe("invariant: the gateway never holds a signing key", () => {
  test("every pinned key is a 32-byte PUBLIC key", () => {
    // An Ed25519 public key is exactly 32 bytes and a seed is also 32 bytes, so
    // length alone proves nothing. What this can prove is the ENCODING: the
    // snapshot carries `publicKeyBase64`, and no field anywhere carries the
    // private components.
    expect(snapshot.keys.length).toBeGreaterThan(0);
    for (const key of snapshot.keys) {
      expect(key.publicKeyBase64, key.keyId).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(Object.keys(key), key.keyId).not.toContain("d");
    }
  });

  test("no tracked file contains a private key block", () => {
    const offenders: string[] = [];
    for (const file of trackedFiles()) {
      if (file === "bun.lock" || file.startsWith(".agents/")) continue;
      const absolute = path.join(REPO_ROOT, file);
      if (!existsSync(absolute) || !statSync(absolute).isFile()) continue;
      // Binary-ish files are skipped: the marker only means something in text.
      if (/\.(png|jpg|jpeg|gif|webp|ico|woff2?|tgz|gz|zip)$/i.test(file)) continue;
      const text = readFileSync(absolute, "utf8");
      if (/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/.test(text)) offenders.push(file);
    }
    expect(offenders).toEqual([]);
  });

  test("no tracked file carries a private JWK component for a pinned key", () => {
    // A JWK private key is identified by the "d" member. Searching for `"d"`
    // alone would match every document, so this looks for one next to a pinned
    // public value — the shape a leaked seed would actually take here.
    const offenders: string[] = [];
    const publicValues = snapshot.keys.map((key) => key.publicKeyBase64);
    for (const file of trackedFiles()) {
      if (file.startsWith(".agents/") || file === "bun.lock") continue;
      const absolute = path.join(REPO_ROOT, file);
      if (!existsSync(absolute) || !statSync(absolute).isFile()) continue;
      if (!/\.(json|ts|md|yml|yaml)$/i.test(file)) continue;
      const text = readFileSync(absolute, "utf8");
      if (
        publicValues.some((value) => text.includes(value)) &&
        /"privateRaw"|privateKeySeed\s*=\s*"/.test(text)
      ) {
        offenders.push(file);
      }
    }
    expect(offenders).toEqual([]);
  });

  test("the admission v2 path holds no signing key", () => {
    // The gateway verifies participant proofs; it never generates or uses a
    // private signing key, including on the resolved identity path.
    const admissionModules = [
      "src/admission.ts",
      "src/admissionQuota.ts",
      "src/joinRateLimit.ts",
      "src/identityPublication.ts",
      "src/federationFetch.ts",
      "scripts/admission.ts",
    ];
    for (const file of admissionModules) {
      const text = readRepoFile(file);
      expect(text, file).not.toMatch(
        /\bcreatePrivateKey\b|\bgenerateKeyPair(?:Sync)?\b|\bprivateKey\b|\bcryptoSign\b|\bsign\s*\(/,
      );
    }
  });

  test("admission and discovery responses carry no credential, token or signing material", async () => {
    // Issue #87: the verifier-only admission path must never turn a response
    // into a credential/token or leak key/signature material. Assert on real
    // route/tool responses, not on prose.
    const { mkdtempSync, rmSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const { createHandler } = await import("../src/demoServer.js");
    const { createGatewayServer } = await import("../src/mcpServer.js");
    const { FileAdmissionStore, registrationSigningPayload, resolvedRegistrationSigningPayload } =
      await import("../src/admission.js");
    const { canonicalProfileFromBytes, profileBytesOf } = await import("../src/participantProfile.js");
    const { defaultUiaRoot, loadUia } = await import("../src/adapters/uiaAdapter.js");
    const { Client } = await import("@modelcontextprotocol/sdk/client/index.js");
    const { InMemoryTransport } = await import("@modelcontextprotocol/sdk/inMemory.js");
    const invariantUiaRoot = process.env.GATEWAY_UIA_ROOT ?? defaultUiaRoot(REPO_ROOT);
    const invariantUiaAvailable =
      invariantUiaRoot !== null && existsSync(path.join(invariantUiaRoot, "src", "index.ts"));
    const invariantProfile = profileBytesOf(
      JSON.stringify(
        {
          profile_version: "0.1.0",
          role: "worker",
          capabilities: [],
          interfaces: [],
          constraints: {},
        },
        null,
        2,
      ),
    );
    const invariantDigest = canonicalProfileFromBytes(invariantProfile);
    if (!invariantDigest.ok) throw new Error("invariant profile fixture is invalid");
    const invariantProfileRef = invariantDigest.urn;
    const invariantOperatorToken = "invariant-operator-token";
    const invariantAuth = `Bearer ${invariantOperatorToken}`;
    let invariantIdentityBytes: Uint8Array | null = null;

    const forbiddenKey =
      /(?:token|secret|password|credential|signature|authorization|bearer|private.?key|public.?key)/i;
    const forbiddenText = /-----BEGIN [A-Z ]*PRIVATE KEY-----|\bBearer\s+\S+|\bBasic\s+\S+/;
    const checkResponse = (label: string, value: unknown): void => {
      const seen = new Set<object>();
      const visit = (node: unknown, at: string): void => {
        if (typeof node === "string") {
          expect(forbiddenText.test(node), `${label} ${at}`).toBe(false);
          return;
        }
        if (node === null || typeof node !== "object") return;
        if (seen.has(node)) return;
        seen.add(node);
        if (Array.isArray(node)) {
          for (let index = 0; index < node.length; index += 1) {
            visit(node[index], `${at}[${String(index)}]`);
          }
          return;
        }
        for (const [key, child] of Object.entries(node as Record<string, unknown>)) {
          expect(forbiddenKey.test(key), `${label} key ${at}.${key}`).toBe(false);
          visit(child, `${at}.${key}`);
        }
      };
      visit(value, "$");
    };

    const dir = mkdtempSync(path.join(tmpdir(), "tagw-invariant-admission-"));
    try {
      const storeDir = path.join(dir, "admission");
      const store = new FileAdmissionStore(storeDir);
      store.commit({
        record: {
          acceptance_id: "acceptance:admission:invariant",
          subject_version_id: "idv:demo.admission@1",
          accepting_domain: "domain:demo.gateway",
          context_scope: "probation",
          grounding_assessments: [],
          decision: "ACCEPTED",
          policy_rule_ref: "federation:admission:probation:v0.1",
          decided_by_principal: "gateway:admission-verifier",
          decided_at: 1_800_000_000_000,
        },
      });
      const handler = createHandler(
        {
          cbRepoRoot: "/pins/contract-builder",
          uiaRoot: invariantUiaRoot ?? "/pins/uia",
          auditLedgerPath: path.join(dir, "audit.jsonl"),
          admissionStoreDir: storeDir,
          now: 1_800_000_000_000,
        },
        {
          env: { GATEWAY_ADMISSION_OPERATOR_TOKEN: invariantOperatorToken },
          admissionNow: () => 1_800_000_000_000,
          profileFetch: async () => ({
            ok: true,
            url: "https://participant.invariant/.well-known/agent-federation/profile.json",
            bytes: invariantProfile,
          }),
          identityPublicationFetch: async () =>
            invariantIdentityBytes === null
              ? { ok: false, reason: "identity_fetch_failed" }
              : {
                  ok: true,
                  url: "https://participant.invariant/.well-known/agent-federation/identity.json",
                  bytes: invariantIdentityBytes,
                },
          logger: () => undefined,
        },
      );

      const challenge = await handler(new Request("http://localhost:8080/federation/challenge"));
      expect(challenge.status).toBe(200);
      const challengeBody = (await challenge.json()) as Record<string, unknown>;
      expect(Object.keys(challengeBody).sort()).toEqual(["expiresAt", "nonce"]);
      checkResponse("challenge", challengeBody);

      const malformed = await handler(
        new Request("http://localhost:8080/federation/register", {
          method: "POST",
          headers: { "content-type": "application/json", authorization: invariantAuth },
          body: JSON.stringify({ participant_id: "p", unknown_field: true }),
        }),
      );
      expect(malformed.status).toBe(400);
      const malformedBody = (await malformed.json()) as Record<string, unknown>;
      checkResponse("invalid register", malformedBody);

      if (invariantUiaAvailable && invariantUiaRoot !== null) {
        const { generateKeyPairSync, sign: cryptoSign } = await import("node:crypto");
        const uia = await loadUia(REPO_ROOT, { uiaRoot: invariantUiaRoot });
        const keypair = generateKeyPairSync("ed25519");
        const der = keypair.publicKey.export({ format: "der", type: "spki" }) as Buffer;
        const publicKeyCanonical = Buffer.from(der.subarray(der.length - 32)).toString("base64url");
        const participant_id = "participant:demo.invariant";
        const identity_version_id = "idv:demo.invariant@1";
        const participant_record = {
          id: participant_id,
          kind: "AGENT",
          home_domain: "participant.invariant",
          registered_at: 1_799_999_000_000,
        };
        const identity_version_descriptor = {
          id: identity_version_id,
          participant_id,
          version_label: "1.0.0",
          version_scheme: "SEMVER_2",
          declared_protocols: ["mcp", invariantProfileRef],
          public_credentials: [
            {
              credential_id: "cred:demo.invariant",
              issuer_domain: "domain:participant.invariant",
              usage: ["AUTHENTICATION"],
              algorithm_family: "ed25519",
              public_key_canonical: publicKeyCanonical,
              not_before: 1_799_999_000_000,
            },
          ],
          lineage: [],
          published_at: 1_799_999_000_000,
        };
        const successChallenge = await handler(new Request("http://localhost:8080/federation/challenge"));
        const successChallengeBody = (await successChallenge.json()) as { nonce: string };
        const fields = {
          participant_id,
          identity_version_id,
          profileHashRef: invariantProfileRef,
          nonce: successChallengeBody.nonce,
          idempotencyKey: "invariant-success",
          participant_record,
          identity_version_descriptor,
        };
        const descriptorHash = uia.descriptorHash(identity_version_descriptor);
        const payload = registrationSigningPayload({ ...fields, signature: "" }, descriptorHash);
        const signature = Buffer.from(cryptoSign(null, Buffer.from(payload), keypair.privateKey)).toString(
          "base64url",
        );
        const success = await handler(
          new Request("http://localhost:8080/federation/register", {
            method: "POST",
            headers: { "content-type": "application/json", authorization: invariantAuth },
            body: JSON.stringify({ ...fields, signature }),
          }),
        );
        expect(success.status).toBe(200);
        const successBody = (await success.json()) as Record<string, unknown>;
        expect(Object.keys(successBody).sort()).toEqual(
          [
            "acceptance_id",
            "subject_version_id",
            "accepting_domain",
            "context_scope",
            "grounding_assessments",
            "decision",
            "policy_rule_ref",
            "decided_by_principal",
            "decided_at",
          ].sort(),
        );
        checkResponse("register success", successBody);

        // Resolved v2 path: no operator token, publication fetched from the
        // participant home_domain, exact §9.1 record response. No token,
        // credential, signature or key material appears in any response.
        const resolvedHomeDomain = "participant.invariant";
        const resolvedParticipantId = `participant:${resolvedHomeDomain}`;
        const resolvedVersionId = "idv:participant.invariant@1";
        const resolvedParticipant = {
          id: resolvedParticipantId,
          kind: "AGENT",
          home_domain: resolvedHomeDomain,
          registered_at: 1_799_999_000_000,
        };
        const resolvedDescriptor = {
          id: resolvedVersionId,
          participant_id: resolvedParticipantId,
          version_label: "1.0.0",
          version_scheme: "SEMVER_2",
          declared_protocols: ["mcp", invariantProfileRef],
          public_credentials: [
            {
              credential_id: "cred:demo.invariant",
              issuer_domain: "domain:participant.invariant",
              usage: ["AUTHENTICATION"],
              algorithm_family: "ed25519",
              public_key_canonical: publicKeyCanonical,
              not_before: 1_799_999_000_000,
            },
          ],
          lineage: [],
          published_at: 1_799_999_000_000,
        };
        invariantIdentityBytes = new TextEncoder().encode(
          JSON.stringify({
            format: "agent-federation/identity-publication/v0",
            participant_record: resolvedParticipant,
            identity_version_descriptor: resolvedDescriptor,
          }),
        );
        const resolvedChallenge = await handler(new Request("http://localhost:8080/federation/challenge"));
        const resolvedChallengeBody = (await resolvedChallenge.json()) as { nonce: string };
        const resolvedFields = {
          participant_id: resolvedParticipantId,
          identity_version_id: resolvedVersionId,
          nonce: resolvedChallengeBody.nonce,
          idempotencyKey: "invariant-resolved-success",
        };
        const resolvedDescriptorHash = uia.descriptorHash(resolvedDescriptor);
        const resolvedPayload = resolvedRegistrationSigningPayload(
          { ...resolvedFields, signature: "" },
          resolvedDescriptorHash,
        );
        const resolvedSignature = Buffer.from(
          cryptoSign(null, Buffer.from(resolvedPayload), keypair.privateKey),
        ).toString("base64url");
        const resolvedSuccess = await handler(
          new Request("http://localhost:8080/federation/register", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ ...resolvedFields, signature: resolvedSignature }),
          }),
        );
        expect(resolvedSuccess.status).toBe(200);
        const resolvedSuccessBody = (await resolvedSuccess.json()) as Record<string, unknown>;
        expect(Object.keys(resolvedSuccessBody).sort()).toEqual(
          [
            "acceptance_id",
            "subject_version_id",
            "accepting_domain",
            "context_scope",
            "grounding_assessments",
            "decision",
            "policy_rule_ref",
            "decided_by_principal",
            "decided_at",
          ].sort(),
        );
        checkResponse("resolved register success", resolvedSuccessBody);

        // A victim participant_id claimed against an attacker-controlled
        // publication is refused with identity_domain_mismatch and leaks
        // nothing but the closed reason.
        const refusedChallenge = await handler(new Request("http://localhost:8080/federation/challenge"));
        const refusedChallengeBody = (await refusedChallenge.json()) as { nonce: string };
        const refusedResolved = await handler(
          new Request("http://localhost:8080/federation/register", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({
              participant_id: "participant:victim.invariant",
              identity_version_id: "idv:victim.invariant@1",
              nonce: refusedChallengeBody.nonce,
              idempotencyKey: "invariant-resolved-refusal",
              signature: "A".repeat(86),
            }),
          }),
        );
        expect(refusedResolved.status).toBe(400);
        const refusedBody = (await refusedResolved.json()) as Record<string, unknown>;
        expect((refusedBody.error as { code: string }).code).toBe("identity_domain_mismatch");
        checkResponse("resolved refusal", refusedBody);
      }

      const unknownNonce = await handler(
        new Request("http://localhost:8080/federation/register", {
          method: "POST",
          headers: { "content-type": "application/json", authorization: invariantAuth },
          body: JSON.stringify({
            participant_id: "participant:demo.invariant",
            identity_version_id: "idv:demo.invariant@1",
            profileHashRef: `urn:agent-federation:profile:sha256:${"a".repeat(64)}`,
            nonce: "not-issued",
            idempotencyKey: "invariant-key",
            signature: "A".repeat(86),
            participant_record: {},
            identity_version_descriptor: {},
          }),
        }),
      );
      expect(unknownNonce.status).toBe(409);
      const unknownBody = (await unknownNonce.json()) as Record<string, unknown>;
      checkResponse("nonce refusal", unknownBody);

      const server = createGatewayServer({
        admissionStore: new FileAdmissionStore(storeDir),
        liveSearch: async () => ({
          kind: "candidates",
          candidates: [
            {
              handle: "@demo/agent",
              displayName: "Demo Agent",
              kind: "agent",
              summary: "declared",
              declared: { protocols: ["mcp"], categories: ["demo"], publisher: "demo" },
              observed: { status: "live", reason: "probe" },
            },
          ],
        }),
      });
      const client = new Client({ name: "invariant-client", version: "0.0.1" });
      const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
      await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
      try {
        const previous = process.env.GATEWAY_WELLKNOWN_LIVE;
        process.env.GATEWAY_WELLKNOWN_LIVE = "1";
        try {
          const discovered = await client.callTool({
            name: "discover_agents",
            arguments: { query: "demo" },
          });
          const discoveredPayload = JSON.parse(
            ((discovered.content as unknown as { text: string }[])[0] as { text: string }).text,
          ) as Record<string, unknown>;
          checkResponse("discover_agents", discoveredPayload);
          const page = discoveredPayload.local_acceptances as {
            total: number;
            limit: number;
            acceptances: Record<string, unknown>[];
          };
          expect(page.total).toBe(invariantUiaAvailable ? 3 : 1);
          expect(page.acceptances).toHaveLength(invariantUiaAvailable ? 3 : 1);
          expect(page.acceptances[0]?.lifecycle_state).toBe("ACTIVE");
          if (invariantUiaAvailable) {
            expect(page.acceptances[0]?.identity_basis).toBe("resolved");
            expect(Object.keys(page.acceptances[0] ?? {}).sort()).toEqual(
              [
                "acceptance_id",
                "subject_version_id",
                "accepting_domain",
                "context_scope",
                "grounding_assessments",
                "decision",
                "policy_rule_ref",
                "decided_by_principal",
                "decided_at",
                "lifecycle_state",
                "identity_basis",
                "identity_publication_url",
                "identity_publication_digest",
                "identity_resolved_at",
              ].sort(),
            );
            expect(page.acceptances[0]?.identity_publication_url).toBe(
              "https://participant.invariant/.well-known/agent-federation/identity.json",
            );
            expect(page.acceptances[0]?.identity_publication_digest).toMatch(
              /^urn:hash:sha256:[0-9a-f]{64}$/,
            );
          } else {
            expect(page.acceptances[0]?.identity_basis).toBe("self_asserted");
            expect(Object.keys(page.acceptances[0] ?? {}).sort()).toEqual(
              [
                "acceptance_id",
                "subject_version_id",
                "accepting_domain",
                "context_scope",
                "grounding_assessments",
                "decision",
                "policy_rule_ref",
                "decided_by_principal",
                "decided_at",
                "lifecycle_state",
                "identity_basis",
              ].sort(),
            );
          }
        } finally {
          if (previous === undefined) delete process.env.GATEWAY_WELLKNOWN_LIVE;
          else process.env.GATEWAY_WELLKNOWN_LIVE = previous;
        }
      } finally {
        await client.close();
        await server.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// ---- the pins are real, and there is only one source ---------------------

describe("invariant: docs/pins.json is the single source of pinned revisions", () => {
  const pins = JSON.parse(readRepoFile("docs/pins.json")) as Record<string, { sha?: string }>;

  test("every pin is a full 40-hex commit SHA", () => {
    // The CI job already enforces this for the two it checks out; asserting it
    // here means a NEW pin cannot be added as a placeholder and go unnoticed
    // until the image build fails.
    const entries = Object.entries(pins).filter(([, value]) => value !== null && typeof value === "object");
    expect(entries.length).toBeGreaterThan(0);
    for (const [name, value] of entries) {
      expect(value.sha, name).toMatch(/^[0-9a-f]{40}$/);
    }
  });
});

// ---- tests mirror the modules -------------------------------------------

describe("invariant: every src module is referenced by a test", () => {
  test("no module is untested", () => {
    // `AGENTS.md` says `tests/` mirrors `src/`. A new module with no test is the
    // ordinary way an invariant stops being enforced: nothing fails, the rule
    // just quietly covers less. This is the check that would have noticed
    // `src/jsonSchema.ts` arriving without one.
    const sources = [
      ...readdirSync(path.join(REPO_ROOT, "src"))
        .filter((name) => name.endsWith(".ts"))
        .map((name) => `src/${name}`),
      ...readdirSync(path.join(REPO_ROOT, "src", "adapters"))
        .filter((name) => name.endsWith(".ts"))
        .map((name) => `src/adapters/${name}`),
    ];

    const testSources = trackedFiles()
      .filter((file) => file.startsWith("tests/") && file.endsWith(".ts"))
      .map((file) => readFileSync(path.join(REPO_ROOT, file), "utf8"))
      .join("\n");

    const uncovered = sources.filter((file) => {
      const base = path.basename(file, ".ts");
      // A module counts as covered when its name appears in the test tree:
      // `import ... from "../src/x.js"` and `trustFixture.ts` helpers both count.
      return !new RegExp(`(?:^|[/."])${base}(?:\\.js)?["/]`, "m").test(testSources);
    });

    expect(uncovered).toEqual([]);
  });
});

// ---- no test deletes something the product depends on --------------------

describe("invariant: a test may not own a file the product depends on", () => {
  test("no test registers a product path for deletion", () => {
    // This was a real self-inflicted bug: a test pushed `fixtures/assessors.json`
    // into its `afterEach` cleanup list, and the cleanup DELETED the repository's
    // real registry. The rule is now checked rather than remembered.
    const offenders: string[] = [];
    for (const file of trackedFiles()) {
      if (!file.startsWith("tests/") || !file.endsWith(".ts")) continue;
      const text = readFileSync(path.join(REPO_ROOT, file), "utf8");
      // A bare `rmSync(<something>)` is fine when the argument is built from a
      // temp directory. What is forbidden is passing a path that resolves into
      // the product's own directories.
      const calls = [...text.matchAll(/rmSync\(([^)]*)\)/g)].map((match) => match[1] ?? "");
      for (const args of calls) {
        if (
          /\b(?:fixtures|src|public|docs)\b/.test(args) &&
          !/\b(?:tmpdir|mkdtemp|tempDir|temporary)\b/.test(args)
        ) {
          offenders.push(`${file}: rmSync(${args.trim().slice(0, 60)})`);
        }
      }
      // And the specific shape of the bug: a product path pushed into a cleanup list.
      for (const match of text.matchAll(/temporaryPaths\.push\(([^)]*)\)/g)) {
        const argument = (match[1] ?? "").trim();
        if (argument === "POLICY_PATH" || /^\w*PATH$/.test(argument)) {
          // `POLICY_PATH` is reported above already where it happens; naming the
          // constant here keeps the regex from being the only defence.
          offenders.push(`${file}: temporaryPaths.push(${argument})`);
        }
      }
    }
    expect(offenders).toEqual([]);
  });
});

// ---- the docs graph is closed -------------------------------------------

describe("invariant: every document is reachable and every link resolves", () => {
  test("every docs/*.md is linked from README or from another doc", () => {
    // A document nobody links is a document nobody maintains — and this session
    // found three roadmap sections that had been describing shipped work as
    // future work, exactly the decay this catches.
    const docs = readdirSync(path.join(REPO_ROOT, "docs"))
      .filter((name) => name.endsWith(".md"))
      .map((name) => `docs/${name}`);

    const linked = new Set<string>();
    for (const file of ["README.md", "AGENTS.md", ...docs]) {
      const text = readRepoFile(file);
      for (const match of text.matchAll(/docs\/[A-Za-z0-9._-]+\.md/g)) linked.add(match[0]);
    }

    const orphans = docs.filter((doc) => !linked.has(doc));
    expect(orphans).toEqual([]);
  });

  test("every doc path mentioned in README or AGENTS.md exists", () => {
    const missing: string[] = [];
    for (const file of ["README.md", "AGENTS.md"]) {
      const text = readRepoFile(file);
      for (const match of text.matchAll(/docs\/[A-Za-z0-9._-]+\.md/g)) {
        if (!existsSync(path.join(REPO_ROOT, match[0]))) missing.push(`${file} -> ${match[0]}`);
      }
    }
    expect(missing).toEqual([]);
  });
});

// ---- what this file deliberately does NOT check -------------------------
//
// Written down so nobody reads this file as broader coverage than it is:
//
// - that the documentation is ACCURATE (only that its links resolve and its
//   mechanically checkable claims hold). Prose truth needs review, not a test.
// - that decision semantics are correct — that is what the policy and
//   orchestrator suites are for.
// - that a TEST would fail without the code it guards. This file cannot check
//   that about others: the only way is to reintroduce a defect and watch, which
//   the PR review process requires and `AGENTS.md` describes.
// - that `AGENTS.md` is CURRENT. It rots by nature; the file says so and points
//   at `gh issue list` as the source of truth. A test asserting its content
//   would freeze a document that is supposed to be revised.
