// Member declarations — `GET /federation/participants/declarations` (Issue #122).
//
// Design: docs/MEMBER-DISCOVERY.md ("Declarations: capability and role (S3)").
// The cases below are the ones the design names: a bound declaration, a digest
// that does not match the stored acceptance, a profile that does not match the
// descriptor reference, a failed fetch, the fan-out budget, the positive-only
// cache, the capability/role filter and the route's shapes.

import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import {
  type AcceptanceProjection,
  type AdmissionAcceptanceRecord,
  type AdmissionStore,
  MemoryAdmissionStore,
} from "../src/admission.js";
import { createHandler } from "../src/demoServer.js";
import { IDENTITY_PUBLICATION_FORMAT, parseIdentityPublication } from "../src/identityPublication.js";
import {
  type DeclarationUia,
  PARTICIPANT_DECLARATIONS_DEFAULT_LIMIT,
  PARTICIPANT_DECLARATIONS_MAX_LIMIT,
  PARTICIPANT_DECLARATIONS_SCHEMA_VERSION,
  ParticipantDeclarationResolver,
  parseParticipantDeclarationsQuery,
} from "../src/participantDeclarations.js";
import { ParticipantDirectoryError } from "../src/participantDirectory.js";
import { canonicalProfileFromBytes, profileBytesOf } from "../src/participantProfile.js";

const ACCEPTING_DOMAIN = "domain:demo.gateway";
const HOST = "agent.example.com";
const DECIDED_AT = 1_800_000_000_000;

const temporaryDirs: string[] = [];
afterEach(() => {
  while (temporaryDirs.length > 0) {
    const dir = temporaryDirs.pop();
    if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
  }
});

const fakeUia: DeclarationUia = {
  validateParticipantRecord: (value) => ({ ok: true, value }),
  validateIdentityVersionDescriptor: (value) => ({ ok: true, value }),
  descriptorHash: () => `urn:hash:sha256:${"d".repeat(64)}`,
};

function profileBytes(options: { role?: string; capability?: string } = {}): Uint8Array {
  return profileBytesOf(
    JSON.stringify({
      profile_version: "0.1.0",
      role: options.role ?? "worker",
      capabilities: [{ id: options.capability ?? "demo.analysis", description: "Analyse a dataset." }],
      interfaces: [{ protocol: "mcp", endpoint: "https://agent.example.com/mcp" }],
      constraints: {},
    }),
  );
}

const PROFILE = canonicalProfileFromBytes(profileBytes());
if (!PROFILE.ok) throw new Error(`fixture profile must be valid: ${PROFILE.reason}`);
const PROFILE_HEX = PROFILE.sha256;
const PROFILE_URN = PROFILE.urn;

function identityBytes(options: { host?: string; version?: string; profileHex?: string } = {}): Uint8Array {
  const host = options.host ?? HOST;
  const version = options.version ?? "1";
  return new TextEncoder().encode(
    JSON.stringify({
      format: IDENTITY_PUBLICATION_FORMAT,
      participant_record: { id: `participant:${host}`, kind: "AGENT", home_domain: host },
      identity_version_descriptor: {
        id: `idv:${host}@${version}`,
        participant_id: `participant:${host}`,
        version_label: version,
        version_scheme: "semver",
        declared_protocols: [],
        profile_ref: {
          media_type: "application/json",
          canonicalization: "RFC8785-JCS",
          hash: { algorithm: "sha256", value: options.profileHex ?? PROFILE_HEX },
        },
        public_credentials: [],
        lineage: [],
        published_at: DECIDED_AT,
      },
    }),
  );
}

function publicationDigestOf(bytes: Uint8Array): string {
  const parsed = parseIdentityPublication(bytes, fakeUia);
  if (!parsed.ok) throw new Error(`fixture identity must parse: ${parsed.reason}`);
  return parsed.publicationDigest;
}

function record(overrides: Partial<AdmissionAcceptanceRecord> = {}): AdmissionAcceptanceRecord {
  return {
    acceptance_id: "acceptance:admission:one",
    subject_version_id: `idv:${HOST}@1`,
    accepting_domain: ACCEPTING_DOMAIN,
    context_scope: "probation",
    grounding_assessments: [],
    decision: "ACCEPTED",
    policy_rule_ref: "federation:admission:probation:v0.1",
    decided_by_principal: "gateway:admission-verifier",
    decided_at: DECIDED_AT,
    ...overrides,
  };
}

function projection(
  acceptanceId: string,
  host: string,
  digest: string,
  decidedAt = DECIDED_AT,
): AcceptanceProjection {
  return {
    acceptance_id: acceptanceId,
    identity_basis: "resolved",
    identity_publication_url: `https://${host}/.well-known/agent-federation/identity.json`,
    identity_publication_digest: digest,
    identity_resolved_at: decidedAt,
  };
}

function seed(
  store: MemoryAdmissionStore,
  options: { id: string; host?: string; version?: string; digest?: string; decidedAt?: number } = {
    id: "acceptance:admission:one",
  },
): void {
  const host = options.host ?? HOST;
  const version = options.version ?? "1";
  const decidedAt = options.decidedAt ?? DECIDED_AT;
  store.commit({
    record: record({
      acceptance_id: options.id,
      subject_version_id: `idv:${host}@${version}`,
      decided_at: decidedAt,
    }),
    projection: projection(
      options.id,
      host,
      options.digest ?? publicationDigestOf(identityBytes({ host, version })),
      decidedAt,
    ),
  });
}

interface ResolverOptions {
  readonly now?: () => number;
  readonly identityBytes?: (host: string) => Uint8Array;
  readonly profile?: Uint8Array;
  readonly identityFails?: boolean;
  readonly profileFails?: boolean;
}

function resolverWith(store: AdmissionStore, options: ResolverOptions = {}) {
  const counts = { identity: 0, profile: 0 };
  const resolver = new ParticipantDeclarationResolver({
    store,
    acceptingDomain: ACCEPTING_DOMAIN,
    loadUia: async () => fakeUia,
    fetchIdentityPublication: async (host) => {
      counts.identity += 1;
      if (options.identityFails === true) return { ok: false, reason: "identity_fetch_failed" };
      return {
        ok: true,
        url: `https://${host}/.well-known/agent-federation/identity.json`,
        bytes: options.identityBytes?.(host) ?? identityBytes({ host }),
      };
    },
    fetchProfile: async () => {
      counts.profile += 1;
      if (options.profileFails === true) return { ok: false, reason: "profile_fetch_failed" };
      return {
        ok: true,
        url: `https://${HOST}/.well-known/agent-federation/profile.json`,
        bytes: options.profile ?? profileBytes(),
      };
    },
    now: options.now ?? (() => DECIDED_AT),
  });
  return { resolver, counts };
}

function query(overrides: Partial<Parameters<ParticipantDeclarationResolver["page"]>[0]> = {}) {
  return {
    limit: PARTICIPANT_DECLARATIONS_DEFAULT_LIMIT,
    cursor: null,
    capability: null,
    role: null,
    ...overrides,
  };
}

describe("declarations: binding", () => {
  test("a declaration is bound to the accepted identity version and exposes the declared ids", async () => {
    const store = new MemoryAdmissionStore();
    seed(store);
    const { resolver } = resolverWith(store);
    const page = await resolver.page(query());
    expect(page.schemaVersion).toBe(PARTICIPANT_DECLARATIONS_SCHEMA_VERSION);
    expect(page.totalAcceptances).toBe(1);
    expect(page.declarations[0]).toMatchObject({
      acceptanceId: "acceptance:admission:one",
      participantId: `participant:${HOST}`,
      binding: "identity-publication",
      declared: true,
      role: "worker",
      capabilities: ["demo.analysis"],
      interfaces: [{ protocol: "mcp", endpoint: "https://agent.example.com/mcp" }],
      profileDigest: PROFILE_URN,
      declarationUnavailable: null,
    });
    expect(page.limitations.length).toBeGreaterThan(0);
  });

  test("one publication binds one version; a superseded version cannot be re-bound", async () => {
    // A home domain serves ONE identity publication, and it describes the
    // current version. A participant that re-registered under another
    // identity_version_id keeps the older acceptance ACTIVE, but the older
    // version's publication is no longer served, so its declaration cannot be
    // bound. Fail closed: the row stays listed and says why.
    const store = new MemoryAdmissionStore();
    seed(store, { id: "acceptance:admission:v1", version: "1", decidedAt: DECIDED_AT - 1 });
    seed(store, { id: "acceptance:admission:v2", version: "2", decidedAt: DECIDED_AT });
    const { resolver, counts } = resolverWith(store, {
      identityBytes: () => identityBytes({ version: "2" }),
    });
    const page = await resolver.page(query());
    expect(page.declarations.map((entry) => entry.acceptanceId)).toEqual([
      "acceptance:admission:v2",
      "acceptance:admission:v1",
    ]);
    expect(page.declarations[0]).toMatchObject({ declared: true, subjectVersionId: `idv:${HOST}@2` });
    expect(page.declarations[1]).toMatchObject({
      declared: false,
      declarationUnavailable: "identity_publication_mismatch",
    });
    // One identity resolution for the domain, one profile fetch for the one row
    // that could be bound.
    expect(counts).toEqual({ identity: 1, profile: 1 });
  });

  test("a stored publication digest that no longer matches is unavailable, never declared", async () => {
    const store = new MemoryAdmissionStore();
    seed(store, {
      id: "acceptance:admission:stale",
      digest: `urn:hash:sha256:${"e".repeat(64)}`,
    });
    const { resolver } = resolverWith(store);
    const page = await resolver.page(query());
    expect(page.declarations[0]).toMatchObject({
      declared: false,
      binding: null,
      declarationUnavailable: "identity_publication_mismatch",
    });
  });

  test("a profile whose canonical hash differs from the descriptor reference is unavailable", async () => {
    const store = new MemoryAdmissionStore();
    seed(store);
    const { resolver } = resolverWith(store, { profile: profileBytes({ capability: "demo.other" }) });
    const page = await resolver.page(query());
    expect(page.declarations[0]).toMatchObject({
      declared: false,
      declarationUnavailable: "profile_hash_mismatch",
    });
  });

  test("fetch failures surface as their own reasons", async () => {
    const store = new MemoryAdmissionStore();
    seed(store);
    const identity = await resolverWith(store, { identityFails: true }).resolver.page(query());
    expect(identity.declarations[0]?.declarationUnavailable).toBe("identity_fetch_failed");
    const profile = await resolverWith(store, { profileFails: true }).resolver.page(query());
    expect(profile.declarations[0]?.declarationUnavailable).toBe("profile_fetch_failed");
  });
});

describe("declarations: bounds, filters and page shape", () => {
  test("rows still unresolved when the whole-request budget is spent are marked", async () => {
    const store = new MemoryAdmissionStore();
    seed(store, { id: "acceptance:admission:a", host: "a.example.com" });
    seed(store, { id: "acceptance:admission:b", host: "b.example.com" });
    seed(store, { id: "acceptance:admission:c", host: "c.example.com" });
    let calls = 0;
    const { resolver } = resolverWith(store, {
      now: () => {
        calls += 1;
        return calls === 1 ? DECIDED_AT : DECIDED_AT + 20_000;
      },
    });
    const page = await resolver.page(query());
    expect(page.declarations.every((entry) => entry.declarationUnavailable === "budget_exhausted")).toBe(
      true,
    );
  });

  test("capability and role filters narrow a page after resolution and drop unavailable rows", async () => {
    const store = new MemoryAdmissionStore();
    seed(store);
    seed(store, {
      id: "acceptance:admission:stale",
      host: "stale.example.com",
      digest: `urn:hash:sha256:${"e".repeat(64)}`,
    });
    const { resolver } = resolverWith(store);
    const byCapability = await resolver.page(query({ capability: "demo.analysis" }));
    expect(byCapability.declarations).toHaveLength(1);
    expect(byCapability.totalAcceptances).toBe(2);
    const byMissingCapability = await resolver.page(query({ capability: "not.declared" }));
    expect(byMissingCapability.declarations).toHaveLength(0);
    const byRole = await resolver.page(query({ role: "worker" }));
    expect(byRole.declarations).toHaveLength(1);
    const byOtherRole = await resolver.page(query({ role: "gateway" }));
    expect(byOtherRole.declarations).toHaveLength(0);
  });

  test("query defaults to 10, caps at 20 and refuses bad input", () => {
    expect(parseParticipantDeclarationsQuery(new URLSearchParams())).toEqual({
      limit: 10,
      cursor: null,
      capability: null,
      role: null,
    });
    expect(parseParticipantDeclarationsQuery(new URLSearchParams("limit=20")).limit).toBe(
      PARTICIPANT_DECLARATIONS_MAX_LIMIT,
    );
    for (const bad of ["0", "21", "-1", "ten"]) {
      expect(() => parseParticipantDeclarationsQuery(new URLSearchParams(`limit=${bad}`))).toThrow(
        ParticipantDirectoryError,
      );
    }
    expect(() =>
      parseParticipantDeclarationsQuery(new URLSearchParams(`capability=${"a".repeat(65)}`)),
    ).toThrow(ParticipantDirectoryError);
    expect(() => parseParticipantDeclarationsQuery(new URLSearchParams("cursor=junk"))).toThrow(
      ParticipantDirectoryError,
    );
  });

  test("an unreadable store stays directory_unavailable", async () => {
    const broken: AdmissionStore = {
      commit: () => undefined,
      listRecords: () => {
        throw new Error("internal detail that must not escape");
      },
      listEvents: () => [],
    };
    const { resolver } = resolverWith(broken);
    await expect(resolver.page(query())).rejects.toBeInstanceOf(ParticipantDirectoryError);
  });
});

describe("declarations: route", () => {
  function handlerWith(store: AdmissionStore) {
    const dir = mkdtempSync(path.join(tmpdir(), "tagw-declarations-"));
    temporaryDirs.push(dir);
    const { resolver } = resolverWith(store);
    return createHandler(
      {
        cbRepoRoot: "/pins/contract-builder",
        uiaRoot: "/pins/uia",
        auditLedgerPath: path.join(dir, "audit-demo.jsonl"),
        admissionStoreDir: path.join(dir, "admission"),
      },
      { admissionStore: store, declarationResolver: resolver },
    );
  }

  function request(pathname: string, init: RequestInit = {}): Request {
    return new Request(`http://localhost:8080${pathname}`, init);
  }

  test("serves declarations, refuses non-GET and bad limits", async () => {
    const store = new MemoryAdmissionStore();
    seed(store);
    const handler = handlerWith(store);
    const response = await handler(request("/federation/participants/declarations"));
    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      schemaVersion: string;
      totalAcceptances: number;
      declarations: { declared: boolean; role?: string }[];
    };
    expect(body.schemaVersion).toBe(PARTICIPANT_DECLARATIONS_SCHEMA_VERSION);
    expect(body.totalAcceptances).toBe(1);
    expect(body.declarations[0]).toMatchObject({ declared: true, role: "worker" });

    expect((await handler(request("/federation/participants/declarations", { method: "POST" }))).status).toBe(
      405,
    );
    const bad = await handler(request("/federation/participants/declarations?limit=0"));
    expect(bad.status).toBe(400);
    const error = (await bad.json()) as { error: { code: string; message: string } };
    expect(error.error.code).toBe("invalid_request");
    expect(error.error.message).not.toContain("http");
  });

  test("an unreadable store is 503 with the static shape", async () => {
    const broken: AdmissionStore = {
      commit: () => undefined,
      listRecords: () => {
        throw new Error("internal detail");
      },
      listEvents: () => [],
    };
    const response = await handlerWith(broken)(request("/federation/participants/declarations"));
    expect(response.status).toBe(503);
    const text = await response.text();
    expect(text).not.toContain("internal detail");
    expect(JSON.parse(text)).toEqual({
      error: { code: "directory_unavailable", message: "The participant directory is unavailable." },
    });
  });
});

describe("declarations: agent-readable text (Issue #135, slice A)", () => {
  function handlerWithResolver(store: AdmissionStore, resolver: ParticipantDeclarationResolver) {
    const dir = mkdtempSync(path.join(tmpdir(), "tagw-declarations-text-"));
    temporaryDirs.push(dir);
    return createHandler(
      {
        cbRepoRoot: "/pins/contract-builder",
        uiaRoot: "/pins/uia",
        auditLedgerPath: path.join(dir, "audit-demo.jsonl"),
        admissionStoreDir: path.join(dir, "admission"),
      },
      { admissionStore: store, declarationResolver: resolver },
    );
  }

  function request(pathname: string, init: RequestInit = {}): Request {
    return new Request(`http://localhost:8080${pathname}`, init);
  }

  test("text keeps rows, order, nextCursor and limitations with its own ETag; JSON gains only Vary", async () => {
    const store = new MemoryAdmissionStore();
    seed(store, { id: "acceptance:admission:two", decidedAt: DECIDED_AT });
    seed(store, {
      id: "acceptance:admission:one",
      host: "other.example.com",
      version: "1",
      decidedAt: DECIDED_AT - 1,
    });
    const { resolver } = resolverWith(store);
    const handler = handlerWithResolver(store, resolver);

    const jsonResponse = await handler(request("/federation/participants/declarations"));
    expect(jsonResponse.status).toBe(200);
    expect(jsonResponse.headers.get("content-type")).toBe("application/json; charset=utf-8");
    expect(jsonResponse.headers.get("cache-control")).toBe("no-store");
    expect(jsonResponse.headers.get("etag")).toBeNull();
    expect(jsonResponse.headers.get("vary")).toBe("Accept");
    const json = (await jsonResponse.json()) as {
      declarations: { acceptanceId: string }[];
      nextCursor: string | null;
      limitations: string[];
    };
    const ids = json.declarations.map((row) => row.acceptanceId);
    expect(ids).toEqual(["acceptance:admission:two", "acceptance:admission:one"]);

    const byAccept = await handler(
      request("/federation/participants/declarations", { headers: { accept: "text/markdown" } }),
    );
    const byQuery = await handler(request("/federation/participants/declarations?format=text"));
    for (const response of [byAccept, byQuery]) {
      expect(response.status).toBe(200);
      expect(response.headers.get("content-type")).toBe("text/markdown; charset=utf-8");
      expect(response.headers.get("vary")).toBe("Accept");
      expect(response.headers.get("cache-control")).toBe("no-store");
      expect(response.headers.get("link")).toBeNull();
      expect(response.headers.get("etag")).toMatch(/^"[0-9a-f]{64}"$/);
      const text = await response.text();
      const positions = ids.map((id) => text.indexOf(`- acceptanceId: \`${id}\``));
      expect(positions.every((position) => position >= 0)).toBe(true);
      expect(positions).toEqual([...positions].sort((left, right) => left - right));
      expect(text).toContain("Declared by the participant, not verified by the gateway.");
      expect(text).toContain(`- nextCursor: ${json.nextCursor === null ? "none" : `\`${json.nextCursor}\``}`);
      for (const limitation of json.limitations) expect(text).toContain(limitation);
    }

    // Explicit format wins over Accept; unknown format is 400.
    const explicit = await handler(
      request("/federation/participants/declarations?format=text", {
        headers: { accept: "application/json" },
      }),
    );
    expect(explicit.headers.get("content-type")).toBe("text/markdown; charset=utf-8");
    const refused = await handler(
      request("/federation/participants/declarations", { headers: { accept: "text/markdown;q=0" } }),
    );
    expect(refused.headers.get("content-type")).toBe("application/json; charset=utf-8");
    const badFormat = await handler(request("/federation/participants/declarations?format=json"));
    expect(badFormat.status).toBe(400);
    expect(((await badFormat.json()) as { error: { code: string } }).error.code).toBe("invalid_request");
  });

  test("text ETag is deterministic even while the JSON resolvedAt moves", async () => {
    const store = new MemoryAdmissionStore();
    seed(store);
    let now = DECIDED_AT;
    const { resolver } = resolverWith(store, { now: () => now });
    const handler = handlerWithResolver(store, resolver);

    const firstText = await handler(
      request("/federation/participants/declarations", { headers: { accept: "text/markdown" } }),
    );
    const firstBody = await firstText.text();
    const firstEtag = firstText.headers.get("etag");
    expect(firstEtag).toMatch(/^"[0-9a-f]{64}"$/);

    now = DECIDED_AT + 5;
    const json = (await (await handler(request("/federation/participants/declarations"))).json()) as {
      declarations: { resolvedAt?: number }[];
    };
    expect(json.declarations[0]?.resolvedAt).toBe(DECIDED_AT + 5);

    const secondText = await handler(
      request("/federation/participants/declarations", { headers: { accept: "text/markdown" } }),
    );
    expect(secondText.headers.get("etag")).toBe(firstEtag);
    expect(await secondText.text()).toBe(firstBody);
    expect(firstBody).not.toContain("resolvedAt");

    const conditional = await handler(
      request("/federation/participants/declarations", {
        headers: { accept: "text/markdown", "if-none-match": `W/${firstEtag ?? ""}` },
      }),
    );
    expect(conditional.status).toBe(304);
    expect(conditional.headers.get("etag")).toBe(firstEtag);
    expect(conditional.headers.get("vary")).toBe("Accept");
    expect(await conditional.text()).toBe("");
  });

  test("HEAD on declarations remains 405 (slice B is deferred) and text failures keep the JSON error shape", async () => {
    const store = new MemoryAdmissionStore();
    seed(store);
    const { resolver } = resolverWith(store);
    const handler = handlerWithResolver(store, resolver);
    const head = await handler(
      request("/federation/participants/declarations?format=text", { method: "HEAD" }),
    );
    expect(head.status).toBe(405);

    const broken: AdmissionStore = {
      commit: () => undefined,
      listRecords: () => {
        throw new Error("internal detail");
      },
      listEvents: () => [],
    };
    const { resolver: brokenResolver } = resolverWith(broken);
    const failure = await handlerWithResolver(
      broken,
      brokenResolver,
    )(request("/federation/participants/declarations", { headers: { accept: "text/markdown" } }));
    expect(failure.status).toBe(503);
    expect(failure.headers.get("content-type")).toBe("application/json; charset=utf-8");
    expect(JSON.parse(await failure.text())).toEqual({
      error: { code: "directory_unavailable", message: "The participant directory is unavailable." },
    });
  });
});
