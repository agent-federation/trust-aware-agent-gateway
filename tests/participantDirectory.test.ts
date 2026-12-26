// Member directory — `GET /federation/participants` (Issue #118).
//
// Design: docs/MEMBER-DISCOVERY.md. These cases are the ones the design names:
// empty, single, two active versions of one participant, revoked, self_asserted,
// an unreadable store, the cursor walk and the ETag contract.

import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import {
  type AcceptanceProjection,
  type AdmissionAcceptanceRecord,
  type AdmissionLifecycleEvent,
  type AdmissionStore,
  MemoryAdmissionStore,
} from "../src/admission.js";
import { createHandler } from "../src/demoServer.js";
import {
  buildParticipantDirectoryPage,
  decodeCursor,
  encodeCursor,
  etagMatches,
  PARTICIPANT_DIRECTORY_DEFAULT_LIMIT,
  PARTICIPANT_DIRECTORY_LIMITATION_IDS,
  PARTICIPANT_DIRECTORY_MAX_LIMIT,
  PARTICIPANT_DIRECTORY_SCHEMA_VERSION,
  ParticipantDirectoryError,
  parseParticipantDirectoryQuery,
  serializeParticipantDirectoryPage,
} from "../src/participantDirectory.js";

const ACCEPTING_DOMAIN = "domain:demo.gateway";
const DECIDED_AT = 1_800_000_000_000;

const temporaryDirs: string[] = [];
afterEach(() => {
  while (temporaryDirs.length > 0) {
    const dir = temporaryDirs.pop();
    if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
  }
});

function record(overrides: Partial<AdmissionAcceptanceRecord> = {}): AdmissionAcceptanceRecord {
  return {
    acceptance_id: "acceptance:admission:a",
    subject_version_id: "idv:agent.example.com@1",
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

function projection(acceptanceId: string, host: string, decidedAt = DECIDED_AT): AcceptanceProjection {
  return {
    acceptance_id: acceptanceId,
    identity_basis: "resolved",
    identity_publication_url: `https://${host}/.well-known/agent-federation/identity.json`,
    identity_publication_digest: `urn:hash:sha256:${"a".repeat(64)}`,
    identity_resolved_at: decidedAt,
  };
}

function seedResolved(
  store: MemoryAdmissionStore,
  options: {
    id: string;
    host: string;
    version?: string;
    decidedAt?: number;
    visibility?: "public" | "unlisted";
  },
): void {
  const decidedAt = options.decidedAt ?? DECIDED_AT;
  store.commit({
    record: record({
      acceptance_id: options.id,
      subject_version_id: `idv:${options.host}@${options.version ?? "1"}`,
      decided_at: decidedAt,
    }),
    projection: projection(options.id, options.host, decidedAt),
    ...(options.visibility === undefined
      ? {}
      : {
          visibility: {
            visibility_id: `visibility:test:${options.id}:${options.visibility}`,
            acceptance_id: options.id,
            participant_id: `participant:${options.host}`,
            visibility: options.visibility,
          },
        }),
  });
}

function pageQuery(
  overrides: Partial<{ limit: number; cursor: ReturnType<typeof decodeCursor> | null }> = {},
) {
  return { limit: overrides.limit ?? PARTICIPANT_DIRECTORY_DEFAULT_LIMIT, cursor: overrides.cursor ?? null };
}

function handlerWith(store: AdmissionStore) {
  const dir = mkdtempSync(path.join(tmpdir(), "tagw-members-"));
  temporaryDirs.push(dir);
  return createHandler(
    {
      cbRepoRoot: "/pins/contract-builder",
      uiaRoot: "/pins/uia",
      auditLedgerPath: path.join(dir, "audit-demo.jsonl"),
      admissionStoreDir: path.join(dir, "admission"),
    },
    { admissionStore: store },
  );
}

function request(pathname: string, init: RequestInit = {}): Request {
  return new Request(`http://localhost:8080${pathname}`, init);
}

describe("participant directory: page building", () => {
  test("an empty store is an empty page, not an error", () => {
    const page = buildParticipantDirectoryPage(new MemoryAdmissionStore(), pageQuery(), ACCEPTING_DOMAIN);
    expect(page.schemaVersion).toBe(PARTICIPANT_DIRECTORY_SCHEMA_VERSION);
    expect(page.acceptingDomain).toBe(ACCEPTING_DOMAIN);
    expect(page.totalAcceptances).toBe(0);
    expect(page.totalParticipants).toBe(0);
    expect(page.snapshot).toEqual({ acceptances: 0, participants: 0, latestDecidedAt: null });
    expect(page.participants).toEqual([]);
    expect(page.nextCursor).toBeNull();
    expect(page.limitations.length).toBeGreaterThan(0);
  });

  test("a resolved active acceptance derives the participant from the publication host", () => {
    const store = new MemoryAdmissionStore();
    seedResolved(store, { id: "acceptance:admission:one", host: "agent.example.com" });
    const page = buildParticipantDirectoryPage(store, pageQuery(), ACCEPTING_DOMAIN);
    expect(page.totalAcceptances).toBe(1);
    expect(page.participants[0]).toMatchObject({
      participantId: "participant:agent.example.com",
      homeDomain: "agent.example.com",
      subjectVersionId: "idv:agent.example.com@1",
      acceptanceId: "acceptance:admission:one",
      acceptedAt: DECIDED_AT,
      lifecycleState: "ACTIVE",
      identityBasis: "resolved",
      profileUrl: "https://agent.example.com/.well-known/agent-federation/profile.json",
    });
  });

  test("two active versions of one participant are two acceptances, one participant", () => {
    const store = new MemoryAdmissionStore();
    seedResolved(store, { id: "acceptance:admission:v1", host: "agent.example.com", version: "1" });
    seedResolved(store, { id: "acceptance:admission:v2", host: "agent.example.com", version: "2" });
    const page = buildParticipantDirectoryPage(store, pageQuery(), ACCEPTING_DOMAIN);
    expect(page.totalAcceptances).toBe(2);
    expect(page.totalParticipants).toBe(1);
    expect(page.snapshot).toMatchObject({ acceptances: 2, participants: 1 });
    // Equal decided_at, so the acceptance id breaks the tie, descending.
    expect(page.participants.map((row) => row.acceptanceId)).toEqual([
      "acceptance:admission:v2",
      "acceptance:admission:v1",
    ]);
  });

  test("self_asserted and revoked acceptances are not listed", () => {
    const store = new MemoryAdmissionStore();
    store.commit({ record: record({ acceptance_id: "acceptance:admission:self" }) });
    seedResolved(store, { id: "acceptance:admission:revoked", host: "revoked.example.com" });
    const revokedEvent: AdmissionLifecycleEvent = {
      event_id: "event:admission:revoke",
      acceptance_id: "acceptance:admission:revoked",
      new_state: "REVOKED",
      transition_reason: "operator withdrew the acceptance",
      evidence_refs: [],
      effective_at: DECIDED_AT + 1,
    };
    store.commit({ events: [revokedEvent] });
    const page = buildParticipantDirectoryPage(store, pageQuery(), ACCEPTING_DOMAIN);
    expect(page.totalAcceptances).toBe(0);
    expect(page.participants).toEqual([]);
  });

  test("visibility metadata filters post-field records while pre-field records keep basis-derived visibility", () => {
    const store = new MemoryAdmissionStore();
    // Pre-field resolved record (no visibility metadata): S1 basis-derived rule lists it.
    seedResolved(store, { id: "acceptance:admission:pre", host: "pre.example.com" });
    seedResolved(store, {
      id: "acceptance:admission:public",
      host: "public.example.com",
      visibility: "public",
    });
    seedResolved(store, {
      id: "acceptance:admission:unlisted",
      host: "unlisted.example.com",
      visibility: "unlisted",
    });
    store.commit({
      record: record({
        acceptance_id: "acceptance:admission:self",
        subject_version_id: "idv:self.example.com@1",
      }),
    });
    const page = buildParticipantDirectoryPage(store, pageQuery(), ACCEPTING_DOMAIN);
    expect(page.totalAcceptances).toBe(2);
    expect(page.totalParticipants).toBe(2);
    expect(page.participants.map((row) => row.acceptanceId)).toEqual([
      "acceptance:admission:public",
      "acceptance:admission:pre",
    ]);
    expect(page.snapshot).toEqual({
      acceptances: 2,
      participants: 2,
      latestDecidedAt: DECIDED_AT,
    });
  });

  test("visibility metadata is append-only and latest wins per acceptance_id", () => {
    const store = new MemoryAdmissionStore();
    seedResolved(store, {
      id: "acceptance:admission:one",
      host: "one.example.com",
      visibility: "unlisted",
    });
    expect(buildParticipantDirectoryPage(store, pageQuery(), ACCEPTING_DOMAIN).totalAcceptances).toBe(0);

    store.commit({
      visibility: {
        visibility_id: "visibility:test:one:public",
        acceptance_id: "acceptance:admission:one",
        participant_id: "participant:one.example.com",
        visibility: "public",
      },
    });
    expect(
      buildParticipantDirectoryPage(store, pageQuery(), ACCEPTING_DOMAIN).participants.map(
        (row) => row.acceptanceId,
      ),
    ).toEqual(["acceptance:admission:one"]);

    store.commit({
      visibility: {
        visibility_id: "visibility:test:one:unlisted-again",
        acceptance_id: "acceptance:admission:one",
        participant_id: "participant:one.example.com",
        visibility: "unlisted",
      },
    });
    const finalPage = buildParticipantDirectoryPage(store, pageQuery(), ACCEPTING_DOMAIN);
    expect(finalPage.totalAcceptances).toBe(0);
    expect(finalPage.participants).toEqual([]);
    expect(finalPage.snapshot).toEqual({ acceptances: 0, participants: 0, latestDecidedAt: null });
  });

  test("a terminal acceptance is not listed even when its visibility is public", () => {
    const store = new MemoryAdmissionStore();
    seedResolved(store, {
      id: "acceptance:admission:revoked-public",
      host: "revoked.example.com",
      visibility: "public",
    });
    store.commit({
      events: [
        {
          event_id: "event:admission:revoke-public",
          acceptance_id: "acceptance:admission:revoked-public",
          new_state: "REVOKED",
          transition_reason: "operator withdrew the acceptance",
          evidence_refs: [],
          effective_at: DECIDED_AT + 1,
        },
      ],
    });
    const page = buildParticipantDirectoryPage(store, pageQuery(), ACCEPTING_DOMAIN);
    expect(page.totalAcceptances).toBe(0);
    expect(page.participants).toEqual([]);
  });

  test("an unreadable visibility sidecar is directory_unavailable, never an empty page", () => {
    const store = new MemoryAdmissionStore();
    seedResolved(store, { id: "acceptance:admission:pre", host: "pre.example.com" });
    const broken: AdmissionStore = {
      commit: () => undefined,
      listRecords: () => store.listRecords(),
      listEvents: () => store.listEvents(),
      listProjections: () => store.listProjections?.() ?? [],
      listVisibility: () => {
        throw new Error("visibility-read-detail-that-must-not-escape");
      },
    };
    try {
      buildParticipantDirectoryPage(broken, pageQuery(), ACCEPTING_DOMAIN);
      throw new Error("expected a refusal");
    } catch (error) {
      expect(error).toBeInstanceOf(ParticipantDirectoryError);
      expect((error as ParticipantDirectoryError).code).toBe("directory_unavailable");
      expect((error as Error).message).not.toContain("visibility-read-detail");
    }
  });

  test("ordering is recency, then acceptance id, both descending", () => {
    const store = new MemoryAdmissionStore();
    seedResolved(store, {
      id: "acceptance:admission:old",
      host: "old.example.com",
      decidedAt: DECIDED_AT - 2,
    });
    seedResolved(store, { id: "acceptance:admission:a", host: "a.example.com", decidedAt: DECIDED_AT });
    seedResolved(store, { id: "acceptance:admission:b", host: "b.example.com", decidedAt: DECIDED_AT });
    const page = buildParticipantDirectoryPage(store, pageQuery(), ACCEPTING_DOMAIN);
    expect(page.participants.map((row) => row.acceptanceId)).toEqual([
      "acceptance:admission:b",
      "acceptance:admission:a",
      "acceptance:admission:old",
    ]);
  });

  test("the cursor walk returns every row once", () => {
    const store = new MemoryAdmissionStore();
    for (const [index, id] of ["one", "two", "three"].entries()) {
      seedResolved(store, {
        id: `acceptance:admission:${id}`,
        host: `${id}.example.com`,
        decidedAt: DECIDED_AT - index,
      });
    }
    const first = buildParticipantDirectoryPage(store, pageQuery({ limit: 2 }), ACCEPTING_DOMAIN);
    expect(first.participants).toHaveLength(2);
    expect(first.nextCursor).not.toBeNull();
    const second = buildParticipantDirectoryPage(
      store,
      pageQuery({ limit: 2, cursor: decodeCursor(first.nextCursor ?? "") }),
      ACCEPTING_DOMAIN,
    );
    expect(second.participants).toHaveLength(1);
    expect(second.nextCursor).toBeNull();
    const walked = [...first.participants, ...second.participants].map((row) => row.acceptanceId);
    expect(new Set(walked).size).toBe(3);
  });

  test("an unreadable store is directory_unavailable, never an empty page", () => {
    const broken: AdmissionStore = {
      commit: () => undefined,
      listRecords: () => {
        throw new Error("readable-detail-that-must-not-escape");
      },
      listEvents: () => [],
    };
    try {
      buildParticipantDirectoryPage(broken, pageQuery(), ACCEPTING_DOMAIN);
      throw new Error("expected a refusal");
    } catch (error) {
      expect(error).toBeInstanceOf(ParticipantDirectoryError);
      expect((error as ParticipantDirectoryError).code).toBe("directory_unavailable");
      expect((error as Error).message).not.toContain("readable-detail");
    }
  });
});

describe("participant directory: query and cursors", () => {
  test("defaults to 20 and rejects out-of-range or non-integer limits", () => {
    expect(parseParticipantDirectoryQuery(new URLSearchParams())).toEqual({ limit: 20, cursor: null });
    expect(parseParticipantDirectoryQuery(new URLSearchParams("limit=200")).limit).toBe(
      PARTICIPANT_DIRECTORY_MAX_LIMIT,
    );
    for (const bad of ["0", "201", "-1", "1.5", "ten"]) {
      expect(() => parseParticipantDirectoryQuery(new URLSearchParams(`limit=${bad}`))).toThrow(
        ParticipantDirectoryError,
      );
    }
  });

  test("a cursor round-trips and a malformed one is refused", () => {
    const cursor = { decidedAt: DECIDED_AT, acceptanceId: "acceptance:admission:a" };
    expect(decodeCursor(encodeCursor(cursor))).toEqual(cursor);
    for (const bad of ["", "junk", Buffer.from("not-a-number\nid").toString("base64url")]) {
      expect(() => decodeCursor(bad)).toThrow(ParticipantDirectoryError);
    }
  });
});

describe("participant directory: representation and ETag", () => {
  function samplePage() {
    const store = new MemoryAdmissionStore();
    seedResolved(store, { id: "acceptance:admission:one", host: "agent.example.com" });
    return buildParticipantDirectoryPage(store, pageQuery(), ACCEPTING_DOMAIN);
  }

  test("the body is canonical JCS bytes of the page", () => {
    const page = samplePage();
    const { body } = serializeParticipantDirectoryPage(page);
    const text = new TextDecoder().decode(body);
    expect(JSON.parse(text)).toEqual(JSON.parse(JSON.stringify(page)));
    expect(text.startsWith('{"acceptingDomain":')).toBe(true);
    expect(text.includes("\n")).toBe(false);
  });

  test("the ETag is stable while the data is unchanged and changes with the data", () => {
    const page = samplePage();
    const first = serializeParticipantDirectoryPage(page);
    const second = serializeParticipantDirectoryPage(page);
    expect(second.etag).toBe(first.etag);
    expect(first.etag).toMatch(/^"[0-9a-f]{64}"$/);

    const store = new MemoryAdmissionStore();
    seedResolved(store, { id: "acceptance:admission:one", host: "agent.example.com" });
    seedResolved(store, {
      id: "acceptance:admission:two",
      host: "second.example.com",
      decidedAt: DECIDED_AT + 1,
    });
    const changed = serializeParticipantDirectoryPage(
      buildParticipantDirectoryPage(store, pageQuery(), ACCEPTING_DOMAIN),
    );
    expect(changed.etag).not.toBe(first.etag);
  });

  test("If-None-Match compares weakly, accepts lists, and honours star", () => {
    const etag = '"abc123"';
    expect(etagMatches(null, etag)).toBe(false);
    expect(etagMatches(etag, etag)).toBe(true);
    expect(etagMatches(`W/${etag}`, etag)).toBe(true);
    expect(etagMatches(`"other", W/${etag}`, etag)).toBe(true);
    expect(etagMatches("*", etag)).toBe(true);
    expect(etagMatches('"other"', etag)).toBe(false);
  });
});

describe("participant directory: route", () => {
  test("serves the page with its ETag, cache policy and limitations", async () => {
    const store = new MemoryAdmissionStore();
    seedResolved(store, { id: "acceptance:admission:one", host: "agent.example.com" });
    const response = await handlerWith(store)(request("/federation/participants"));
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("application/json; charset=utf-8");
    expect(response.headers.get("cache-control")).toBe("public, max-age=60, must-revalidate");
    const etag = response.headers.get("etag");
    expect(etag).toMatch(/^"[0-9a-f]{64}"$/);
    const body = (await response.json()) as { totalAcceptances: number; limitations: string[] };
    expect(body.totalAcceptances).toBe(1);
    expect(body.limitations.length).toBeGreaterThan(0);

    const conditional = await handlerWith(store)(
      request("/federation/participants", { headers: { "if-none-match": `W/${etag ?? ""}` } }),
    );
    expect(conditional.status).toBe(304);
    expect(await conditional.text()).toBe("");
    expect(conditional.headers.get("etag")).toBe(etag);
  });

  test("refuses non-GET, bad limits and bad cursors without leaking detail", async () => {
    const handler = handlerWith(new MemoryAdmissionStore());
    expect((await handler(request("/federation/participants", { method: "POST" }))).status).toBe(405);

    for (const query of ["limit=0", "limit=201", "cursor=junk"]) {
      const response = await handler(request(`/federation/participants?${query}`));
      expect(response.status).toBe(400);
      const body = (await response.json()) as { error: { code: string; message: string } };
      expect(body.error.code).toBe("invalid_request");
      expect(body.error.message).not.toContain("http");
    }
  });

  test("limitationIds align 1:1 with limitations and use the closed vocabulary", async () => {
    const store = new MemoryAdmissionStore();
    seedResolved(store, { id: "acceptance:admission:one", host: "agent.example.com" });
    const page = buildParticipantDirectoryPage(store, pageQuery(), ACCEPTING_DOMAIN);
    expect(page.limitationIds).toEqual([...PARTICIPANT_DIRECTORY_LIMITATION_IDS]);
    expect(page.limitationIds).toHaveLength(page.limitations.length);

    const response = await handlerWith(store)(request("/federation/participants"));
    expect(response.status).toBe(200);
    const body = (await response.json()) as { limitations: string[]; limitationIds: string[] };
    expect(body.limitationIds).toEqual([...page.limitationIds]);
    expect(body.limitationIds).toHaveLength(body.limitations.length);
    expect(body.limitationIds).toEqual(
      expect.arrayContaining([
        "one_gateway_local_view",
        "row_is_acceptance_not_person",
        "recency_order_no_ranking",
        "visibility_local_metadata_not_signed",
        "pre_field_visibility_basis_derived",
      ]),
    );
  });

  test("the route omits unlisted records, lists public records, and keeps pre-field records", async () => {
    const store = new MemoryAdmissionStore();
    seedResolved(store, {
      id: "acceptance:admission:hidden",
      host: "hidden.example.com",
      visibility: "unlisted",
    });
    seedResolved(store, {
      id: "acceptance:admission:shown",
      host: "shown.example.com",
      visibility: "public",
    });
    seedResolved(store, { id: "acceptance:admission:pre", host: "pre.example.com" });
    const response = await handlerWith(store)(request("/federation/participants"));
    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      totalAcceptances: number;
      totalParticipants: number;
      participants: { acceptanceId: string }[];
      limitations: string[];
    };
    expect(body.totalAcceptances).toBe(2);
    expect(body.totalParticipants).toBe(2);
    expect(body.participants.map((row) => row.acceptanceId).sort()).toEqual([
      "acceptance:admission:pre",
      "acceptance:admission:shown",
    ]);
    expect(body.limitations.some((line) => line.includes("not verifiable by third parties"))).toBe(true);
    expect(body.limitations.some((line) => line.includes("before the visibility field"))).toBe(true);
  });

  test("an unreadable store is 503 with the static error shape", async () => {
    const broken: AdmissionStore = {
      commit: () => undefined,
      listRecords: () => {
        throw new Error("internal detail that must not reach the caller");
      },
      listEvents: () => [],
    };
    const response = await handlerWith(broken)(request("/federation/participants"));
    expect(response.status).toBe(503);
    expect(response.headers.get("cache-control")).toBe("no-store");
    const text = await response.text();
    expect(text).not.toContain("internal detail");
    const body = JSON.parse(text) as { error: { code: string; message: string } };
    expect(body.error).toEqual({
      code: "directory_unavailable",
      message: "The participant directory is unavailable.",
    });
  });
});
