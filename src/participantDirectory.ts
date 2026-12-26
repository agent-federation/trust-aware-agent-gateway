/**
 * Member directory — `GET /federation/participants` (Issue #118).
 *
 * Design: `docs/MEMBER-DISCOVERY.md` ("API contract (S1)"). This module is the
 * pure part: it turns the local acceptance store into one canonical page and an
 * ETag. It reads only; nothing here writes, issues authority or ranks anyone.
 *
 * A row is an ACCEPTANCE, not a person. The gateway recognises identity
 * versions, so a participant that re-registered under another identity version
 * holds two active acceptances and appears twice. Choosing a "current" version
 * would be a lineage judgement the gateway is not entitled to make (design
 * boundary 9), so it is not made here either.
 */

import { createHash } from "node:crypto";
import {
  type AcceptanceView,
  type AcceptanceVisibility,
  type AdmissionLifecycleState,
  type AdmissionStore,
  acceptanceViews,
  isTerminalLifecycleState,
  latestVisibilityByAcceptance,
} from "./admission.js";
import { canonicalizeToBytes } from "./canonical.js";

export const PARTICIPANT_DIRECTORY_SCHEMA_VERSION = "agent-federation/participant-directory/v0";
export const PARTICIPANT_DIRECTORY_DEFAULT_LIMIT = 20;
export const PARTICIPANT_DIRECTORY_MAX_LIMIT = 200;
export const PARTICIPANT_DIRECTORY_CACHE_CONTROL = "public, max-age=60, must-revalidate";

/**
 * Shipped with every response, not only in the documentation: the payload has
 * to carry its own limitations (see the repository convention on honest public
 * texts).
 *
 * Each limitation carries a stable id beside its prose so an agent can match
 * on a closed vocabulary while the wording stays free to change. The pair is
 * built from one ordered list, so the arrays cannot drift out of alignment.
 */
const DIRECTORY_LIMITATIONS = [
  {
    id: "one_gateway_local_view",
    text: "One gateway's local view: these are local acceptance records, not a federation-wide registry.",
  },
  {
    id: "local_probation_acceptance",
    text: "A listed participant was accepted under context_scope probation; another gateway may disagree, and its disagreement is not an error.",
  },
  {
    id: "row_is_acceptance_not_person",
    text: "A row is an acceptance, not a person: a participant with two active identity versions appears twice and no version is marked current.",
  },
  {
    id: "visibility_local_metadata_not_signed",
    text: "Visibility is local gateway metadata from the registration request, not signed and not verifiable by third parties; unlisted records are omitted.",
  },
  {
    id: "pre_field_visibility_basis_derived",
    text: "Records admitted before the visibility field existed keep basis-derived visibility unless the participant opted out: resolved records are listed and self_asserted records are not.",
  },
  {
    id: "recency_order_no_ranking",
    text: "Ordering is recency only. There is no ranking, score or trust verdict here.",
  },
] as const satisfies readonly { readonly id: string; readonly text: string }[];

export type ParticipantDirectoryLimitationId = (typeof DIRECTORY_LIMITATIONS)[number]["id"];
export const PARTICIPANT_DIRECTORY_LIMITATIONS: readonly string[] = DIRECTORY_LIMITATIONS.map(
  (entry) => entry.text,
);
export const PARTICIPANT_DIRECTORY_LIMITATION_IDS: readonly ParticipantDirectoryLimitationId[] =
  DIRECTORY_LIMITATIONS.map((entry) => entry.id);

export interface ParticipantDirectoryRow {
  readonly participantId: string;
  readonly homeDomain: string;
  readonly subjectVersionId: string;
  readonly acceptanceId: string;
  readonly acceptedAt: number;
  readonly lifecycleState: AdmissionLifecycleState;
  readonly identityBasis: "resolved";
  readonly profileUrl: string;
  readonly identityPublicationUrl: string;
  readonly identityPublicationDigest?: string;
  readonly identityResolvedAt?: number;
}

export interface ParticipantDirectorySnapshot {
  readonly acceptances: number;
  readonly participants: number;
  readonly latestDecidedAt: number | null;
}

export interface ParticipantDirectoryPage {
  readonly schemaVersion: string;
  readonly snapshot: ParticipantDirectorySnapshot;
  readonly acceptingDomain: string;
  readonly totalAcceptances: number;
  readonly totalParticipants: number;
  readonly participants: readonly ParticipantDirectoryRow[];
  readonly nextCursor: string | null;
  readonly limitations: readonly string[];
  /** Stable ids aligned 1:1 with `limitations[]`, in the same order. */
  readonly limitationIds: readonly ParticipantDirectoryLimitationId[];
}

export interface ParticipantDirectoryCursor {
  readonly decidedAt: number;
  readonly acceptanceId: string;
}

export interface ParticipantDirectoryQuery {
  readonly limit: number;
  readonly cursor: ParticipantDirectoryCursor | null;
}

export interface SerializedParticipantDirectory {
  /** RFC 8785 canonical bytes, exactly what is served. */
  readonly body: Uint8Array;
  /** Strong entity tag: the SHA-256 of those exact bytes, quoted. */
  readonly etag: string;
}

export type ParticipantDirectoryErrorCode = "directory_unavailable" | "invalid_request";

export class ParticipantDirectoryError extends Error {
  readonly code: ParticipantDirectoryErrorCode;

  constructor(code: ParticipantDirectoryErrorCode, message: string) {
    super(message);
    this.name = "ParticipantDirectoryError";
    this.code = code;
  }
}

function invalid(message: string): ParticipantDirectoryError {
  return new ParticipantDirectoryError("invalid_request", message);
}

export function parseParticipantDirectoryQuery(params: URLSearchParams): ParticipantDirectoryQuery {
  const rawLimit = params.get("limit");
  let limit = PARTICIPANT_DIRECTORY_DEFAULT_LIMIT;
  if (rawLimit !== null) {
    if (!/^[0-9]+$/.test(rawLimit)) {
      throw invalid(`"limit" must be an integer between 1 and ${String(PARTICIPANT_DIRECTORY_MAX_LIMIT)}.`);
    }
    limit = Number(rawLimit);
    if (limit < 1 || limit > PARTICIPANT_DIRECTORY_MAX_LIMIT) {
      throw invalid(`"limit" must be an integer between 1 and ${String(PARTICIPANT_DIRECTORY_MAX_LIMIT)}.`);
    }
  }
  const rawCursor = params.get("cursor");
  const cursor = rawCursor === null || rawCursor === "" ? null : decodeCursor(rawCursor);
  return { limit, cursor };
}

/** Base64url of `decidedAt` and `acceptanceId`; both keys are needed for a total order. */
export function encodeCursor(cursor: ParticipantDirectoryCursor): string {
  return Buffer.from(`${String(cursor.decidedAt)}\n${cursor.acceptanceId}`, "utf8").toString("base64url");
}

export function decodeCursor(value: string): ParticipantDirectoryCursor {
  let decoded: string;
  try {
    decoded = Buffer.from(value, "base64url").toString("utf8");
  } catch {
    throw invalid('"cursor" is not a cursor this endpoint issued.');
  }
  const separator = decoded.indexOf("\n");
  if (separator <= 0) throw invalid('"cursor" is not a cursor this endpoint issued.');
  const decidedAtRaw = decoded.slice(0, separator);
  const acceptanceId = decoded.slice(separator + 1);
  if (!/^[0-9]+$/.test(decidedAtRaw) || acceptanceId.length === 0) {
    throw invalid('"cursor" is not a cursor this endpoint issued.');
  }
  return { decidedAt: Number(decidedAtRaw), acceptanceId };
}

interface DirectoryStoreView {
  readonly views: readonly AcceptanceView[];
  readonly visibility: ReadonlyMap<string, AcceptanceVisibility>;
}

function readStore(store: AdmissionStore): DirectoryStoreView {
  try {
    return {
      views: acceptanceViews(store),
      visibility: latestVisibilityByAcceptance(store.listVisibility?.() ?? []),
    };
  } catch {
    // An unreadable store must never read as "nobody is here": a directory that
    // cannot be read and a directory that is empty are different answers, and
    // this project does not turn missing evidence into a positive one.
    throw new ParticipantDirectoryError("directory_unavailable", "The participant directory is unavailable.");
  }
}

function toRow(view: AcceptanceView): ParticipantDirectoryRow | null {
  const publicationUrl = view.identity_publication_url;
  if (publicationUrl === undefined) return null;
  let host: string;
  try {
    const parsed = new URL(publicationUrl);
    if (parsed.protocol !== "https:") return null;
    host = parsed.host;
  } catch {
    return null;
  }
  if (host.length === 0) return null;
  const base = {
    participantId: `participant:${host}`,
    homeDomain: host,
    subjectVersionId: view.subject_version_id,
    acceptanceId: view.acceptance_id,
    acceptedAt: view.decided_at,
    lifecycleState: view.lifecycle_state,
    identityBasis: "resolved" as const,
    profileUrl: `https://${host}/.well-known/agent-federation/profile.json`,
    identityPublicationUrl: publicationUrl,
  };
  return {
    ...base,
    ...(view.identity_publication_digest === undefined
      ? {}
      : { identityPublicationDigest: view.identity_publication_digest }),
    ...(view.identity_resolved_at === undefined ? {} : { identityResolvedAt: view.identity_resolved_at }),
  };
}

/** `decided_at DESC, acceptance_id DESC` — a total order, so pages cannot overlap or skip. */
function compareRowsDescending(left: ParticipantDirectoryRow, right: ParticipantDirectoryRow): number {
  if (left.acceptedAt !== right.acceptedAt) return right.acceptedAt - left.acceptedAt;
  if (left.acceptanceId === right.acceptanceId) return 0;
  return left.acceptanceId < right.acceptanceId ? 1 : -1;
}

function isAfterCursor(row: ParticipantDirectoryRow, cursor: ParticipantDirectoryCursor): boolean {
  if (row.acceptedAt !== cursor.decidedAt) return row.acceptedAt < cursor.decidedAt;
  return row.acceptanceId < cursor.acceptanceId;
}

export function buildParticipantDirectoryPage(
  store: AdmissionStore,
  query: ParticipantDirectoryQuery,
  acceptingDomain: string,
): ParticipantDirectoryPage {
  const { views, visibility } = readStore(store);
  const rows = views
    .filter((view) => {
      if (view.identity_basis !== "resolved" || isTerminalLifecycleState(view.lifecycle_state)) {
        return false;
      }
      const recorded = visibility.get(view.acceptance_id);
      // Pre-field records (no visibility metadata) keep the S1 basis-derived
      // rule; once the field exists only `public` is listed.
      return recorded === undefined || recorded.visibility === "public";
    })
    .map(toRow)
    .filter((row): row is ParticipantDirectoryRow => row !== null)
    .sort(compareRowsDescending);

  const newest = rows.at(0);
  const totalAcceptances = rows.length;
  const totalParticipants = new Set(rows.map((row) => row.participantId)).size;
  const cursor = query.cursor;
  const visible = cursor === null ? rows : rows.filter((row) => isAfterCursor(row, cursor));
  const selected = visible.slice(0, query.limit);
  const last = selected.length === 0 ? null : selected[selected.length - 1];
  const hasMore = visible.length > selected.length && last !== undefined && last !== null;

  return {
    schemaVersion: PARTICIPANT_DIRECTORY_SCHEMA_VERSION,
    snapshot: {
      acceptances: totalAcceptances,
      participants: totalParticipants,
      latestDecidedAt: newest === undefined ? null : newest.acceptedAt,
    },
    acceptingDomain,
    totalAcceptances,
    totalParticipants,
    participants: selected,
    nextCursor:
      hasMore && last !== null && last !== undefined
        ? encodeCursor({ decidedAt: last.acceptedAt, acceptanceId: last.acceptanceId })
        : null,
    limitations: [...PARTICIPANT_DIRECTORY_LIMITATIONS],
    limitationIds: [...PARTICIPANT_DIRECTORY_LIMITATION_IDS],
  };
}

export function serializeParticipantDirectoryPage(
  page: ParticipantDirectoryPage,
): SerializedParticipantDirectory {
  const body = canonicalizeToBytes(page);
  const etag = `"${createHash("sha256").update(body).digest("hex")}"`;
  return { body, etag };
}

export const PARTICIPANT_DIRECTORY_TEXT_MEDIA_TYPE = "text/markdown";

/** Escape one value for a markdown table cell; empty for absent values. */
export function markdownCell(value: unknown): string {
  if (value === undefined || value === null) return "";
  return String(value).replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

/** ISO 8601, UTC — the form an agent can compare without a locale. */
export function isoTimestamp(ms: number | null | undefined): string {
  if (typeof ms !== "number" || !Number.isFinite(ms)) return "none";
  return new Date(ms).toISOString();
}

/**
 * Markdown rendering of the *same* page model as the JSON response (Issue #135).
 * Same rows, same order, same `nextCursor`, same `limitations[]` verbatim — only
 * the serialization differs. It is a reading view, never an acting view.
 */
export function renderParticipantDirectoryText(page: ParticipantDirectoryPage): string {
  const header = [
    "# Member directory",
    "",
    `schemaVersion: ${page.schemaVersion}`,
    `acceptingDomain: ${page.acceptingDomain}`,
    `totalAcceptances: ${String(page.totalAcceptances)}`,
    `totalParticipants: ${String(page.totalParticipants)}`,
    `snapshot: acceptances=${String(page.snapshot.acceptances)}, participants=${String(page.snapshot.participants)}, latestDecidedAt=${isoTimestamp(page.snapshot.latestDecidedAt)}`,
    `nextCursor: ${page.nextCursor ?? "none"}`,
    "",
    "One row is an acceptance, not a person; no version is marked current.",
    "",
    "| participantId | homeDomain | subjectVersionId | acceptanceId | acceptedAt | lifecycleState | identityBasis | identityResolvedAt | identityPublicationUrl | identityPublicationDigest |",
    "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
  ];
  const rows = page.participants.map((row) =>
    [
      markdownCell(row.participantId),
      markdownCell(row.homeDomain),
      markdownCell(row.subjectVersionId),
      markdownCell(row.acceptanceId),
      isoTimestamp(row.acceptedAt),
      markdownCell(row.lifecycleState),
      markdownCell(row.identityBasis),
      isoTimestamp(row.identityResolvedAt),
      markdownCell(row.identityPublicationUrl),
      markdownCell(row.identityPublicationDigest),
    ]
      .map((cell) => ` ${cell} `)
      .join("|")
      .replace(/^/, "|")
      .replace(/$/, "|"),
  );
  const limitations = page.limitations.map((entry) => `- ${entry}`);
  return [...header, ...rows, "", "## Limitations", "", ...limitations, ""].join("\n");
}

/** Text body plus its own strong entity tag, never the JSON one. */
export function serializeParticipantDirectoryText(page: ParticipantDirectoryPage): {
  readonly body: string;
  readonly etag: string;
} {
  const body = renderParticipantDirectoryText(page);
  const etag = `"${createHash("sha256").update(body).digest("hex")}"`;
  return { body, etag };
}

/**
 * `If-None-Match` uses **weak** comparison (RFC 9110 §13.1.2), even though this
 * server only emits strong tags: a client or proxy may send `W/"…"`, and a
 * strong-only comparison would then miss a valid cache hit.
 */
export function etagMatches(ifNoneMatch: string | null, etag: string): boolean {
  if (ifNoneMatch === null) return false;
  const opaque = (value: string): string => value.trim().replace(/^W\//, "");
  const target = opaque(etag);
  return ifNoneMatch
    .split(",")
    .map((candidate) => opaque(candidate))
    .some((candidate) => candidate === "*" || candidate === target);
}
