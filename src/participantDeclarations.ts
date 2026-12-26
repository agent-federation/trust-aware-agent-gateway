/**
 * Member declarations — `GET /federation/participants/declarations` (Issue #122).
 *
 * Design: `docs/MEMBER-DISCOVERY.md` ("Declarations: capability and role (S3)").
 *
 * This is a **separate representation** over the same admitted set: a capability
 * or role filter here must never become a second membership rule, and the
 * membership endpoint never grows these fields (`INV-SURFACES-NOT-MERGED`).
 *
 * A declaration is only shown as declared when the gateway can bind it to the
 * accepted identity version: re-resolve `identity.json`, compare its digest with
 * the one stored at acceptance, take the descriptor's profile reference, fetch
 * `profile.json` and compare its canonical hash. Anything short of that returns
 * `declarationUnavailable` with a reason — never an unbound declaration dressed
 * up as a verified one, and never "does not have this capability".
 *
 * A home domain serves one identity publication, describing its current
 * version. A participant that re-registered under another identity version
 * keeps the older acceptance ACTIVE, but that older publication is no longer
 * served, so its declaration cannot be re-bound and is reported as
 * `identity_publication_mismatch`. The row stays listed; only the declaration
 * is unavailable.
 */

import { createHash } from "node:crypto";
import type { UiaModule } from "./adapters/uiaAdapter.js";
import type { AdmissionIdentityPublicationFetcher, AdmissionProfileFetcher } from "./admission.js";
import { canonicalizeToBytes } from "./canonical.js";
import { fetchIdentityPublication, fetchParticipantProfile } from "./federationFetch.js";
import { extractIdentityProfileRef, parseIdentityPublication } from "./identityPublication.js";
import {
  buildParticipantDirectoryPage,
  decodeCursor,
  isoTimestamp,
  type ParticipantDirectoryCursor,
  ParticipantDirectoryError,
  type ParticipantDirectoryPage,
  type ParticipantDirectoryRow,
  type ParticipantDirectorySnapshot,
} from "./participantDirectory.js";
import { canonicalProfileFromBytes } from "./participantProfile.js";

export const PARTICIPANT_DECLARATIONS_SCHEMA_VERSION = "agent-federation/participant-declarations/v0";
export const PARTICIPANT_DECLARATIONS_DEFAULT_LIMIT = 10;
export const PARTICIPANT_DECLARATIONS_MAX_LIMIT = 20;
export const PARTICIPANT_DECLARATIONS_CONCURRENCY = 4;
export const PARTICIPANT_DECLARATIONS_BUDGET_MS = 15_000;
export const PARTICIPANT_DECLARATIONS_CACHE_TTL_MS = 300_000;

/**
 * Stable ids aligned 1:1 with the prose `limitations[]` on every response, so
 * an agent can match the closed vocabulary while the wording stays free to
 * change.
 */
const DECLARATION_LIMITATIONS = [
  {
    id: "declaration_is_claim_not_guarantee",
    text: "A declaration is resolved from the participant's own publications at request time and bound to the accepted identity version; it is a claim, not a guarantee.",
  },
  {
    id: "unavailable_is_not_absence",
    text: "declarationUnavailable means this gateway could not establish the declaration; it never means the capability is absent.",
  },
  {
    id: "superseded_version_not_rebindable",
    text: "A superseded identity version cannot be re-bound from the domain's current publication, so its declaration is unavailable while the acceptance row stays listed.",
  },
  {
    id: "filters_page_scoped_after_resolution",
    text: "Filters apply after resolution within one page; totalAcceptances counts acceptance rows examined, not the size of the federation.",
  },
  {
    id: "one_gateway_local_view",
    text: "One gateway's local view.",
  },
  {
    id: "recency_order_no_ranking",
    text: "Ordering is recency only; there is no ranking, score or trust verdict here.",
  },
] as const satisfies readonly { readonly id: string; readonly text: string }[];

export type ParticipantDeclarationsLimitationId = (typeof DECLARATION_LIMITATIONS)[number]["id"];
export const PARTICIPANT_DECLARATIONS_LIMITATIONS: readonly string[] = DECLARATION_LIMITATIONS.map(
  (entry) => entry.text,
);
export const PARTICIPANT_DECLARATIONS_LIMITATION_IDS: readonly ParticipantDeclarationsLimitationId[] =
  DECLARATION_LIMITATIONS.map((entry) => entry.id);

export type DeclarationUnavailableReason =
  | "identity_publication_digest_missing"
  | "identity_fetch_failed"
  | "identity_publication_invalid"
  | "identity_publication_mismatch"
  | "identity_profile_ref_missing"
  | "identity_profile_ref_ambiguous"
  | "profile_ref_invalid"
  | "profile_fetch_failed"
  | "profile_hash_mismatch"
  | "profile_invalid"
  | "budget_exhausted";

export interface DeclaredInterface {
  readonly protocol: string;
  readonly endpoint: string;
  readonly version?: string;
}

export interface ParticipantDeclaration {
  readonly acceptanceId: string;
  readonly participantId: string;
  readonly subjectVersionId: string;
  readonly homeDomain: string;
  /** Present only when the declaration is bound to the accepted identity version. */
  readonly binding: "identity-publication" | null;
  readonly declared: boolean;
  readonly role?: string;
  /** Declared capability ids, in declaration order. */
  readonly capabilities?: readonly string[];
  readonly interfaces?: readonly DeclaredInterface[];
  readonly profileDigest?: string;
  /**
   * Unix milliseconds when this declaration was resolved from the participant's
   * profile, not when this request was served. Cached with the resolved profile
   * and reused for every response serving that entry; absent when unavailable.
   */
  readonly resolvedAt?: number;
  readonly declarationUnavailable: DeclarationUnavailableReason | null;
}

export interface ParticipantDeclarationsPage {
  readonly schemaVersion: string;
  readonly snapshot: ParticipantDirectorySnapshot;
  /** Acceptance rows examined in THIS request (the filter runs after resolution). */
  readonly totalAcceptances: number;
  readonly declarations: readonly ParticipantDeclaration[];
  readonly nextCursor: string | null;
  readonly limitations: readonly string[];
  /** Stable ids aligned 1:1 with `limitations[]`, in the same order. */
  readonly limitationIds: readonly ParticipantDeclarationsLimitationId[];
}

export interface SerializedParticipantDeclarations {
  /** RFC 8785 canonical bytes, exactly what is served. */
  readonly body: Uint8Array;
  /** Strong entity tag: the SHA-256 of those exact bytes, quoted. */
  readonly etag: string;
}

export interface ParticipantDeclarationsQuery {
  readonly limit: number;
  readonly cursor: ParticipantDirectoryCursor | null;
  readonly capability: string | null;
  readonly role: string | null;
}

export type DeclarationUia = Pick<
  UiaModule,
  "validateParticipantRecord" | "validateIdentityVersionDescriptor" | "descriptorHash"
>;

export interface ParticipantDeclarationResolverOptions {
  readonly store: Parameters<typeof buildParticipantDirectoryPage>[0];
  readonly acceptingDomain: string;
  readonly loadUia: () => Promise<DeclarationUia>;
  readonly fetchIdentityPublication?: AdmissionIdentityPublicationFetcher;
  readonly fetchProfile?: AdmissionProfileFetcher;
  readonly now?: () => number;
  readonly cacheTtlMs?: number;
}

interface ResolvedIdentityPublication {
  readonly publicationDigest: string;
  readonly profileHashRef: string;
}

interface ResolvedProfile {
  readonly urn: string;
  readonly role: string;
  readonly capabilities: readonly string[];
  readonly interfaces: readonly DeclaredInterface[];
  /** Unix milliseconds when this profile was fetched and validated. */
  readonly resolvedAt: number;
}

type CacheEntry<T> = { readonly expiresAt: number; readonly value: T };

type IdentityResolution =
  | { readonly ok: true; readonly value: ResolvedIdentityPublication }
  | { readonly ok: false; readonly reason: DeclarationUnavailableReason };

type ProfileResolution =
  | { readonly ok: true; readonly value: ResolvedProfile }
  | { readonly ok: false; readonly reason: DeclarationUnavailableReason };

function invalid(message: string): ParticipantDirectoryError {
  return new ParticipantDirectoryError("invalid_request", message);
}

function unavailable(
  row: ParticipantDirectoryRow,
  reason: DeclarationUnavailableReason,
): ParticipantDeclaration {
  return {
    acceptanceId: row.acceptanceId,
    participantId: row.participantId,
    subjectVersionId: row.subjectVersionId,
    homeDomain: row.homeDomain,
    binding: null,
    declared: false,
    declarationUnavailable: reason,
  };
}

function parseFilter(value: string | null, name: string): string | null {
  if (value === null) return null;
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.length > 64) {
    throw invalid(`"${name}" must be a non-empty token of at most 64 characters.`);
  }
  return trimmed;
}

export const PARTICIPANT_DECLARATIONS_TEXT_MEDIA_TYPE = "text/markdown";

function declaredInterfaceText(entry: DeclaredInterface): string {
  const version = entry.version === undefined ? "" : ` (${entry.version})`;
  return `${entry.protocol} <${entry.endpoint}>${version}`;
}

function declarationBlock(index: number, declaration: ParticipantDeclaration): string[] {
  const heading = `## ${index + 1}. ${declaration.subjectVersionId} — ${declaration.acceptanceId}`;
  const common = [`participantId: ${declaration.participantId}`, `homeDomain: ${declaration.homeDomain}`];
  if (!declaration.declared) {
    return [
      heading,
      "",
      ...common,
      "declared: false",
      `declarationUnavailable: ${declaration.declarationUnavailable ?? "unknown"}`,
      "This means the gateway could not establish the declaration at request time; it does not mean the capability is absent.",
    ];
  }
  const lines = [heading, "", ...common, "declared: true", `binding: ${declaration.binding ?? "none"}`];
  if (declaration.role !== undefined) lines.push(`role: ${declaration.role}`);
  lines.push(`capabilities: ${(declaration.capabilities ?? []).join(", ") || "none"}`);
  const interfaces = (declaration.interfaces ?? []).map(declaredInterfaceText);
  lines.push(`interfaces: ${interfaces.join("; ") || "none"}`);
  if (declaration.profileDigest !== undefined) lines.push(`profileDigest: ${declaration.profileDigest}`);
  if (declaration.resolvedAt !== undefined) lines.push(`resolvedAt: ${isoTimestamp(declaration.resolvedAt)}`);
  lines.push("Declared by the participant, not verified by the gateway.");
  return lines;
}

/**
 * Markdown rendering of the same declarations page (Issue #135): same rows, same
 * order, same reasons, same `limitations[]` verbatim. A reading view — the JSON
 * remains the acting view, and this rendering never merges the directory into it.
 */
export function renderParticipantDeclarationsText(page: ParticipantDeclarationsPage): string {
  const header = [
    "# Member declarations",
    "",
    `schemaVersion: ${page.schemaVersion}`,
    `snapshot: acceptances=${String(page.snapshot.acceptances)}, participants=${String(page.snapshot.participants)}, latestDecidedAt=${isoTimestamp(page.snapshot.latestDecidedAt)}`,
    `totalAcceptances: ${String(page.totalAcceptances)} (acceptance rows examined in this request)`,
    `nextCursor: ${page.nextCursor ?? "none"}`,
    "",
    "Declarations are claims published by the participant and bound to the accepted identity version; they are not a membership rule and not a guarantee.",
    "",
  ];
  const blocks = page.declarations.flatMap((declaration, index) => [
    ...declarationBlock(index, declaration),
    "",
  ]);
  const limitations = page.limitations.map((entry) => `- ${entry}`);
  return [...header, ...blocks, "## Limitations", "", ...limitations, ""].join("\n");
}

export function parseParticipantDeclarationsQuery(params: URLSearchParams): ParticipantDeclarationsQuery {
  const rawLimit = params.get("limit");
  let limit = PARTICIPANT_DECLARATIONS_DEFAULT_LIMIT;
  if (rawLimit !== null) {
    if (!/^[0-9]+$/.test(rawLimit)) {
      throw invalid(
        `"limit" must be an integer between 1 and ${String(PARTICIPANT_DECLARATIONS_MAX_LIMIT)}.`,
      );
    }
    limit = Number(rawLimit);
    if (limit < 1 || limit > PARTICIPANT_DECLARATIONS_MAX_LIMIT) {
      throw invalid(
        `"limit" must be an integer between 1 and ${String(PARTICIPANT_DECLARATIONS_MAX_LIMIT)}.`,
      );
    }
  }
  const rawCursor = params.get("cursor");
  return {
    limit,
    cursor: rawCursor === null || rawCursor === "" ? null : decodeCursor(rawCursor),
    capability: parseFilter(params.get("capability"), "capability"),
    role: parseFilter(params.get("role"), "role"),
  };
}

/**
 * Resolves declarations for the acceptance rows a page would list, with a
 * bounded fan-out, a whole-request budget and a positive-only cache.
 */
export class ParticipantDeclarationResolver {
  private readonly store: ParticipantDeclarationResolverOptions["store"];
  private readonly acceptingDomain: string;
  private readonly loadUia: () => Promise<DeclarationUia>;
  private readonly fetchIdentityPublication: AdmissionIdentityPublicationFetcher;
  private readonly fetchProfile: AdmissionProfileFetcher;
  private readonly now: () => number;
  private readonly cacheTtlMs: number;
  private readonly identityCache = new Map<string, CacheEntry<ResolvedIdentityPublication>>();
  private readonly profileCache = new Map<string, CacheEntry<ResolvedProfile>>();
  // Concurrency is part of the design (four rows in flight), and two rows of one
  // participant share a domain: single-flight keeps the fan-out from fetching
  // the same publication twice inside one request.
  private readonly identityInFlight = new Map<string, Promise<IdentityResolution>>();
  private readonly profileInFlight = new Map<string, Promise<ProfileResolution>>();

  constructor(options: ParticipantDeclarationResolverOptions) {
    this.store = options.store;
    this.acceptingDomain = options.acceptingDomain;
    this.loadUia = options.loadUia;
    this.fetchIdentityPublication =
      options.fetchIdentityPublication ?? ((homeDomain) => fetchIdentityPublication(homeDomain));
    this.fetchProfile = options.fetchProfile ?? ((homeDomain) => fetchParticipantProfile(homeDomain));
    this.now = options.now ?? Date.now;
    this.cacheTtlMs = options.cacheTtlMs ?? PARTICIPANT_DECLARATIONS_CACHE_TTL_MS;
  }

  async page(query: ParticipantDeclarationsQuery): Promise<ParticipantDeclarationsPage> {
    let directoryPage: ParticipantDirectoryPage;
    try {
      directoryPage = buildParticipantDirectoryPage(
        this.store,
        { limit: query.limit, cursor: query.cursor },
        this.acceptingDomain,
      );
    } catch (error) {
      // buildParticipantDirectoryPage already collapses an unreadable store to
      // directory_unavailable; keep that shape for this representation too.
      if (error instanceof ParticipantDirectoryError) throw error;
      throw new ParticipantDirectoryError(
        "directory_unavailable",
        "The participant directory is unavailable.",
      );
    }
    const rows = directoryPage.participants;
    const declarations = await this.resolveRows(rows);
    return {
      schemaVersion: PARTICIPANT_DECLARATIONS_SCHEMA_VERSION,
      snapshot: directoryPage.snapshot,
      totalAcceptances: rows.length,
      declarations: applyFilters(declarations, query),
      nextCursor: directoryPage.nextCursor,
      limitations: [...PARTICIPANT_DECLARATIONS_LIMITATIONS],
      limitationIds: [...PARTICIPANT_DECLARATIONS_LIMITATION_IDS],
    };
  }

  private async resolveRows(
    rows: readonly ParticipantDirectoryRow[],
  ): Promise<readonly ParticipantDeclaration[]> {
    const out: ParticipantDeclaration[] = new Array<ParticipantDeclaration>(rows.length);
    const deadline = this.now() + PARTICIPANT_DECLARATIONS_BUDGET_MS;
    let next = 0;
    const worker = async (): Promise<void> => {
      for (;;) {
        const index = next;
        next += 1;
        if (index >= rows.length) return;
        const row = rows[index];
        if (row === undefined) return;
        if (this.now() >= deadline) {
          out[index] = unavailable(row, "budget_exhausted");
          continue;
        }
        out[index] = await this.resolveRow(row);
      }
    };
    const workers = Math.min(PARTICIPANT_DECLARATIONS_CONCURRENCY, Math.max(rows.length, 1));
    await Promise.all(Array.from({ length: workers }, () => worker()));
    return out;
  }

  private async resolveRow(row: ParticipantDirectoryRow): Promise<ParticipantDeclaration> {
    if (row.identityPublicationDigest === undefined)
      return unavailable(row, "identity_publication_digest_missing");
    const identity = await this.identityFor(row.homeDomain);
    if (!identity.ok) return unavailable(row, identity.reason);
    if (identity.value.publicationDigest !== row.identityPublicationDigest) {
      return unavailable(row, "identity_publication_mismatch");
    }
    const profile = await this.profileFor(row.homeDomain, identity.value.profileHashRef);
    if (!profile.ok) return unavailable(row, profile.reason);
    if (profile.value.urn !== identity.value.profileHashRef) {
      return unavailable(row, "profile_hash_mismatch");
    }
    return {
      acceptanceId: row.acceptanceId,
      participantId: row.participantId,
      subjectVersionId: row.subjectVersionId,
      homeDomain: row.homeDomain,
      binding: "identity-publication",
      declared: true,
      role: profile.value.role,
      capabilities: profile.value.capabilities,
      interfaces: profile.value.interfaces,
      profileDigest: profile.value.urn,
      resolvedAt: profile.value.resolvedAt,
      declarationUnavailable: null,
    };
  }

  private async identityFor(homeDomain: string): Promise<IdentityResolution> {
    const key = `identity|${homeDomain}`;
    const cached = this.readCache(this.identityCache, key);
    if (cached !== null) return { ok: true, value: cached };
    const inFlight = this.identityInFlight.get(key);
    if (inFlight !== undefined) return inFlight;
    const tracked = this.resolveIdentity(homeDomain, key).finally(() => {
      this.identityInFlight.delete(key);
    });
    this.identityInFlight.set(key, tracked);
    return tracked;
  }

  private async resolveIdentity(homeDomain: string, key: string): Promise<IdentityResolution> {
    const fetched = await this.fetchIdentityPublication(homeDomain);
    if (!fetched.ok) return { ok: false, reason: "identity_fetch_failed" };
    let uia: DeclarationUia;
    try {
      uia = await this.loadUia();
    } catch {
      return { ok: false, reason: "identity_fetch_failed" };
    }
    const parsed = parseIdentityPublication(fetched.bytes, uia);
    if (!parsed.ok) return { ok: false, reason: "identity_publication_invalid" };
    const reference = extractIdentityProfileRef(parsed.descriptor);
    if (!reference.ok) return { ok: false, reason: reference.reason };
    const value: ResolvedIdentityPublication = {
      publicationDigest: parsed.publicationDigest,
      profileHashRef: reference.profileHashRef,
    };
    this.writeCache(this.identityCache, key, value);
    return { ok: true, value };
  }

  private async profileFor(homeDomain: string, profileHashRef: string): Promise<ProfileResolution> {
    const key = `profile|${homeDomain}|${profileHashRef}`;
    const cached = this.readCache(this.profileCache, key);
    if (cached !== null) return { ok: true, value: cached };
    const inFlight = this.profileInFlight.get(key);
    if (inFlight !== undefined) return inFlight;
    const tracked = this.resolveProfile(homeDomain, key).finally(() => {
      this.profileInFlight.delete(key);
    });
    this.profileInFlight.set(key, tracked);
    return tracked;
  }

  private async resolveProfile(homeDomain: string, key: string): Promise<ProfileResolution> {
    const fetched = await this.fetchProfile(homeDomain);
    if (!fetched.ok) return { ok: false, reason: "profile_fetch_failed" };
    const canonical = canonicalProfileFromBytes(fetched.bytes);
    if (!canonical.ok) return { ok: false, reason: "profile_invalid" };
    const document = canonical.document as Record<string, unknown>;
    const role = typeof document.role === "string" ? document.role : "";
    // The profile schema declares capabilities as objects with an `id`; the
    // directory exposes the ids, because that is what a filter can match and
    // what a reader can compare across participants.
    const capabilities = Array.isArray(document.capabilities)
      ? document.capabilities
          .map((entry) => (entry as { readonly id?: unknown }).id)
          .filter((id): id is string => typeof id === "string")
      : [];
    const interfaces = Array.isArray(document.interfaces)
      ? document.interfaces.map((entry) => {
          const item = entry as Record<string, unknown>;
          return {
            protocol: String(item.protocol),
            endpoint: String(item.endpoint),
            ...(typeof item.version === "string" ? { version: item.version } : {}),
          };
        })
      : [];
    const resolvedAt = this.now();
    const value: ResolvedProfile = {
      urn: canonical.urn,
      role,
      capabilities,
      interfaces,
      resolvedAt,
    };
    this.writeCache(this.profileCache, key, value, resolvedAt);
    return { ok: true, value };
  }

  private readCache<T>(cache: Map<string, CacheEntry<T>>, key: string): T | null {
    const entry = cache.get(key);
    if (entry === undefined) return null;
    if (entry.expiresAt <= this.now()) {
      cache.delete(key);
      return null;
    }
    return entry.value;
  }

  private writeCache<T>(
    cache: Map<string, CacheEntry<T>>,
    key: string,
    value: T,
    at: number = this.now(),
  ): void {
    cache.set(key, { expiresAt: at + this.cacheTtlMs, value });
  }
}

export function serializeParticipantDeclarationsPage(
  page: ParticipantDeclarationsPage,
): SerializedParticipantDeclarations {
  const body = canonicalizeToBytes(page);
  const etag = `"${createHash("sha256").update(body).digest("hex")}"`;
  return { body, etag };
}

function applyFilters(
  declarations: readonly ParticipantDeclaration[],
  query: ParticipantDeclarationsQuery,
): readonly ParticipantDeclaration[] {
  if (query.role === null && query.capability === null) return declarations;
  return declarations.filter((declaration) => {
    if (!declaration.declared) return false;
    if (query.role !== null && declaration.role !== query.role) return false;
    if (query.capability !== null && !(declaration.capabilities ?? []).includes(query.capability)) {
      return false;
    }
    return true;
  });
}
