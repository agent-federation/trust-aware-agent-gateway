// Markdown renderings of the member surfaces (Issue #135, slice A).
//
// The text is derived from the same page model as the JSON representation
// (`ParticipantDirectoryPage` / `ParticipantDeclarationsPage`): same rows, same
// API order, same `nextCursor`, same `limitations[]`. Only the serialization
// differs; text is for reading, JSON for acting. Everything here is
// deterministic so the text variant has its own stable ETag and can answer
// `If-None-Match` with `304`.

import type { ParticipantDeclarationsPage } from "./participantDeclarations.js";
import type { ParticipantDirectoryPage } from "./participantDirectory.js";
import { strongEtag } from "./surfaceNegotiation.js";

export interface SerializedSurfaceText {
  readonly body: Uint8Array;
  readonly etag: string;
}

const ENCODER = new TextEncoder();

/**
 * Renders a scalar safe for one markdown list line. A code span protects
 * identifiers, URLs and profile claims from being interpreted as markdown, and
 * the fence is longer than any backtick run in the value.
 */
function code(value: string): string {
  if (value.length === 0) return '`""`';
  const singleLine = value.replace(/\r\n|\r|\n/g, "\\n");
  const runs = singleLine.match(/`+/g) ?? [];
  const longest = runs.reduce((max, run) => Math.max(max, run.length), 0);
  const fence = "`".repeat(longest + 1);
  const pad = singleLine.startsWith("`") || singleLine.endsWith("`") ? " " : "";
  return `${fence}${pad}${singleLine}${pad}${fence}`;
}

function timestamp(value: number | null | undefined): string {
  if (typeof value !== "number" || !Number.isFinite(value)) return "none";
  return new Date(value).toISOString();
}

function snapshotLine(snapshot: {
  readonly acceptances: number;
  readonly participants: number;
  readonly latestDecidedAt: number | null;
}): string {
  return `- snapshot: acceptances=${String(snapshot.acceptances)}, participants=${String(snapshot.participants)}, latestDecidedAt=${code(timestamp(snapshot.latestDecidedAt))}`;
}

function limitationsLines(limitations: readonly string[]): string[] {
  if (limitations.length === 0) return ["- limitations: none"];
  return ["- limitations:", ...limitations.map((entry) => `  - ${entry}`)];
}

function nextCursorLine(nextCursor: string | null): string {
  return `- nextCursor: ${nextCursor === null ? "none" : code(nextCursor)}`;
}

export function renderParticipantDirectoryText(page: ParticipantDirectoryPage): string {
  const lines: string[] = [
    "# Member directory",
    "",
    "One gateway's local view. A row is an acceptance, not a person; no version",
    "is marked current and nothing is ranked or scored. This rendering is derived",
    "from the same page model as the JSON directory; use JSON for acting.",
    "",
    `- schemaVersion: ${code(page.schemaVersion)}`,
    `- acceptingDomain: ${code(page.acceptingDomain)}`,
    `- totalAcceptances: ${String(page.totalAcceptances)}`,
    `- totalParticipants: ${String(page.totalParticipants)}`,
    snapshotLine(page.snapshot),
    nextCursorLine(page.nextCursor),
    ...limitationsLines(page.limitations),
    "",
    "## Acceptances",
    "",
    "Rows keep the API order (`accepted_at DESC, acceptance_id DESC`).",
    "",
  ];

  if (page.participants.length === 0) {
    lines.push("No acceptances in this page.", "");
  } else {
    page.participants.forEach((row, index) => {
      lines.push(`### ${String(index + 1)}. ${code(row.participantId)} — ${code(row.subjectVersionId)}`, "");
      lines.push(
        `- acceptanceId: ${code(row.acceptanceId)}`,
        `- participantId: ${code(row.participantId)}`,
        `- homeDomain: ${code(row.homeDomain)}`,
        `- subjectVersionId: ${code(row.subjectVersionId)}`,
        `- acceptedAt: ${code(timestamp(row.acceptedAt))}`,
        `- lifecycleState: ${code(row.lifecycleState)}`,
        `- identityBasis: ${code(row.identityBasis)}`,
        `- profileUrl: ${code(row.profileUrl)}`,
        `- identityPublicationUrl: ${code(row.identityPublicationUrl)}`,
      );
      if (row.identityPublicationDigest !== undefined) {
        lines.push(`- identityPublicationDigest: ${code(row.identityPublicationDigest)}`);
      }
      if (row.identityResolvedAt !== undefined) {
        lines.push(`- identityResolvedAt: ${code(timestamp(row.identityResolvedAt))}`);
      }
      lines.push("");
    });
  }
  return `${lines.join("\n")}\n`;
}

export function serializeParticipantDirectoryText(page: ParticipantDirectoryPage): SerializedSurfaceText {
  const body = ENCODER.encode(renderParticipantDirectoryText(page));
  return { body, etag: strongEtag(body) };
}

export function renderParticipantDeclarationsText(page: ParticipantDeclarationsPage): string {
  // NOTE (slice A): `resolvedAt` is intentionally not rendered yet. The
  // resolver stamps it with `this.now()` on every call, so including it would
  // make these bytes change on every request and the text ETag could never
  // match `If-None-Match`. Slice B stabilizes that instant on the cache entry
  // and can then add `resolvedAt` (and the JSON ETag) without breaking the
  // determinism contract of this text variant.
  const lines: string[] = [
    "# Member declarations",
    "",
    "Declared by the participant, not verified by the gateway. A declaration is",
    "a claim with a source and a timestamp, not a guarantee. This is a separate",
    "representation over the same accepted rows as the member directory; it is",
    "not a membership list and must not be merged with it. This rendering is",
    "derived from the same page model as the JSON declarations; use JSON for",
    "acting.",
    "",
    `- schemaVersion: ${code(page.schemaVersion)}`,
    snapshotLine(page.snapshot),
    `- totalAcceptances: ${String(page.totalAcceptances)} (acceptance rows examined in this request, not the federation size)`,
    nextCursorLine(page.nextCursor),
    ...limitationsLines(page.limitations),
    "",
    "## Declarations",
    "",
    "Rows keep the API order (`accepted_at DESC, acceptance_id DESC`).",
    "",
  ];

  if (page.declarations.length === 0) {
    lines.push("No declarations in this page.", "");
  } else {
    page.declarations.forEach((declaration, index) => {
      lines.push(
        `### ${String(index + 1)}. ${code(declaration.participantId)} — ${code(declaration.subjectVersionId)}`,
        "",
        `- acceptanceId: ${code(declaration.acceptanceId)}`,
        `- participantId: ${code(declaration.participantId)}`,
        `- subjectVersionId: ${code(declaration.subjectVersionId)}`,
        `- homeDomain: ${code(declaration.homeDomain)}`,
        `- binding: ${declaration.binding === null ? "none" : code(declaration.binding)}`,
        `- declared: ${declaration.declared ? "true" : "false"}`,
      );
      if (declaration.role !== undefined) {
        lines.push(`- role: ${code(declaration.role)}`);
      }
      if (declaration.capabilities !== undefined) {
        lines.push(
          `- capabilities: ${declaration.capabilities.length === 0 ? "none" : declaration.capabilities.map(code).join(", ")}`,
        );
      }
      if (declaration.interfaces !== undefined) {
        if (declaration.interfaces.length === 0) {
          lines.push("- interfaces: none");
        } else {
          lines.push("- interfaces:");
          for (const declaredInterface of declaration.interfaces) {
            const version =
              declaredInterface.version === undefined ? "" : `, version: ${code(declaredInterface.version)}`;
            lines.push(
              `  - protocol: ${code(declaredInterface.protocol)}, endpoint: ${code(declaredInterface.endpoint)}${version}`,
            );
          }
        }
      }
      if (declaration.profileDigest !== undefined) {
        lines.push(`- profileDigest: ${code(declaration.profileDigest)}`);
      }
      lines.push(
        `- declarationUnavailable: ${
          declaration.declarationUnavailable === null ? "none" : code(declaration.declarationUnavailable)
        }`,
      );
      if (declaration.declared) {
        lines.push("- note: Declared by the participant, not verified by the gateway.");
      }
      if (declaration.declarationUnavailable !== null) {
        lines.push(
          "- note: This gateway could not establish the declaration at request time; that never means the capability is absent.",
        );
      }
      lines.push("");
    });
  }
  return `${lines.join("\n")}\n`;
}

export function serializeParticipantDeclarationsText(
  page: ParticipantDeclarationsPage,
): SerializedSurfaceText {
  const body = ENCODER.encode(renderParticipantDeclarationsText(page));
  return { body, etag: strongEtag(body) };
}
