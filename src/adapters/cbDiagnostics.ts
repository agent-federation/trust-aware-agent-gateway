// Contract Builder diagnostics, structured but verbatim (Issue #25).
//
// The CB CLI reports one diagnostic per issue as
// `{ severity, code, file, pointer, message }`. The adapter's EvidenceCheck
// keeps `diagnostics: string[]` exactly as before (the frozen evidence shape);
// the conformance layer needs the structure to tell *which rule* fired on
// *which field* — so this module is the one place that reads an entry.
//
// Nothing here classifies, rewrites or contextualizes: a field CB did not
// report stays empty, and the JSON Schema code (`ERR_SCHEMA`) is never turned
// into a finding about the profile rule that would have checked the same
// field — the schema layer runs first and stops the profile layer, so the
// profile code genuinely did not fire.

/** One CB diagnostic as the CLI reported it. Absent fields stay null (never guessed). */
export interface CbDiagnosticEntry {
  readonly severity: "error" | "warning" | string;
  readonly code: string;
  /** Field name CB attached to the entry, when it reports one; never inferred. */
  readonly field: string | null;
  readonly file: string | null;
  readonly pointer: string | null;
  readonly message: string;
}

/** A raw `diagnostics` array element from a CB build result. */
export type CbRawDiagnostic = Record<string, unknown>;

function text(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

/**
 * A location field: null only when CB did not report it. An empty string is a
 * reported value — CB's rule diagnostics use pointer "" for "the document
 * root", which is not the same as "no pointer".
 */
function location(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

/**
 * Normalizes one raw CB diagnostic. A string element (an older or partial
 * shape) becomes an entry with no code and no location; it is never given a
 * synthetic code.
 */
export function parseDiagnostic(raw: unknown): CbDiagnosticEntry {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    return { severity: "error", code: "", field: null, file: null, pointer: null, message: String(raw) };
  }
  const record = raw as CbRawDiagnostic;
  const field = CB_DIAGNOSTIC_FIELD_KEYS.map((key) => text(record[key])).find((value) => value !== null);
  return {
    severity: text(record.severity) ?? "error",
    code: text(record.code) ?? "",
    field: field ?? null,
    file: location(record.file),
    pointer: location(record.pointer),
    message: text(record.message) ?? JSON.stringify(record),
  };
}

/** The message form the frozen evidence check carries (`message`, else the raw JSON). */
export function diagnosticMessage(raw: unknown): string {
  return parseDiagnostic(raw).message;
}

/**
 * CB's own field name for the error code, and the profile diagnostic field
 * name when the CLI is extended to report it. Neither is inferred: a CB build
 * result without them simply has no field name to show.
 */
export const CB_DIAGNOSTIC_FIELD_KEYS = ["field", "rule"] as const;

/**
 * The profile rule code (`<profile>.<entity>.<rule>`) a diagnostic belongs to,
 * or null when CB reported no rule code (schema validation, relation
 * resolution, I/O — all engine-level). Derived only from the code shape CB
 * itself defines; the demo profile catalog names its rules the same way.
 */
export function profileRuleOf(code: string): string | null {
  return /^[a-z][\w-]*(\.[\w-]+){2,}$/.test(code) ? code : null;
}

/**
 * The one-line index of a diagnostic as preserved on an evidence check, or
 * null when `line` is not such an index. The conformance explanation links a
 * structured entry (on the CB run result) to the verbatim line the gateway
 * actually used for the decision.
 */
export function indexOfDiagnostic(line: string): string | null {
  const match =
    /^\[(?<severity>[a-z]+)\] (?<code>\S+) at (?<file>[^\s#]+)#(?<pointer>\S*): (?<message>.*)$/.exec(line);
  const groups = match?.groups;
  if (groups === undefined) {
    return null;
  }
  // The index does not carry the field name; a parsed index is compared
  // against an entry's rendered index, which ignores it in the same way.
  return renderIndex({
    severity: groups.severity ?? "error",
    code: groups.code ?? "",
    field: null,
    file: groups.file ?? null,
    pointer: groups.pointer ?? null,
    message: groups.message ?? "",
  });
}

/** The deterministic one-line index of one diagnostic. */
export function renderIndex(entry: CbDiagnosticEntry): string {
  const location =
    entry.file === null ? "<no file>" : `${entry.file}#${entry.pointer === null ? "" : entry.pointer}`;
  return `[${entry.severity}] ${entry.code === "" ? "<no code>" : entry.code} at ${location}: ${entry.message}`;
}
