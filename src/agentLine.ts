/**
 * Tagged agent lines (Issue #156).
 *
 * `[SCOPE][subject][code] key=value …` — one self-contained fact per line, for
 * streams that a script and a model both skim: GREP-able, cheap in tokens, and
 * safe to cut in the middle (every line stands alone).
 *
 * This is a **rendering**, not a schema. Every line is projected from a
 * canonical JSON payload whose closed vocabularies already exist (`check`,
 * `code`, `path`, ledger `decision`); JSON stays canonical and signed artifacts
 * never carry this presentation. The escaping rules follow the PAP verifier's
 * normative text format (RFC §9.6): C0/C1 and format characters are escaped so
 * package-controlled text cannot start a line or move a cursor.
 */

/** Scope tags are a closed, documented set (`docs/AGENT-LINES.md`). */
export const AGENT_LINE_SCOPES = ["JOIN-VALIDATE", "AUDIT"] as const;
export type AgentLineScope = (typeof AGENT_LINE_SCOPES)[number];

// Scope tags are uppercase by convention; subject and code tags are the
// lowercase closed names (`profile_hash`, `profile_hash_mismatch`).
const TAG_PATTERN = /^[A-Za-z][A-Za-z0-9_-]{0,31}$/;
const KEY_PATTERN = /^[a-z][a-z0-9_]{0,31}$/;

const SHORT_ESCAPES = new Map<string, string>([
  ["\t", "\\t"],
  ["\n", "\\n"],
  ["\r", "\\r"],
  ['"', '\\"'],
  ["\\", "\\\\"],
]);

function escapeControl(value: string): string {
  return value.replace(/[\p{Cc}\p{Cf}"\\]/gu, (character) => {
    const short = SHORT_ESCAPES.get(character);
    if (short !== undefined) return short;
    const codePoint = character.codePointAt(0) as number;
    return codePoint <= 0xffff
      ? `\\u${codePoint.toString(16).padStart(4, "0")}`
      : `\\u{${codePoint.toString(16)}}`;
  });
}

/**
 * One field value. Numbers stay bare; strings are quoted only when they hold a
 * space, a quote or an escape, so the common line stays readable.
 */
export function renderAgentValue(value: string | number): string {
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("agent line: non-finite number");
    return String(value);
  }
  if (value === "") return '""';
  const escaped = escapeControl(value);
  return /[\s"\\]/.test(escaped) ? `"${escaped}"` : escaped;
}

export type AgentLineFields = readonly (readonly [string, string | number])[];

/**
 * Renders one line, in the given field order. Tags and keys are validated
 * against their closed shapes: a typo is an exception at the call site, not a
 * silently different line.
 */
export function renderAgentLine(tags: readonly string[], fields: AgentLineFields): string {
  if (tags.length < 2) throw new Error("agent line: at least a scope and a code tag are required");
  for (const tag of tags) {
    if (!TAG_PATTERN.test(tag)) throw new Error(`agent line: invalid tag "${tag}"`);
  }
  if (!(AGENT_LINE_SCOPES as readonly string[]).includes(tags[0] as string)) {
    throw new Error(`agent line: unknown scope "${tags[0]}"`);
  }
  const prefix = tags.map((tag) => `[${tag}]`).join("");
  const rendered: string[] = [];
  for (const [key, value] of fields) {
    if (!KEY_PATTERN.test(key)) throw new Error(`agent line: invalid key "${key}"`);
    rendered.push(`${key}=${renderAgentValue(value)}`);
  }
  return rendered.length === 0 ? prefix : `${prefix} ${rendered.join(" ")}`;
}
