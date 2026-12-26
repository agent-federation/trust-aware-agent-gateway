/**
 * Representation negotiation for the member surfaces (Issue #135).
 *
 * Agents read; humans look. The JSON page stays canonical for acting, and a
 * markdown rendering of the same page model is available for reading — through
 * an explicit `?format=text` or an explicit `Accept: text/markdown`.
 *
 * Two rules keep this from being surprising:
 *
 * - A wildcard Accept (curl's default, a shared cache, a naive client) never selects
 *   markdown. Only an explicit `text/markdown` does, and it must outrank an
 *   explicit `application/json`.
 * - An explicit `format` wins over `Accept`; an unknown `format` is a client
 *   error, never a silent fallback to another representation.
 */

export const MARKDOWN_MEDIA_TYPE = "text/markdown";
export const MARKDOWN_CONTENT_TYPE = "text/markdown; charset=utf-8";

export type ApiRepresentation = "json" | "markdown";
export type PageRepresentation = "html" | "markdown" | "json";

export class RepresentationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RepresentationError";
  }
}

const MARKDOWN_ALIASES = new Set(["text", "markdown", "md"]);

/** Media-type quality from an `Accept` header; explicit entries only. */
function acceptQuality(accept: string | null, mediaType: string): number {
  if (accept === null) return 0;
  let best = 0;
  for (const entry of accept.split(",")) {
    const [rawType, ...parameters] = entry.split(";");
    const type = rawType?.trim().toLowerCase() ?? "";
    if (type !== mediaType) continue;
    let quality = 1;
    for (const parameter of parameters) {
      const [name, value] = parameter.split("=").map((part) => part.trim());
      if (name?.toLowerCase() === "q" && value !== undefined) {
        const parsed = Number(value);
        quality = Number.isFinite(parsed) ? Math.min(Math.max(parsed, 0), 1) : 0;
      }
    }
    best = Math.max(best, quality);
  }
  return best;
}

/** True only for an explicit, non-zero `text/markdown` that beats JSON. */
export function acceptsMarkdown(accept: string | null): boolean {
  const markdown = acceptQuality(accept, MARKDOWN_MEDIA_TYPE);
  if (markdown === 0) return false;
  return markdown > acceptQuality(accept, "application/json");
}

function formatParam(params: URLSearchParams): string | null {
  const raw = params.get("format");
  // An explicitly present but empty `format` is still an explicit client
  // request: it is unknown, and an unknown format is a refusal, not a silent
  // fallback to the default representation.
  if (raw === null) return null;
  return raw.toLowerCase();
}

/**
 * JSON endpoint: `?format=text|markdown|md` or an explicit markdown `Accept`
 * selects the text rendering; everything else keeps JSON.
 */
export function selectApiRepresentation(params: URLSearchParams, accept: string | null): ApiRepresentation {
  const format = formatParam(params);
  if (format !== null) {
    if (MARKDOWN_ALIASES.has(format)) return "markdown";
    if (format === "json") return "json";
    throw new RepresentationError(`"format" must be one of: text, markdown, json.`);
  }
  return acceptsMarkdown(accept) ? "markdown" : "json";
}

/**
 * Human page: HTML by default (browsers send `text/html`), markdown on an
 * explicit request, and the directory JSON for `?format=json` so an agent
 * holding only the human URL can still act — the same serializer, not a copy.
 */
export function selectPageRepresentation(params: URLSearchParams, accept: string | null): PageRepresentation {
  const format = formatParam(params);
  if (format !== null) {
    if (MARKDOWN_ALIASES.has(format)) return "markdown";
    if (format === "json") return "json";
    if (format === "html") return "html";
    throw new RepresentationError(`"format" must be one of: text, markdown, json, html.`);
  }
  return acceptsMarkdown(accept) ? "markdown" : "html";
}
