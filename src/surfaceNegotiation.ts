// Agent-readable member surfaces (Issue #135, slice A).
//
// Content negotiation shared by `GET /members`, `GET /federation/participants`
// and `GET /federation/participants/declarations`. Two surfaces offer a
// markdown rendering derived from the same page model as the default
// representation:
//
// - the explicit query parameter `?format=text`, which always wins;
// - `Accept: text/markdown`, parsed with q-values and per-range specificity.
//
// `*/*` keeps the route's default representation (HTML for `/members`, JSON
// for the directory/declarations) so a browser, a link unfurler or a naive
// client never receives a surprise representation. An explicit `q=0` for
// text/markdown makes that representation unacceptable even when `*/*` is
// present.

import { createHash } from "node:crypto";

export const TEXT_MARKDOWN_CONTENT_TYPE = "text/markdown; charset=utf-8";
export const VARY_ACCEPT = "Accept";
export const MEMBERS_ALTERNATE_LINK = '</federation/participants>; rel="alternate"; type="application/json"';

export type SurfaceRepresentation = "default" | "text";
export type DefaultSurfaceMediaType = "text/html" | "application/json";

export type SurfaceRepresentationChoice =
  | { readonly ok: true; readonly representation: SurfaceRepresentation }
  | { readonly ok: false; readonly message: string };

interface AcceptRange {
  readonly type: string;
  readonly subtype: string;
  readonly q: number;
}

// RFC 9110 token; wildcard handling is separate because `*` is not a token
// character in a media type.
const TOKEN = /^[a-z0-9!#$%&'*+.^_`|~-]+$/;
// RFC 9110 qvalue: 0 to 3 decimal digits, or 1 with zeros only.
const QVALUE = /^(?:0(?:\.\d{0,3})?|1(?:\.0{0,3})?)$/;

function validToken(value: string, allowWildcard: boolean): boolean {
  return (allowWildcard && value === "*") || TOKEN.test(value);
}

function parseAcceptHeader(header: string | null): readonly AcceptRange[] {
  if (header === null) return [];
  const ranges: AcceptRange[] = [];
  for (const rawPart of header.split(",")) {
    const part = rawPart.trim();
    if (part.length === 0) continue;
    const segments = part.split(";");
    const media = (segments[0] ?? "").trim().toLowerCase();
    const slash = media.indexOf("/");
    if (slash <= 0 || slash !== media.lastIndexOf("/")) continue;
    const type = media.slice(0, slash).trim();
    const subtype = media.slice(slash + 1).trim();
    if (!validToken(type, true) || !validToken(subtype, true)) continue;
    if (type === "*" && subtype !== "*") continue;

    let q = 1;
    let valid = true;
    for (const segment of segments.slice(1)) {
      const equals = segment.indexOf("=");
      if (equals <= 0) continue;
      const name = segment.slice(0, equals).trim().toLowerCase();
      if (name !== "q") continue;
      const rawValue = segment.slice(equals + 1).trim();
      if (!QVALUE.test(rawValue)) {
        valid = false;
        break;
      }
      q = Number(rawValue);
      break;
    }
    if (!valid) continue;
    ranges.push({ type, subtype, q });
  }
  return ranges;
}

interface MediaTypeMatch {
  readonly quality: number;
  readonly specificity: number;
}

function acceptMatch(header: string | null, mediaType: string): MediaTypeMatch {
  const slash = mediaType.indexOf("/");
  if (slash <= 0 || slash !== mediaType.lastIndexOf("/")) return { quality: 0, specificity: -1 };
  const type = mediaType.slice(0, slash).trim().toLowerCase();
  const subtype = mediaType
    .slice(slash + 1)
    .trim()
    .toLowerCase();
  let bestSpecificity = -1;
  let bestQuality = 0;
  for (const range of parseAcceptHeader(header)) {
    let specificity = -1;
    if (range.type === type && range.subtype === subtype) specificity = 3;
    else if (range.type === type && range.subtype === "*") specificity = 2;
    else if (range.type === "*" && range.subtype === "*") specificity = 1;
    if (specificity < 0) continue;
    if (specificity > bestSpecificity) {
      bestSpecificity = specificity;
      bestQuality = range.q;
    } else if (specificity === bestSpecificity && range.q > bestQuality) {
      bestQuality = range.q;
    }
  }
  return bestSpecificity < 0
    ? { quality: 0, specificity: -1 }
    : { quality: bestQuality, specificity: bestSpecificity };
}

/**
 * The effective quality of one concrete media type in an `Accept` header, or
 * 0 when the header does not accept it. More specific ranges win over
 * wildcards (`text/markdown` before `text/*` before `*`/`*`); `q=0` is
 * unacceptable, and an absent header expresses no markdown preference.
 */
export function acceptQuality(header: string | null, mediaType: string): number {
  return acceptMatch(header, mediaType).quality;
}

/**
 * Chooses the representation for a member surface route.
 *
 * - `?format=text` always wins; any other `format` value is invalid (the
 *   route answers 400 rather than silently returning another representation).
 * - Without `format`, text/markdown is used only when it is acceptable and
 *   ranks higher than the route's default media type, or ties its quality
 *   while being a more specific match (so `Accept: text/markdown, *`/`*`
 *   negotiates markdown, while `*`/`*` alone and `text/markdown, text/html`
 *   keep the default). q=0 is unacceptable.
 */
export function chooseSurfaceRepresentation(
  params: URLSearchParams,
  acceptHeader: string | null,
  defaultMediaType: DefaultSurfaceMediaType,
): SurfaceRepresentationChoice {
  const formats = params.getAll("format");
  if (formats.length > 0) {
    if (formats.some((value) => value !== "text")) {
      return { ok: false, message: '"format" must be "text".' };
    }
    return { ok: true, representation: "text" };
  }
  const markdown = acceptMatch(acceptHeader, "text/markdown");
  const fallback = acceptMatch(acceptHeader, defaultMediaType);
  const prefersMarkdown =
    markdown.quality > 0 &&
    (markdown.quality > fallback.quality ||
      (markdown.quality === fallback.quality && markdown.specificity > fallback.specificity));
  return { ok: true, representation: prefersMarkdown ? "text" : "default" };
}

/** Strong quoted ETag over exactly the bytes of a representation. */
export function strongEtag(body: string | Uint8Array): string {
  const bytes = typeof body === "string" ? new TextEncoder().encode(body) : body;
  return `"${createHash("sha256").update(bytes).digest("hex")}"`;
}
