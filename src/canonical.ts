// RFC 8785 JSON Canonicalization Scheme (JCS), for the signed-bundle payload.
//
// Why a separate implementation instead of reusing the `canonicalize` helper in
// orchestrator.ts: that one is good enough for a LOCAL decision id — both sides
// of the comparison are produced by us — but a signature travels. A verifier
// written by someone else must arrive at byte-identical input, so the encoding
// has to follow the published scheme rather than "whatever our JSON.stringify
// happens to do today".
//
// The rules implemented here are the ones JCS actually fixes:
//   - members sorted by UTF-16 code units of the key (not by locale, not by
//     insertion order);
//   - no insignificant whitespace;
//   - no escaping that JSON does not require (only `"` `\` and C0 controls are
//     escaped; every other character is emitted literally);
//   - number serialisation per ECMAScript `Number::toString` (RFC 8785 §3.2.2.3).
//
// NO UNICODE NORMALISATION. §3.1 is explicit: "JCS-compliant string processing
// does not take this into consideration. That is, all components involved in a
// scheme depending on JCS MUST preserve Unicode string data 'as is'." An earlier
// version of this file applied NFC and described itself as JCS — it was not, and
// it made composed and decomposed strings collide (and, by extension, two
// property names that differ only by normalisation form).
//
// Inputs that JCS cannot represent — NaN, ±Infinity, BigInt, undefined, sparse
// arrays, class instances — are REJECTED rather than coerced. Silently encoding
// them differently on two implementations is precisely how signatures stop
// matching for reasons nobody can debug.

export class CanonicalizationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CanonicalizationError";
  }
}

/**
 * Serialises a value to JCS bytes.
 *
 * @returns the canonical UTF-8 bytes of `value`.
 */
export function canonicalizeToBytes(value: unknown): Uint8Array {
  const text = canonicalizeToString(value);
  const bytes = new TextEncoder().encode(text);
  // Guard against the two representations drifting apart. `encodeString` already
  // refuses lone surrogates, so this should be unreachable — but the failure mode
  // (signing different bytes than the ones described) is severe enough to check
  // rather than assume.
  if (new TextDecoder().decode(bytes) !== text) {
    throw new CanonicalizationError("canonical bytes do not round-trip to the canonical string");
  }
  return bytes;
}

/** Serialises a value to its JCS string form (the same bytes, as text). */
export function canonicalizeToString(value: unknown): string {
  return encode(value, "$");
}

function encode(value: unknown, at: string): string {
  if (value === null) return "null";
  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";
    case "number":
      return encodeNumber(value, at);
    case "string":
      return encodeString(value, at);
    case "object":
      return Array.isArray(value)
        ? encodeArray(value, at)
        : encodeObject(value as Record<string, unknown>, at);
    default:
      // undefined, function, symbol, bigint: not representable in JSON and not
      // safe to coerce — an implementation that dropped `undefined` members
      // would produce a different preimage than one that rejected the input.
      throw new CanonicalizationError(`${at}: ${typeof value} is not representable in JCS`);
  }
}

function encodeNumber(value: number, at: string): string {
  if (!Number.isFinite(value)) {
    throw new CanonicalizationError(`${at}: ${String(value)} is not representable in JCS`);
  }
  // RFC 8785 defers to ECMAScript number-to-string, which is what String() is.
  // -0 canonicalises to "0": JSON has no negative zero, and two implementations
  // that disagree on that would produce different preimages for equal inputs.
  if (Object.is(value, -0)) return "0";
  return String(value);
}

/**
 * Refuses lone UTF-16 surrogates.
 *
 * A JavaScript string can hold an unpaired surrogate (`JSON.parse('"\ud800"')`).
 * It is not a Unicode scalar value and cannot be encoded as UTF-8: `TextEncoder`
 * silently substitutes U+FFFD. That would change the bytes being signed while
 * both sides report success — so it is an error, not a substitution. RFC 8785
 * requires the same: invalid Unicode is a serialization failure, not data to
 * repair.
 *
 * Iterating with `for...of` would already split a valid pair into one "character"
 * (a code point); this check runs first so the failure names the cause.
 */
function assertValidUnicode(value: string, at: string): void {
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      // High surrogate: must be followed by a low surrogate.
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw new CanonicalizationError(
          `${at}: unpaired high surrogate U+${unit.toString(16).toUpperCase()} at index ${String(index)} is not valid Unicode`,
        );
      }
      index += 1;
      continue;
    }
    if (unit >= 0xdc00 && unit <= 0xdfff) {
      throw new CanonicalizationError(
        `${at}: unpaired low surrogate U+${unit.toString(16).toUpperCase()} at index ${String(index)} is not valid Unicode`,
      );
    }
  }
}

function encodeString(value: string, at = "$"): string {
  // No normalisation: the code points are preserved exactly as given (§3.1).
  // Two strings that look alike but differ in normalisation form stay different,
  // which is what lets an independent implementation reproduce our bytes.
  assertValidUnicode(value, at);
  let out = '"';
  for (const char of value) {
    const code = char.codePointAt(0) ?? 0;
    if (char === '"') out += '\\"';
    else if (char === "\\") out += "\\\\";
    else if (char === "\b") out += "\\b";
    else if (char === "\f") out += "\\f";
    else if (char === "\n") out += "\\n";
    else if (char === "\r") out += "\\r";
    else if (char === "\t") out += "\\t";
    else if (code < 0x20) out += `\\u${code.toString(16).padStart(4, "0")}`;
    else out += char;
  }
  return `${out}"`;
}

function encodeArray(value: unknown[], at: string): string {
  const parts: string[] = [];
  for (let index = 0; index < value.length; index += 1) {
    // A sparse array would encode a hole as `null` in JSON.stringify but the
    // hole is not a value; refuse instead of guessing.
    if (!(index in value)) {
      throw new CanonicalizationError(`${at}[${String(index)}]: sparse array is not representable in JCS`);
    }
    parts.push(encode(value[index], `${at}[${String(index)}]`));
  }
  return `[${parts.join(",")}]`;
}

function encodeObject(value: Record<string, unknown>, at: string): string {
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) {
    // A class instance carries behaviour and possibly getters; what gets signed
    // must be plain data, visible in the source, not the result of an accessor.
    throw new CanonicalizationError(`${at}: only plain objects are representable in JCS`);
  }
  const keys = Object.keys(value).sort(compareUtf16);
  const parts: string[] = [];
  for (const key of keys) {
    parts.push(`${encodeString(key, `${at} (property name)`)}:${encode(value[key], `${at}.${key}`)}`);
  }
  return `{${parts.join(",")}}`;
}

/**
 * RFC 8785 sorts member names by their UTF-16 code units.
 *
 * `Array.prototype.sort()` with no comparator sorts by UTF-16 code units too,
 * but relying on that silently would break the moment someone passes a locale
 * comparator; being explicit keeps the rule visible and testable.
 */
function compareUtf16(left: string, right: string): number {
  const shorter = Math.min(left.length, right.length);
  for (let index = 0; index < shorter; index += 1) {
    const x = left.charCodeAt(index);
    const y = right.charCodeAt(index);
    if (x !== y) return x - y;
  }
  return left.length - right.length;
}
