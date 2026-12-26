// Strict request-body boundary shared by the hosted join POST routes
// (`/join/validate`, `/join/init`). A request body must be UTF-8 without a BOM,
// strict duplicate-free JSON and free of lone JSON surrogates. The route owns
// transport bounds (Content-Type, byte cap, rate limiting) and its own closed
// request shape.

import { containsUnpairedSurrogate, decodeStrictUtf8, parseStrictJson } from "./participantProfile.js";

export type JoinRequestBodyParse =
  | { readonly ok: true; readonly value: unknown }
  | { readonly ok: false; readonly error: "invalid_json"; readonly message: string };

export function parseJoinRequestBody(bytes: Uint8Array): JoinRequestBodyParse {
  const text = decodeStrictUtf8(bytes);
  if (text === null) {
    return {
      ok: false,
      error: "invalid_json",
      message: "Request body is not strict UTF-8 JSON.",
    };
  }
  const parsed = parseStrictJson(text);
  if (!parsed.ok || containsUnpairedSurrogate(parsed.value)) {
    return {
      ok: false,
      error: "invalid_json",
      message: "Request body is not strict, duplicate-free JSON.",
    };
  }
  return { ok: true, value: parsed.value };
}
