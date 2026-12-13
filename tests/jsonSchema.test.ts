// `src/jsonSchema.ts` — the JSON Schema → zod translator (Issue #63).
//
// Untested until the repository-invariant check (Issue #74) noticed it, which is
// uncomfortable: this module is the component that makes the gateway's policy
// validator agree with Contract Builder's. It carries one deliberately
// non-obvious decision (`strictObject`, because zod v4 STRIPS unknown keys before
// a refine runs) that a future edit could undo while everything still compiled.
//
// Each test here corresponds to a defect that actually happened during #63 or
// would have happened without the decision named in the comment.

import { describe, expect, test } from "bun:test";
import { z } from "zod";
import { collectDefinitions, jsonSchemaToZod, SchemaTranslationError } from "../src/jsonSchema.js";

const compile = (schema: Record<string, unknown>) => jsonSchemaToZod(schema, collectDefinitions(schema));

const number = (schema: Record<string, unknown>, value: unknown) =>
  compile({ $id: "t", ...schema }).safeParse(value);

describe("jsonSchemaToZod", () => {
  test("an unsupported keyword is a hard error, not a skipped constraint", () => {
    // The whole point of the translator is that a constraint cannot be silently
    // ignored. A new keyword in the schema must fail loudly at load.
    expect(() => compile({ $id: "t", type: "string", pattern: "^a" })).toThrow(SchemaTranslationError);
  });

  test("additionalProperties: false REFUSES extra keys", () => {
    // This is the one that bit during #63: `object(...).superRefine(...)` looks
    // right and does nothing, because zod v4 strips unknown keys before the
    // refine runs. If someone "simplifies" strictObject back to object+refine,
    // this test is what catches it.
    const schema = {
      $id: "t",
      type: "object",
      additionalProperties: false,
      required: ["a"],
      properties: { a: { type: "string" } },
    };
    expect(number(schema, { a: "x" }).success).toBe(true);
    expect(number(schema, { a: "x", extra: 1 }).success).toBe(false);
  });

  test("additionalProperties absent allows extra keys", () => {
    const schema = { $id: "t", type: "object", properties: { a: { type: "string" } } };
    expect(number(schema, { a: "x", extra: 1 }).success).toBe(true);
  });

  test("required names a missing property", () => {
    const schema = {
      $id: "t",
      type: "object",
      required: ["a"],
      properties: { a: { type: "string" } },
    };
    const result = number(schema, {});
    expect(result.success).toBe(false);
    if (!result.success) {
      // The PATH names the property; the message comes from zod's own type check
      // (a missing required field arrives as `undefined`). Asserting the path is
      // the meaningful claim — that the failure names WHICH field — and does not
      // pin wording this module does not own.
      expect(result.error.issues.map((issue) => issue.path.join(".")).join(" ")).toContain("a");
    }
  });

  test("minLength, minItems and uniqueItems are enforced", () => {
    expect(number({ $id: "s", type: "string", minLength: 2 }, "a").success).toBe(false);
    expect(number({ $id: "s", type: "string", minLength: 2 }, "ab").success).toBe(true);

    const list = { $id: "l", type: "array", minItems: 2, items: { type: "string" } };
    expect(number(list, ["a"]).success).toBe(false);

    const unique = { $id: "u", type: "array", uniqueItems: true, items: { type: "string" } };
    expect(number(unique, ["a", "a"]).success).toBe(false);
    expect(number(unique, ["a", "b"]).success).toBe(true);
  });

  test("booleans are booleans, not coercible strings", () => {
    // `may_raise: 'false'` is the STRING "false" to YAML and must not satisfy a
    // boolean field. The refusal is the schema's, not a hand-written coercion.
    expect(number({ $id: "b", type: "boolean" }, "false").success).toBe(false);
    expect(number({ $id: "b", type: "boolean" }, false).success).toBe(true);
  });

  test("$ref resolves locally from $id", () => {
    const inner = { $id: "inner", type: "object", required: ["x"], properties: { x: { type: "string" } } };
    const outer = { $id: "t", type: "object", properties: { child: { $ref: "inner" } } };
    // `collectDefinitions` returns a Map; spreading its ENTRIES into a new Map
    // works, but the first version of this test spread the MAP OBJECT itself and
    // got an empty result — the test was wrong, the resolver was not.
    const defs = collectDefinitions(outer);
    for (const [id, node] of collectDefinitions(inner)) defs.set(id, node);
    const schema = jsonSchemaToZod(outer, defs);
    expect(schema.safeParse({ child: { x: "ok" } }).success).toBe(true);
    expect(schema.safeParse({ child: {} }).success).toBe(false);
  });

  test("an unresolvable $ref is refused at load", () => {
    expect(() => compile({ $id: "t", $ref: "nowhere" })).toThrow(/does not resolve/);
  });

  test("a keyword this translator does not implement is refused, not ignored", () => {
    for (const keyword of ["pattern", "enum", "minimum", "maxLength"]) {
      expect(() => compile({ $id: "t", type: "string", [keyword]: 1 }), keyword).toThrow(
        SchemaTranslationError,
      );
    }
  });
});

describe("collectDefinitions", () => {
  test("finds nested $id values", () => {
    const defs = collectDefinitions({
      $id: "root",
      properties: { a: { $id: "nested", type: "string" } },
      items: { $id: "list-item", type: "object" },
    });
    expect([...defs.keys()].sort()).toEqual(["list-item", "nested", "root"]);
  });

  test("ignores non-object values", () => {
    const defs = collectDefinitions({ type: "string", nested: [1, "x", null] });
    expect(defs.size).toBe(0);
  });

  test("the compiled schema is a real zod schema", () => {
    expect(compile({ $id: "t", type: "string" })).toBeInstanceOf(z.ZodType);
  });
});
