// JSON Schema → zod, for ONE schema this repository owns (Issue #63).
//
// Why translate instead of pulling a general JSON-Schema validator: the whole
// point of Issue #63 is to REDUCE the number of interpretations of "a valid
// policy document". Contract Builder validates the file with its schema; if the
// gateway validated it with a different general-purpose validator, the two
// could still diverge — just in less obvious ways, and in code neither of us
// wrote. Translating the schema the repository already ships means one schema
// and one meaning.
//
// The translator is deliberately narrow: it supports exactly the keywords this
// schema uses. A keyword it does not know is a hard error at load time, never a
// silently skipped constraint — the same rule the schema applies to unknown
// fields. That is what keeps the narrowness safe.

import { z } from "zod";

/** A JSON Schema as the translator understands it. */
type SchemaNode = Record<string, unknown>;

export class SchemaTranslationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SchemaTranslationError";
  }
}

/** Keywords this translator implements. Anything else is refused. */
const SUPPORTED = new Set([
  "$schema",
  "$id",
  "title",
  "description",
  "type",
  "additionalProperties",
  "required",
  "properties",
  "items",
  "minLength",
  "minItems",
  "uniqueItems",
  // `$ref` is how the document schema points at the profile schema without
  // duplicating it. Resolved locally from `$id`, never fetched.
  "$ref",
]);

/**
 * Translates a JSON Schema into a zod schema.
 *
 * @param node the schema node (usually the document root).
 * @param defs every `$id` in the document, so `{ "$ref": "id" }` resolves
 *   locally without fetching anything over the network.
 * @param at a path used in error messages.
 */
export function jsonSchemaToZod(
  node: SchemaNode,
  defs: ReadonlyMap<string, SchemaNode>,
  at = "(root)",
): z.ZodTypeAny {
  for (const keyword of Object.keys(node)) {
    if (!SUPPORTED.has(keyword)) {
      throw new SchemaTranslationError(
        `${at}: schema keyword "${keyword}" is not supported by the runtime translator; ` +
          `supporting it deliberately is required, because silently ignoring a constraint is how two validators drift apart`,
      );
    }
  }

  if (typeof node.$ref === "string") {
    const target = defs.get(node.$ref);
    if (target === undefined) {
      throw new SchemaTranslationError(`${at}: $ref "${node.$ref}" does not resolve`);
    }
    return jsonSchemaToZod(target, defs, `${at} -> ${node.$ref}`);
  }

  const type = node.type;
  if (type === "object") return objectSchema(node, defs, at);
  if (type === "array") return arraySchema(node, defs, at);
  if (type === "string") return stringSchema(node, at);
  if (type === "boolean") return z.boolean();
  if (type === "integer") return z.int();
  if (type === "number") return z.number();

  throw new SchemaTranslationError(`${at}: unsupported type ${JSON.stringify(type)}`);
}

function stringSchema(node: SchemaNode, at: string): z.ZodTypeAny {
  let schema: z.ZodString = z.string();
  const minLength = node.minLength;
  if (minLength !== undefined) {
    if (typeof minLength !== "number") {
      throw new SchemaTranslationError(`${at}: minLength must be a number`);
    }
    schema = schema.min(minLength);
  }
  return schema;
}

function arraySchema(node: SchemaNode, defs: ReadonlyMap<string, SchemaNode>, at: string): z.ZodTypeAny {
  const items = node.items;
  if (items === undefined || typeof items !== "object" || items === null) {
    throw new SchemaTranslationError(`${at}: array without "items" is not supported`);
  }
  let schema = z.array(jsonSchemaToZod(items as SchemaNode, defs, `${at}[]`));
  const minItems = node.minItems;
  if (minItems !== undefined) {
    if (typeof minItems !== "number") throw new SchemaTranslationError(`${at}: minItems must be a number`);
    schema = schema.min(minItems);
  }
  if (node.uniqueItems === true) {
    // Compared on a canonical projection so that two structurally identical
    // objects count as duplicates, which is what the JSON Schema keyword means.
    schema = schema.refine(
      (values) => new Set(values.map((value) => JSON.stringify(value))).size === values.length,
      { message: `${at}: items must be unique` },
    );
  } else if (node.uniqueItems !== undefined && node.uniqueItems !== false) {
    throw new SchemaTranslationError(`${at}: uniqueItems must be a boolean`);
  }
  return schema;
}

function objectSchema(node: SchemaNode, defs: ReadonlyMap<string, SchemaNode>, at: string): z.ZodTypeAny {
  const properties = node.properties;
  if (properties === undefined || typeof properties !== "object" || properties === null) {
    throw new SchemaTranslationError(`${at}: object without "properties" is not supported`);
  }

  const shape: Record<string, z.ZodTypeAny> = {};
  for (const [key, child] of Object.entries(properties as Record<string, SchemaNode>)) {
    shape[key] = jsonSchemaToZod(child, defs, `${at}.${key}`);
  }

  const required = node.required ?? [];
  if (!Array.isArray(required)) throw new SchemaTranslationError(`${at}: "required" must be an array`);

  // `additionalProperties: false` is the schema's own unknown-field rule. It is
  // checked explicitly below rather than by zod's `.strict()`, so the failure
  // message names the offending fields — an "unrecognised key" error that does
  // not say WHICH key is useless to whoever has to fix the document.
  const additional = node.additionalProperties;
  if (additional !== undefined && additional !== false) {
    if (typeof additional === "object") {
      throw new SchemaTranslationError(
        `${at}: "additionalProperties" as a schema is not supported; only false (refused) or absent (allowed)`,
      );
    }
    if (additional !== true) {
      throw new SchemaTranslationError(`${at}: additionalProperties must be a boolean`);
    }
  }

  const known = new Set(Object.keys(shape));
  // `strictObject` when the schema says `additionalProperties: false`, NOT
  // `object(...).superRefine(...)`: zod v4 STRIPS unknown keys before a refine
  // runs, so a refine that inspects `Object.keys(value)` never sees them. That
  // exact mistake let `future2:` through — it was found by parity-testing the
  // rewrite against the audit vectors, not by reading the code.
  const base = additional === false ? z.strictObject(shape) : z.object(shape);
  return base.superRefine((value, ctx) => {
    for (const key of required) {
      if (typeof key !== "string") continue;
      if (!(key in (value as Record<string, unknown>))) {
        ctx.addIssue({ code: "custom", message: `${at}: required property "${key}" is missing` });
      }
    }
    void known;
    void additional;
  });
}

/** Collects every `$id` in a schema document so `$ref` can resolve locally. */
export function collectDefinitions(root: SchemaNode): Map<string, SchemaNode> {
  const defs = new Map<string, SchemaNode>();
  const walk = (node: unknown): void => {
    if (node === null || typeof node !== "object" || Array.isArray(node)) return;
    const record = node as SchemaNode;
    if (typeof record.$id === "string") defs.set(record.$id, record);
    for (const value of Object.values(record)) walk(value);
  };
  walk(root);
  return defs;
}
