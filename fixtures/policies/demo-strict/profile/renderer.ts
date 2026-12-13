// Plain-object renderer for the declared policy; no imports from the CB engine.
//
// Renders what the gateway SAYS its policy is, for a human reviewer. The
// gateway never reads this file: it enforces src/policy.ts, and the validator is
// what keeps the two honest.
import { fileURLToPath } from "node:url";

export const renderer = {
  id: "demo-strict-policy",
  version: "0.1.0",
  closure: {
    root: fileURLToPath(new URL(".", import.meta.url)),
    files: ["renderer.ts"],
    dependencies: {},
  },
  async render(model, options) {
    const entity = (model.byKind.get("policy") ?? [])[0];
    if (entity === undefined) {
      throw new Error("The policy project declares no policy entity");
    }
    const fields = entity.fields ?? {};
    const list = (values) => (values.length === 0 ? "_None._" : values.map((v) => `- \`${v}\``).join("\n"));
    const dominance = fields.dominance ?? {};
    const output = model.manifest.render[0]?.outputs[options.mode] ?? "";
    const content = [
      `# Declared policy: ${fields.profile} ${fields.revision}`,
      "",
      "Generated from `policy.yml`. This text is for review — the gateway enforces",
      "`src/policy.ts`, and the validator fails the build if the two disagree.",
      "",
      "## Required rules",
      "",
      list(fields.required_rules ?? []),
      "",
      "## Status vocabulary",
      "",
      list(fields.status_vocabulary ?? []),
      "",
      "## Dominance",
      "",
      `- violated: \`${dominance.violated}\` (dominates everything)`,
      `- satisfied: \`${dominance.satisfied}\``,
      "- unestablishable:",
      ...(dominance.unestablishable ?? []).map((status) => `  - \`${status}\``),
      "",
      "## Optional evidence (never affects the decision)",
      "",
      list(fields.optional_evidence ?? []),
      "",
      "## Ceiling",
      "",
      `- allowed: ${String(fields.ceiling?.allowed)}`,
      `- may raise a verdict: ${String(fields.ceiling?.may_raise)}`,
      `- may reject: ${String(fields.ceiling?.may_reject)}`,
      "",
    ].join("\n");
    // M1 accepts exactly one artifact: `{ path, content }`.
    return [{ path: output, content }];
  },
};
