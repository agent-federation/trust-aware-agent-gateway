// Plain-object renderer fixture: no imports from the Contract Builder engine.
import { fileURLToPath } from "node:url";

const PLACEHOLDER = /\{\{([a-z_]+)\}\}/g;

export const renderer = {
  id: "demo-markdown",
  version: "0.1.0",
  closure: {
    root: fileURLToPath(new URL(".", import.meta.url)),
    files: ["renderer.ts", "templates/demo.md.j2"],
    dependencies: {},
  },
  async render(model, options) {
    const template = options.templates.files[options.templates.entry];
    if (template === undefined) {
      throw new Error(`Template "${options.templates.entry}" is not loaded`);
    }
    const list = (entities, renderLine) =>
      entities.length === 0 ? "_None._" : entities.map(renderLine).join("\n");
    const text = (value) => (typeof value === "string" ? value : "");
    const values = {
      title: model.manifest.project.title ?? model.manifest.project.id,
      tasks: list(model.byKind.get("task") ?? [], (entity) =>
        `- ${entity.id} (${text(entity.fields.input_kind)} -> ${text(entity.fields.output_kind)}): ${text(entity.fields.title)}`,
      ),
      invocations: list(model.byKind.get("invocation") ?? [], (entity) => {
        const task = entity.relations.target_task?.[0] ?? "none";
        return `- ${entity.id} -> ${task} (payload: ${text(entity.fields.payload_kind)})`;
      }),
    };
    const outputText = template.replace(PLACEHOLDER, (_match, key) => values[key] ?? "");
    const output = model.manifest.render[0]?.outputs[options.mode] ?? "";
    return [{ path: output, content: outputText }];
  },
};
