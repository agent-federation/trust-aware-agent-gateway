// Profile-owned projection of the generic model; duck-typed, no engine imports.
export function buildView(model) {
  const title = model.manifest.project.title ?? model.manifest.project.id;
  const text = (value) => (typeof value === "string" ? value : "");
  return {
    title,
    tasks: (model.byKind.get("task") ?? []).map((entity) => ({
      id: entity.id,
      title: text(entity.fields.title),
      inputKind: text(entity.fields.input_kind),
      outputKind: text(entity.fields.output_kind),
      invocationIds: entity.relations.invocations ?? [],
    })),
    invocations: (model.byKind.get("invocation") ?? []).map((entity) => ({
      id: entity.id,
      targetTask: entity.relations.target_task?.[0] ?? null,
      payloadKind: text(entity.fields.payload_kind),
    })),
  };
}
