// Profile-owned projection of the generic model; duck-typed, no engine imports.
//
// The Validator compares this view against the enforced policy, so it exposes
// the declared fields EXACTLY as written — nothing derived, nothing defaulted
// into agreement. A view that pre-computed "does this match?" would let the
// declaration agree with itself.
export function buildView(model) {
  const policies = (model.byKind.get("policy") ?? []).map((entity) => {
    const fields = entity.fields ?? {};
    return {
      profile: typeof fields.profile === "string" ? fields.profile : null,
      revision: typeof fields.revision === "string" ? fields.revision : null,
      required_rules: Array.isArray(fields.required_rules) ? fields.required_rules.map(String) : [],
      status_vocabulary: Array.isArray(fields.status_vocabulary)
        ? fields.status_vocabulary.map(String)
        : [],
      dominance: fields.dominance ?? {},
      optional_evidence: Array.isArray(fields.optional_evidence)
        ? fields.optional_evidence.map(String)
        : [],
      ceiling: fields.ceiling ?? {},
    };
  });
  return { policies };
}
