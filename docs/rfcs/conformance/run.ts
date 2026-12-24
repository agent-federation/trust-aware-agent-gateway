// Standalone conformance runner for the gateway v1 RFC.
//
// It imports nothing from the gateway implementation (src/ or tests/): only
// node built-ins. It implements the normative definitions from
// docs/rfcs/trust-aware-agent-gateway-evolution.md and checks the vectors in
// vectors/ against their recorded expected values.
//
// Run: bun docs/rfcs/conformance/run.ts

import { createHash, createPublicKey, verify as verifySignature } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";

const ROOT = import.meta.dir;
const MANIFEST = JSON.parse(readFileSync(path.join(ROOT, "manifest.json"), "utf8")) as {
  version: string;
  vectors: string[];
};

// ---------------------------------------------------------------- primitives

function assertString(value: string): void {
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) throw new Error("unpaired-surrogate");
      index += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      throw new Error("unpaired-surrogate");
    }
  }
  if (value.normalize("NFC") !== value) throw new Error("not-nfc");
}

// RFC 8785 orders object member names by UTF-16 code units, not by locale
// collation. An explicit comparator keeps Array.prototype.sort deterministic
// and independent of the host locale.
function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function jcs(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) throw new Error("unsafe-integer");
    return String(value);
  }
  if (typeof value === "string") {
    assertString(value);
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(jcs).join(",")}]`;
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    return `{${Object.keys(record)
      .sort(compareCodeUnits)
      .map((key) => {
        assertString(key);
        return `${JSON.stringify(key)}:${jcs(record[key])}`;
      })
      .join(",")}}`;
  }
  throw new Error(`unsupported canonical value: ${typeof value}`);
}

function sha256(bytes: string | Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function ds(tag: string): Buffer {
  return Buffer.concat([Buffer.from(tag, "utf8"), Buffer.from([0])]);
}

function digest(tag: string, value: unknown): string {
  return `urn:hash:sha256:${sha256(Buffer.concat([ds(tag), Buffer.from(jcs(value), "utf8")]))}`;
}

function pae(payloadType: string, payload: string): Buffer {
  const type = Buffer.from(payloadType, "utf8");
  const body = Buffer.from(payload, "utf8");
  return Buffer.concat([
    Buffer.from("DSSEv1 "),
    Buffer.from(String(type.length)),
    Buffer.from(" "),
    type,
    Buffer.from(" "),
    Buffer.from(String(body.length)),
    Buffer.from(" "),
    body,
  ]);
}

// ------------------------------------------------- strict JSON pre-validation

/**
 * Validates the raw JSON text before JSON.parse: duplicate object keys are
 * rejected, and number tokens must be plain integers (no fraction, no
 * exponent) within the I-JSON safe range.
 */
function strictJson(text: string): void {
  let index = 0;
  const skipWhitespace = () => {
    while (index < text.length && " \t\n\r".includes(text[index] as string)) index += 1;
  };
  const parseString = (): string => {
    const start = index;
    index += 1;
    while (index < text.length && text[index] !== '"') {
      if (text[index] === "\\") index += 1;
      index += 1;
    }
    if (index >= text.length) throw new Error("unterminated-string");
    index += 1;
    return JSON.parse(text.slice(start, index)) as string;
  };
  const parseNumber = () => {
    const match = /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(text.slice(index));
    if (match === null) throw new Error("invalid-number");
    if (match[2] !== undefined || match[3] !== undefined) throw new Error("non-integer-number");
    const value = Number(match[0]);
    if (!Number.isSafeInteger(value)) throw new Error("unsafe-integer");
    index += match[0].length;
  };
  const parseValue = (): void => {
    skipWhitespace();
    const char = text[index];
    if (char === "{") {
      index += 1;
      skipWhitespace();
      const keys = new Set<string>();
      if (text[index] === "}") {
        index += 1;
        return;
      }
      for (;;) {
        skipWhitespace();
        if (text[index] !== '"') throw new Error("expected-object-key");
        const key = parseString();
        if (keys.has(key)) throw new Error("duplicate-key");
        keys.add(key);
        skipWhitespace();
        if (text[index] !== ":") throw new Error("expected-colon");
        index += 1;
        parseValue();
        skipWhitespace();
        if (text[index] === ",") {
          index += 1;
          continue;
        }
        if (text[index] === "}") {
          index += 1;
          return;
        }
        throw new Error("expected-object-separator");
      }
    }
    if (char === "[") {
      index += 1;
      skipWhitespace();
      if (text[index] === "]") {
        index += 1;
        return;
      }
      for (;;) {
        parseValue();
        skipWhitespace();
        if (text[index] === ",") {
          index += 1;
          continue;
        }
        if (text[index] === "]") {
          index += 1;
          return;
        }
        throw new Error("expected-array-separator");
      }
    }
    if (char === '"') {
      parseString();
      return;
    }
    for (const literal of ["true", "false", "null"]) {
      if (text.startsWith(literal, index)) {
        index += literal.length;
        return;
      }
    }
    parseNumber();
  };
  parseValue();
  skipWhitespace();
  if (index !== text.length) throw new Error("trailing-content");
}

// ------------------------------------------------------- structural validation

function validateEvidenceRef(ref: any): string[] {
  const errors: string[] = [];
  for (const field of ["evidence_type", "version", "source", "digest", "provenance"])
    if (ref[field] === undefined) errors.push(`missing:${field}`);
  if (typeof ref.digest === "string" && !/^urn:hash:sha256:[0-9a-f]{64}$/.test(ref.digest))
    errors.push("bad-digest");
  const provenance = ref.provenance ?? {};
  for (const role of ["source", "adapter"]) {
    const entry = provenance[role];
    if (entry === undefined) {
      errors.push(`missing:provenance.${role}`);
      continue;
    }
    if (typeof entry.verified !== "boolean") errors.push(`missing-verified:${role}`);
    if (entry.declared === undefined || typeof entry.declared !== "object" || Array.isArray(entry.declared))
      errors.push(`missing-declared:${role}`);
    if (!["declared", "verified_by_gateway", "verified_by_independent_verifier"].includes(entry.basis))
      errors.push(`bad-basis:${role}`);
    if (entry.verified === true && entry.basis === "declared")
      errors.push(`verified-requires-verified-basis:${role}`);
    if (entry.verified === false && entry.basis !== "declared")
      errors.push(`declared-requires-declared-basis:${role}`);
  }
  return errors.sort(compareCodeUnits);
}

const DECISION_RECORD_REQUIRED = [
  "schema", "decision_fingerprint", "evaluation_event_id", "request", "evidence",
  "inputs_manifest_digest", "trust_policy_digest", "temporal", "evaluator",
  "outcome", "rule_outcomes", "reasons", "limitations", "conflicts", "authorization",
];

const DECISION_NESTED: Record<string, string[]> = {
  request: ["task_ref", "target_ref", "invocation_digest", "policy_profile"],
  temporal: ["evaluation_time", "clock_basis", "per_item_claims_used", "freshness_policy_digest", "revocation_as_of"],
  evaluator: ["id", "version", "implementation_digest", "cb_revision", "uia_revision", "runtime_version"],
  authorization: ["is_authorization", "note"],
};

function validateDecisionRecord(record: any): string[] {
  const errors: string[] = [];
  for (const field of DECISION_RECORD_REQUIRED)
    if (record[field] === undefined) errors.push(`missing:${field}`);
  for (const [field, members] of Object.entries(DECISION_NESTED)) {
    if (record[field] === undefined) continue; // already reported as missing
    if (record[field] === null || typeof record[field] !== "object" || Array.isArray(record[field])) {
      errors.push(`bad-object:${field}`);
      continue;
    }
    for (const member of members) if (record[field][member] === undefined) errors.push(`missing:${field}.${member}`);
  }
  if (record.authorization?.is_authorization !== false) errors.push("authorization-must-be-false");
  if (!Array.isArray(record.evidence)) errors.push("bad-array:evidence");
  else for (const [index, item] of record.evidence.entries())
    for (const field of ["evidence_type", "digest", "source_revision"])
      if (item?.[field] === undefined) errors.push(`missing:evidence.${index}.${field}`);
  if (!Array.isArray(record.rule_outcomes)) errors.push("bad-array:rule_outcomes");
  else for (const [index, item] of record.rule_outcomes.entries())
    for (const field of ["rule", "status", "basis", "reason_code"])
      if (item?.[field] === undefined) errors.push(`missing:rule_outcomes.${index}.${field}`);
  for (const field of ["decision_fingerprint", "evaluation_event_id"])
    if (typeof record[field] === "string" && !/^urn:hash:sha256:[0-9a-f]{64}$/.test(record[field]))
      errors.push(`bad-id:${field}`);
  return errors.sort(compareCodeUnits);
}

function hasDependencyCycle(edges: [string, string][]): boolean {
  const graph = new Map<string, string[]>();
  for (const [from, to] of edges) graph.set(from, [...(graph.get(from) ?? []), to]);
  const visiting = new Set<string>();
  const done = new Set<string>();
  const visit = (node: string): boolean => {
    if (visiting.has(node)) return true;
    if (done.has(node)) return false;
    visiting.add(node);
    for (const next of graph.get(node) ?? []) if (visit(next)) return true;
    visiting.delete(node);
    done.add(node);
    return false;
  };
  for (const node of graph.keys()) if (visit(node)) return true;
  return false;
}

function witnessPredicate(c: any): { ok: boolean; reason?: string } {
  if (c.w_seq <= c.r_seq) return { ok: false, reason: "witness_order_invalid" };
  if (c.w_seq >= c.correction_seq) return { ok: false, reason: "witness_not_available_at_correction" };
  // Overlay as of s-1 is recomputed here, not supplied as a boolean.
  const covered = (c.prior_corrections ?? []).some((correction: any) =>
    correction.covered_record_ids.includes(c.w_record_id),
  );
  if (covered) return { ok: false, reason: "witness_not_trusted" };
  if (hasDependencyCycle(c.evidence_dependencies ?? [])) return { ok: false, reason: "circular_evidence" };
  if (!(c.w_time + c.w_uncertainty < c.r_time)) return { ok: false, reason: "contradiction_not_established" };
  return { ok: true };
}

// -------------------------------------------------------------- fingerprints

interface FingerprintInput {
  request: Record<string, unknown>;
  evidence_digests: string[];
  manifest_entries: { kind: string; id: string; digest: string }[];
  temporal: Record<string, unknown>;
  trust_policy_digest: string;
  policy_profile_digest: string;
  outcome: string;
  rule_outcomes: { rule: string; status: string; basis: string; reason_code: string }[];
  event: { event_time: string; evaluator_instance_id: string; nonce: string };
}

function fingerprintValues(input: FingerprintInput) {
  const request_digest = digest("tagw.request.v1", input.request);
  const manifest_entries = [...input.manifest_entries].sort((a, b) =>
    a.kind === b.kind ? (a.id < b.id ? -1 : a.id > b.id ? 1 : 0) : a.kind < b.kind ? -1 : 1,
  );
  const inputs_manifest_digest = digest("tagw.inputs-manifest.v1", manifest_entries);
  const temporal_inputs_digest = digest("tagw.temporal-inputs.v1", input.temporal);
  const rule_outcome_digests = [...input.rule_outcomes]
    .sort((a, b) => (a.rule < b.rule ? -1 : a.rule > b.rule ? 1 : 0))
    .map((rule) => digest("tagw.rule-outcome.v1", rule));
  const evidence_digests = [...input.evidence_digests].sort(compareCodeUnits);
  const decision_fingerprint = digest("tagw.decision-fingerprint.v1", {
    schema: "tagw.decision-fingerprint/1",
    request_digest,
    evidence_digests,
    inputs_manifest_digest,
    trust_policy_digest: input.trust_policy_digest,
    temporal_inputs_digest,
    policy_profile_digest: input.policy_profile_digest,
    outcome: input.outcome,
    rule_outcome_digests,
  });
  const evaluation_event_id = digest("tagw.evaluation-event.v1", {
    decision_fingerprint,
    event_time: input.event.event_time,
    evaluator_instance_id: input.event.evaluator_instance_id,
    nonce: input.event.nonce,
  });
  return {
    request_digest,
    inputs_manifest_digest,
    temporal_inputs_digest,
    rule_outcome_digests,
    decision_fingerprint,
    evaluation_event_id,
  };
}

// ----------------------------------------------------------------- temporal

interface TemporalCase {
  id: string;
  t_lo: number;
  t_hi: number;
  u_claim?: number;
  not_before?: number;
  not_after?: number;
  observed_at?: number;
  max_age?: number;
  revocation?: "effective_before" | "effective_after" | "unavailable" | "stale";
  expected: { verdict: "ALLOW" | "DENY" | "UNKNOWN"; outcome: string };
}

function temporalVerdict(c: TemporalCase): { verdict: "ALLOW" | "DENY" | "UNKNOWN"; outcome: string } {
  let verdict: "ALLOW" | "DENY" | "UNKNOWN" = "ALLOW";
  const raise = (next: "DENY" | "UNKNOWN") => {
    if (next === "DENY") verdict = "DENY";
    else if (verdict !== "DENY") verdict = "UNKNOWN";
  };
  const u = c.u_claim ?? 0;
  if (c.not_before !== undefined) {
    if (c.t_lo >= c.not_before + u) {
      // holds
    } else if (c.t_hi + u < c.not_before) raise("DENY");
    else raise("UNKNOWN");
  }
  if (c.not_after !== undefined) {
    if (c.t_hi + u < c.not_after) {
      // holds
    } else if (c.t_lo >= c.not_after) raise("DENY");
    else raise("UNKNOWN");
  }
  if (c.observed_at !== undefined && c.max_age !== undefined) {
    if (c.t_hi - (c.observed_at - u) <= c.max_age) {
      // holds
    } else if (c.t_lo - (c.observed_at + u) > c.max_age) raise("DENY");
    else raise("UNKNOWN");
  }
  if (c.revocation === "effective_before") raise("DENY");
  if (c.revocation === "unavailable" || c.revocation === "stale") raise("UNKNOWN");
  const outcome = verdict === "DENY" ? "rejected" : verdict === "UNKNOWN" ? "needs_review" : "continue";
  return { verdict, outcome };
}

// ------------------------------------------------------------------- policy

const REQUIRED = ["contract", "identity", "provenance"] as const;

function policyOutcome(checks: { check: string; status: string }[]): string {
  const first = new Map<string, string>();
  const duplicates: string[] = [];
  for (const check of checks) {
    if (!(REQUIRED as readonly string[]).includes(check.check)) continue;
    if (first.has(check.check)) duplicates.push(check.status);
    else first.set(check.check, check.status);
  }
  let violated = false;
  let unknown = false;
  for (const rule of REQUIRED) {
    const status = first.get(rule);
    if (status === undefined) unknown = true;
    else if (status === "failed") violated = true;
    else if (status !== "ok") unknown = true;
  }
  for (const status of duplicates) {
    if (status === "failed") violated = true;
    else if (status !== "ok") unknown = true;
  }
  return violated ? "rejected" : unknown ? "needs_review" : "accepted";
}

// ---------------------------------------------------------- profile validity

function validateProfile(profile: Record<string, any>): string[] {
  const errors: string[] = [];
  const expectedPrecedence = JSON.stringify(["rejected", "needs_review", "accepted"]);
  if (JSON.stringify(profile.decision?.precedence) !== expectedPrecedence) errors.push("precedence");
  if (profile.decision?.unknown !== "needs_review") errors.push("unknown");
  if (JSON.stringify(profile.decision?.outcomes) !== JSON.stringify(["accepted", "rejected", "needs_review"]))
    errors.push("outcomes");
  for (const [index, rule] of (profile.rules ?? []).entries()) {
    if (rule.requirement !== "required") continue;
    if (rule.on_failed !== "rejected") errors.push(`on_failed:${index}`);
    if (rule.on_missing !== "needs_review") errors.push(`on_missing:${index}`);
  }
  if (profile.conflict?.default !== "needs_review") errors.push("conflict");
  for (const [kind, policy] of Object.entries(profile.freshness?.per_evidence_type ?? {})) {
    for (const field of ["on_missing", "on_stale", "on_unavailable"]) {
      if ((policy as Record<string, unknown>)[field] !== "needs_review")
        errors.push(`freshness:${kind}:${field}`);
    }
  }
  return errors;
}

function applyMutation(target: Record<string, any>, mutation: string): Record<string, any> {
  const clone = JSON.parse(JSON.stringify(target)) as Record<string, any>;
  if (mutation === "none") return clone;
  const [rawPath, rawValue] = mutation.split("=");
  const segments = rawPath.split(".");
  let cursor: any = clone;
  for (const segment of segments.slice(0, -1)) cursor = cursor[segment];
  let value: unknown;
  try {
    value = JSON.parse(rawValue);
  } catch {
    value = rawValue;
  }
  cursor[segments[segments.length - 1]] = value;
  return clone;
}

// -------------------------------------------------------------------- runner

const failures: string[] = [];
let checks = 0;

function expect(label: string, actual: unknown, expected: unknown): void {
  checks += 1;
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    failures.push(`${label}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
  }
}

for (const relative of MANIFEST.vectors) {
  const text = readFileSync(path.join(ROOT, relative), "utf8");
  strictJson(text);
  const vector = JSON.parse(text) as any;
  switch (vector.kind) {
    case "fingerprint-vector": {
      const actual = fingerprintValues(vector.input);
      for (const [key, value] of Object.entries(vector.expected ?? {})) {
        expect(`${vector.id}.${key}`, (actual as any)[key], value);
      }
      break;
    }
    case "record-digest-vector": {
      const canonical = jcs(vector.body);
      expect(`${vector.id}.canonical`, canonical, vector.expected?.canonical);
      expect(
        `${vector.id}.digest`,
        `urn:hash:sha256:${sha256(Buffer.concat([ds(vector.tag), Buffer.from(canonical, "utf8")]))}`,
        vector.expected?.digest,
      );
      break;
    }
    case "temporal-cases": {
      for (const c of vector.cases as TemporalCase[]) {
        expect(`${vector.id}.${c.id}`, temporalVerdict(c), c.expected);
      }
      break;
    }
    case "policy-cases": {
      for (const c of vector.cases) {
        expect(`${vector.id}.${c.id}`, policyOutcome(c.checks), c.expected);
      }
      break;
    }
    case "profile-validity-cases": {
      for (const c of vector.cases) {
        const profile = applyMutation(vector.base, c.mutation);
        const errors = validateProfile(profile);
        expect(`${vector.id}.${c.id}`, { valid: errors.length === 0 }, c.expected);
      }
      break;
    }
    case "canonical-cases": {
      for (const c of vector.cases) {
        let actual: { canonical?: string; error?: string };
        try {
          actual = { canonical: jcs(c.rawValue !== undefined ? JSON.parse(c.rawValue) : c.value) };
        } catch (error) {
          actual = { error: error instanceof Error ? error.message : String(error) };
        }
        expect(`${vector.id}.${c.id}`, actual, c.expected);
      }
      break;
    }
    case "strict-json-cases": {
      for (const c of vector.cases) {
        let actual: { ok?: true; error?: string };
        try {
          strictJson(c.rawText);
          actual = { ok: true };
        } catch (error) {
          actual = { error: error instanceof Error ? error.message : String(error) };
        }
        expect(`${vector.id}.${c.id}`, actual, c.expected);
      }
      break;
    }
    case "pae-cases": {
      for (const c of vector.cases) {
        expect(`${vector.id}.${c.id}`, pae(c.payloadType, c.payload).toString("hex"), c.expectedHex);
      }
      break;
    }
    case "binding-attestation-cases": {
      for (const c of vector.cases) {
        const canonical = jcs(c.body);
        const computedDigest = digest("tagw.binding-attestation.v1", c.body);
        expect(`${vector.id}.${c.id}.expected_digest`, computedDigest, c.expected_digest);
        const authority = c.authority;
        const attestation = c.attestation_signature;
        const issuedAt = c.body.issued_at;
        const evaluationTime = c.evaluation_time;
        let actual: { status: string; reason?: string };
        if (c.claimed_digest !== computedDigest) {
          actual = { status: "unverifiable", reason: "digest-mismatch" };
        } else if (attestation.algorithm !== "Ed25519") {
          actual = { status: "unverifiable", reason: "algorithm-unsupported" };
        } else if (attestation.key_id !== authority.key_id) {
          actual = { status: "unverifiable", reason: "key-id-mismatch" };
        } else if (authority.algorithm !== attestation.algorithm) {
          actual = { status: "unverifiable", reason: "algorithm-mismatch" };
        } else if (
          attestation.signed_payload_type !== vector.payloadType ||
          !verifySignature(
            null,
            pae(vector.payloadType, canonical),
            createPublicKey({
              key: Buffer.from(authority.public_key, "base64"),
              format: "der",
              type: "spki",
            }),
            Buffer.from(attestation.signature, "base64"),
          )
        ) {
          actual = { status: "unverifiable", reason: "signature" };
        } else if (c.body.attester_id !== authority.attester_id || c.body.attester_domain !== authority.domain) {
          actual = { status: "unverifiable", reason: "attester-identity" };
        } else if (!authority.adapter_ids.includes(c.body.subject_id)) {
          actual = { status: "unverifiable", reason: "adapter-not-authorized" };
        } else if (!authority.adapter_revisions.includes(c.body.subject_revision)) {
          actual = { status: "unverifiable", reason: "adapter-revision-not-authorized" };
        } else if (!authority.authorized_evidence_types.includes(c.body.evidence_type)) {
          actual = { status: "unverifiable", reason: "evidence-type-not-authorized" };
        } else if (!(authority.not_before <= issuedAt && issuedAt < authority.not_after)) {
          actual = { status: "unverifiable", reason: "key-invalid-at-issuance" };
        } else if (authority.revoked_at !== undefined && authority.revoked_at <= evaluationTime) {
          actual = { status: "unverifiable", reason: "key-revoked" };
        } else {
          actual = { status: "verified" };
        }
        expect(`${vector.id}.${c.id}`, actual, c.expected);
      }
      break;
    }
    case "evidence-ref-cases": {
      for (const c of vector.cases)
        expect(`${vector.id}.${c.id}`, { errors: validateEvidenceRef(c.ref) }, c.expected);
      break;
    }
    case "decision-record-cases": {
      for (const c of vector.cases) {
        const canonical = jcs(c.record);
        expect(`${vector.id}.${c.id}.canonical_sha256`, `sha256:${sha256(canonical)}`, c.expected.canonical_sha256);
        expect(`${vector.id}.${c.id}.validation`, { errors: validateDecisionRecord(c.record) }, c.expected.validation);
      }
      break;
    }
    case "correction-witness-cases": {
      for (const c of vector.cases) expect(`${vector.id}.${c.id}`, witnessPredicate(c), c.expected);
      break;
    }
    case "snapshot-auth-cases": {
      for (const c of vector.cases) {
        const canonical = jcs(c.body);
        const computedDigest = digest("tagw.trust-config-snapshot.v1", c.body);
        expect(`${vector.id}.${c.id}.expected_digest`, computedDigest, c.expected_digest);
        let actual: string;
        let signatureValid = false;
        try {
          signatureValid = verifySignature(
            null,
            pae(c.attestation.signed_payload_type, canonical),
            createPublicKey({ key: Buffer.from(c.authority.public_key, "base64"), format: "der", type: "spki" }),
            Buffer.from(c.attestation.signature, "base64"),
          );
        } catch {
          signatureValid = false;
        }
        if (c.attestation.key_id !== c.authority.key_id) actual = "key-id-mismatch";
        else if (c.attestation.algorithm !== c.authority.algorithm || c.authority.algorithm !== "Ed25519") actual = "algorithm-mismatch";
        else if (!signatureValid) actual = "invalid_signature";
        else if (!c.authority.scopes.includes("trust-config")) actual = "unauthorized";
        else if (!(c.authority.not_before <= c.body.issued_at && c.body.issued_at < c.authority.not_after)) actual = "key-invalid";
        else if (c.authority.revoked_at !== undefined && c.authority.revoked_at <= c.evaluation_time) actual = "revoked";
        else {
          const chain = c.chain_records as { digest: string; previous_snapshot_digest: string | null; effective_from: string; effective_until: string }[];
          const byDigest = new Map(chain.map((record) => [record.digest, record]));
          const onChain = new Set<string>();
          let cursor: string | null = c.anchored_head;
          while (cursor !== null && !onChain.has(cursor)) {
            onChain.add(cursor);
            cursor = byDigest.get(cursor)?.previous_snapshot_digest ?? null;
          }
          const current = byDigest.get(computedDigest);
          const overlapping = current === undefined ? [] : chain.filter((record) =>
            onChain.has(record.digest) && record.digest !== computedDigest &&
            record.effective_from < current.effective_until && current.effective_from < record.effective_until);
          if (current === undefined || !onChain.has(computedDigest)) actual = "rollback";
          else if (overlapping.length > 0) actual = "equivocation";
          else if (!(c.body.effective_from <= c.target_time && c.target_time < c.body.effective_until)) actual = "not-effective";
          else actual = "authenticated";
        }
        expect(`${vector.id}.${c.id}`, actual, c.expected);
      }
      break;
    }
    default:
      failures.push(`${vector.id}: unknown kind ${String(vector.kind)}`);
  }
}

if (failures.length > 0) {
  console.error(`FAIL ${MANIFEST.version}: ${failures.length} of ${checks} checks failed`);
  for (const failure of failures) console.error(`  - ${failure}`);
  process.exitCode = 1;
} else {
  console.log(`PASS ${MANIFEST.version}: ${checks} checks across ${MANIFEST.vectors.length} vectors`);
}
