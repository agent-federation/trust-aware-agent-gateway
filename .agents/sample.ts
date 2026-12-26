import { MemoryAdmissionStore } from "../src/admission.ts";
import { startDemoServer } from "../src/demoServer.ts";
const store = new MemoryAdmissionStore();
store.commit({
  record: { acceptance_id: "acceptance:v1", subject_version_id: "idv:agents.zae.life@1", accepting_domain: "domain:demo.gateway", context_scope: "probation", grounding_assessments: [], decision: "ACCEPTED", policy_rule_ref: "federation:admission:probation:v0.1", decided_by_principal: "gateway:admission-verifier", decided_at: 1797934939695 },
  projection: { acceptance_id: "acceptance:v1", identity_basis: "resolved", identity_publication_url: "https://agents.zae.life/.well-known/agent-federation/identity.json", identity_publication_digest: "urn:hash:sha256:" + "a".repeat(64), identity_resolved_at: 1797934939677 },
});
startDemoServer({ port: 8081, hostname: "127.0.0.1", cbRepoRoot: "/home/mint/projects/agent-federation/contract-builder", uiaRoot: "/home/mint/projects/agent-federation/uia" }, { admissionStore: store });
