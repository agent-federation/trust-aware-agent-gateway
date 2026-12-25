// Agent card tests (Issue #16 acceptance).
//
// The card follows the A2A agent-card convention as published by Wellknown
// (.well-known/agent-card.json, revalidated 2026-12-12 against their live
// reference card). Descriptions must preserve the frozen boundary wording.

import { describe, expect, test } from "bun:test";

interface AgentCard {
  readonly name: string;
  readonly description: string;
  readonly url: string;
  readonly version: string;
  readonly protocolVersion: string;
  readonly documentationUrl: string;
  readonly provider: { readonly organization: string; readonly url: string };
  readonly capabilities: {
    readonly streaming: boolean;
    readonly pushNotifications: boolean;
    readonly stateTransitionHistory: boolean;
  };
  readonly defaultInputModes: readonly string[];
  readonly defaultOutputModes: readonly string[];
  readonly registration: {
    readonly challenge: string;
    readonly challengeMethod: string;
    readonly register: string;
    readonly registerMethod: string;
    readonly contract: string;
    readonly participantProfile: string;
    readonly identityPublication: string;
    readonly description: string;
  };
  readonly skills: readonly {
    readonly id: string;
    readonly name: string;
    readonly description: string;
    readonly tags: readonly string[];
  }[];
}

const card = JSON.parse(await Bun.file(".well-known/agent-card.json").text()) as AgentCard;

describe("agent-card.json", () => {
  test("has the convention-required top-level fields", () => {
    expect(card.name).toBe("Trust-aware Agent Gateway");
    expect(card.version).toBe("0.1.0");
    expect(card.protocolVersion).toBe("0.3.0");
    // Issue #20: `url` is the hosted demo a judge can press; the repository
    // link stays in documentationUrl and provider.
    expect(card.url).toMatch(/^https:\/\/[a-z0-9.-]+\.[a-z]{2,}\/?$/);
    expect(card.url).not.toContain("github.com");
    expect(card.documentationUrl).toContain("README.md");
    expect(card.provider.organization).toBe("agent-federation");
    expect(card.defaultInputModes).toEqual(["application/json"]);
    expect(card.defaultOutputModes).toEqual(["application/json"]);
  });

  test("describes exactly the two implemented skills", () => {
    expect(card.skills.map((skill) => skill.id)).toEqual(["evaluate_delegation", "discover_agents"]);
  });

  test("names the admission endpoints and contract so a card-only reader can reach the challenge call", () => {
    expect(card.registration.challengeMethod).toBe("GET");
    expect(card.registration.registerMethod).toBe("POST");
    expect(card.registration.challenge).toMatch(/\/federation\/challenge$/);
    expect(card.registration.register).toMatch(/\/federation\/register$/);
    // The card's public origin is the one its registration calls live on.
    expect(new URL(card.registration.challenge).origin).toBe(card.url);
    expect(new URL(card.registration.register).origin).toBe(card.url);
    expect(card.registration.contract).toContain("docs/FEDERATION-ADMISSION.md");
    expect(card.registration.participantProfile).toContain("/.well-known/agent-federation/profile.json");
    expect(card.registration.identityPublication).toContain("/.well-known/agent-federation/identity.json");
    expect(card.registration.description).toContain("no operator token");
    expect(card.registration.description).toContain("probation");
    expect(card.registration.description).toContain("no authority");
  });

  test("descriptions preserve the frozen boundary wording", () => {
    const evaluate = card.skills.find((skill) => skill.id === "evaluate_delegation");
    expect(evaluate?.description).toContain("No authority is issued");
    expect(evaluate?.description).toContain("needs_review is a meaningful outcome");
    expect(evaluate?.description).toContain("never substitute for identity or provenance");
    const discover = card.skills.find((skill) => skill.id === "discover_agents");
    expect(discover?.description).toContain("ranking is not trust");
    expect(discover?.description).toContain("never selects targets");
    expect(card.description).toContain("no target agent is invoked");
    expect(card.description).toContain("missing evidence is never treated as positive evidence");
  });

  test("no runtime-behavior or trust-score claims anywhere in the card", () => {
    const text = JSON.stringify(card).toLowerCase();
    expect(text).not.toContain("trust score");
    expect(text).not.toContain("guaranteed behavior");
    expect(text).not.toContain("proves honesty");
    expect(text).not.toContain("authorized agent");
  });

  test("capabilities are honest: no streaming, no push, no history", () => {
    expect(card.capabilities).toEqual({
      streaming: false,
      pushNotifications: false,
      stateTransitionHistory: false,
    });
  });
});
