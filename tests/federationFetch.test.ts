// Safe profile fetch tests (Issue #87).
//
// Covers the failure matrix required by the Slice 1 authorization: non-home_domain
// URL, non-HTTPS, redirect, private/link-local range, metadata address,
// oversized body, slow response and DNS failure — each with its own reason code.
// No test touches the network: resolution and transport are injected.

import { describe, expect, test } from "bun:test";
import {
  type AddressClass,
  classifyIpAddress,
  createPinnedLookup,
  deriveProfileUrl,
  fetchParticipantProfile,
  isProfileHashRef,
  type PinnedRequest,
  type PinnedRequestParams,
  PROFILE_HASH_PREFIX,
  PROFILE_MAX_BYTES,
  PROFILE_PATH,
  profileBytesOf,
  profileHashMatches,
  profileHashOf,
  validateProfileUrl,
} from "../src/federationFetch.js";

const PUBLIC_V4 = { address: "93.184.216.34", family: 4 };
const PUBLIC_V6 = { address: "2606:4700:4700::1111", family: 6 };

function resolverFor(addresses: readonly { address: string; family?: number }[]) {
  return async (): Promise<readonly { address: string; family?: number }[]> => addresses;
}

function requestFor(
  body: Uint8Array,
  status = 200,
): {
  request: PinnedRequest;
  calls: PinnedRequestParams[];
} {
  const calls: PinnedRequestParams[] = [];
  const request: PinnedRequest = async (params) => {
    calls.push(params);
    return { ok: true, status, body };
  };
  return { request, calls };
}

describe("profile URL derivation and validation", () => {
  test("derives the one fixed HTTPS path from home_domain", () => {
    const derived = deriveProfileUrl("Participant.Example");
    expect(derived.ok).toBe(true);
    if (!derived.ok) return;
    expect(derived.hostname).toBe("participant.example");
    expect(derived.url.href).toBe(`https://participant.example${PROFILE_PATH}`);
  });

  test("rejects malformed or non-hostname home_domains before any I/O", () => {
    for (const candidate of [
      "",
      " ",
      "https://participant.example",
      "participant.example/path",
      "user@participant.example",
      "participant.example:443",
      "participant..example",
      "-bad.example",
      "bad-.example",
    ]) {
      const derived = deriveProfileUrl(candidate);
      expect(derived.ok, candidate).toBe(false);
      if (!derived.ok) expect(derived.reason).toBe("profile_url_not_home_domain");
    }
  });

  test("validateProfileUrl rejects non-home_domain URLs with a distinct code", () => {
    expect(
      validateProfileUrl(`https://participant.example${PROFILE_PATH}`, "participant.example"),
    ).toBeNull();
    expect(validateProfileUrl(`http://participant.example${PROFILE_PATH}`, "participant.example")).toEqual({
      ok: false,
      reason: "profile_scheme_not_https",
    });
    for (const url of [
      `https://evil.example${PROFILE_PATH}`,
      `https://participant.example/other`,
      `https://participant.example${PROFILE_PATH}?x=1`,
      `https://participant.example${PROFILE_PATH}#frag`,
      `https://user:pass@participant.example${PROFILE_PATH}`,
      "https://participant.example:8443/.well-known/agent-federation/profile.json",
      "not a url",
    ]) {
      expect(validateProfileUrl(url, "participant.example"), url).toEqual({
        ok: false,
        reason: "profile_url_not_home_domain",
      });
    }
  });
});

describe("address classification", () => {
  test("classifies public, private/link-local/reserved and metadata addresses", () => {
    const cases: readonly [string, AddressClass][] = [
      ["8.8.8.8", "public"],
      ["93.184.216.34", "public"],
      ["1.1.1.1", "public"],
      ["2606:4700:4700::1111", "public"],
      ["2a00:1450:4001:80b::200e", "public"],

      ["0.0.0.0", "private"],
      ["10.0.0.1", "private"],
      ["100.64.0.1", "private"],
      ["127.0.0.1", "private"],
      ["169.254.1.1", "private"],
      ["172.16.0.1", "private"],
      ["192.0.0.1", "private"],
      ["192.0.2.1", "private"],
      ["192.168.1.1", "private"],
      ["198.18.0.1", "private"],
      ["198.51.100.1", "private"],
      ["203.0.113.1", "private"],
      ["224.0.0.1", "private"],
      ["240.0.0.1", "private"],
      ["255.255.255.255", "private"],
      ["::", "private"],
      ["::1", "private"],
      ["fc00::1", "private"],
      ["fd12::1", "private"],
      ["fe80::1", "private"],
      ["ff02::1", "private"],
      ["100::1", "private"],
      ["2001:db8::1", "private"],
      ["2002::1", "private"],
      ["64:ff9b::1", "private"],
      ["::ffff:10.0.0.1", "private"],
      ["::ffff:127.0.0.1", "private"],
      ["fe80::1%eth0", "private"],

      ["169.254.169.254", "metadata"],
      ["169.254.170.2", "metadata"],
      ["100.100.100.200", "metadata"],
      ["::ffff:169.254.169.254", "metadata"],
      ["fd00:ec2::254", "metadata"],

      ["not-an-ip", "invalid"],
      ["999.1.1.1", "invalid"],
      ["1.2.3", "invalid"],
      ["", "invalid"],
    ];
    for (const [address, expected] of cases) {
      expect(classifyIpAddress(address), address).toBe(expected);
    }
  });
});

describe("pinned lookup callback", () => {
  test("supports both the all:true and single-address callback shapes", () => {
    const lookup = createPinnedLookup("93.184.216.34", 4);
    let allArgs: unknown[] = [];
    lookup("participant.example", { all: true }, (...args: unknown[]) => {
      allArgs = args;
    });
    expect(allArgs).toEqual([null, [{ address: "93.184.216.34", family: 4 }]]);

    let singleArgs: unknown[] = [];
    lookup("participant.example", {}, (...args: unknown[]) => {
      singleArgs = args;
    });
    expect(singleArgs).toEqual([null, "93.184.216.34", 4]);
  });
});

describe("profile content hash references", () => {
  test("hash reference is sha256 over the exact fetched bytes", () => {
    const empty = profileBytesOf("");
    expect(profileHashOf(empty)).toBe(
      `${PROFILE_HASH_PREFIX}` + "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    );
    expect(isProfileHashRef(profileHashOf(empty))).toBe(true);
    expect(profileHashMatches(empty, profileHashOf(empty))).toBe(true);
    expect(profileHashMatches(profileBytesOf("{}"), profileHashOf(empty))).toBe(false);
  });

  test("malformed references are not accepted as opaque hashes", () => {
    const good = profileHashOf(profileBytesOf("{}"));
    expect(isProfileHashRef(good.replace("sha256:", "sha256:") /* unchanged */)).toBe(true);
    for (const bad of [
      good.toUpperCase(),
      good.replace("sha256:", "sha512:"),
      good.slice(0, -1),
      `${good}0`,
      `${good}extra`,
      "mcp",
      42,
      null,
    ]) {
      expect(isProfileHashRef(bad), String(bad)).toBe(false);
    }
  });
});

describe("fetchParticipantProfile safety matrix", () => {
  test("success resolves then pins a public address and preserves fixed URL", async () => {
    const bytes = profileBytesOf('{"profile_version":"0.1.0"}');
    const { request, calls } = requestFor(bytes);
    const result = await fetchParticipantProfile("participant.example", {
      resolve: resolverFor([PUBLIC_V4]),
      request,
    });
    expect(result).toEqual({
      ok: true,
      url: `https://participant.example${PROFILE_PATH}`,
      bytes,
    });
    expect(calls).toHaveLength(1);
    expect(calls[0]?.address).toBe(PUBLIC_V4.address);
    expect(calls[0]?.family).toBe(4);
    expect(calls[0]?.url.href).toBe(`https://participant.example${PROFILE_PATH}`);
    expect(calls[0]?.maxBytes).toBe(PROFILE_MAX_BYTES);
    expect((calls[0]?.timeoutMs ?? 0) > 0).toBe(true);
  });

  test("rejects private/link-local resolved ranges without connecting", async () => {
    for (const address of ["10.0.0.5", "127.0.0.1", "169.254.1.1", "::1", "fe80::1", "fc00::1"]) {
      const { request, calls } = requestFor(new Uint8Array());
      const result = await fetchParticipantProfile("participant.example", {
        resolve: resolverFor([{ address, family: address.includes(":") ? 6 : 4 }]),
        request,
      });
      expect(result, address).toEqual({ ok: false, reason: "profile_private_address" });
      expect(calls).toHaveLength(0);
    }
  });

  test("rejects a public/private address mix (no picking a favourable answer)", async () => {
    const { request, calls } = requestFor(new Uint8Array());
    const result = await fetchParticipantProfile("participant.example", {
      resolve: resolverFor([PUBLIC_V4, { address: "127.0.0.1", family: 4 }]),
      request,
    });
    expect(result).toEqual({ ok: false, reason: "profile_private_address" });
    expect(calls).toHaveLength(0);
  });

  test("rejects metadata addresses and metadata hostnames with a distinct code", async () => {
    const { request, calls } = requestFor(new Uint8Array());
    const result = await fetchParticipantProfile("participant.example", {
      resolve: resolverFor([{ address: "169.254.169.254", family: 4 }]),
      request,
    });
    expect(result).toEqual({ ok: false, reason: "profile_metadata_address" });
    expect(calls).toHaveLength(0);

    let resolved = false;
    const metadataHost = await fetchParticipantProfile("metadata.google.internal", {
      resolve: async () => {
        resolved = true;
        return [PUBLIC_V4];
      },
      request,
    });
    expect(metadataHost).toEqual({ ok: false, reason: "profile_metadata_address" });
    expect(resolved).toBe(false);

    const localhost = await fetchParticipantProfile("localhost", {
      resolve: async () => {
        resolved = true;
        return [PUBLIC_V4];
      },
      request,
    });
    expect(localhost).toEqual({ ok: false, reason: "profile_private_address" });
    expect(resolved).toBe(false);
  });

  test("rejects redirects without following them", async () => {
    const { request, calls } = requestFor(new Uint8Array(), 302);
    const result = await fetchParticipantProfile("participant.example", {
      resolve: resolverFor([PUBLIC_V4]),
      request,
    });
    expect(result).toEqual({ ok: false, reason: "profile_redirect" });
    expect(calls).toHaveLength(1);

    const transportRedirect = await fetchParticipantProfile("participant.example", {
      resolve: resolverFor([PUBLIC_V4]),
      request: async () => ({ ok: false, reason: "profile_redirect" }),
    });
    expect(transportRedirect).toEqual({ ok: false, reason: "profile_redirect" });
  });

  test("rejects oversized bodies at the configured cap", async () => {
    const { request } = requestFor(profileBytesOf("12345"));
    const result = await fetchParticipantProfile("participant.example", {
      resolve: resolverFor([PUBLIC_V4]),
      request,
      maxBytes: 4,
    });
    expect(result).toEqual({ ok: false, reason: "profile_body_too_large" });

    const exact = await fetchParticipantProfile("participant.example", {
      resolve: resolverFor([PUBLIC_V4]),
      request: requestFor(profileBytesOf("1234")).request,
      maxBytes: 4,
    });
    expect(exact.ok).toBe(true);
  });

  test("rejects slow responses and slow DNS resolution within the time budget", async () => {
    const slowRequest = await fetchParticipantProfile("participant.example", {
      resolve: resolverFor([PUBLIC_V6]),
      request: () => new Promise(() => undefined),
      timeoutMs: 20,
    });
    expect(slowRequest).toEqual({ ok: false, reason: "profile_timeout" });

    const slowResolve = await fetchParticipantProfile("participant.example", {
      resolve: () => new Promise(() => undefined),
      request: async () => ({ ok: true, status: 200, body: new Uint8Array() }),
      timeoutMs: 20,
    });
    expect(slowResolve).toEqual({ ok: false, reason: "profile_timeout" });
  });

  test("DNS failures and non-200 responses are fetch failures, not successes", async () => {
    const dnsError = await fetchParticipantProfile("participant.example", {
      resolve: async () => {
        throw new Error("ENOTFOUND internal detail");
      },
      request: requestFor(new Uint8Array()).request,
    });
    expect(dnsError).toEqual({ ok: false, reason: "profile_fetch_failed" });

    const noAddresses = await fetchParticipantProfile("participant.example", {
      resolve: resolverFor([]),
      request: requestFor(new Uint8Array()).request,
    });
    expect(noAddresses).toEqual({ ok: false, reason: "profile_fetch_failed" });

    const notFound = await fetchParticipantProfile("participant.example", {
      resolve: resolverFor([PUBLIC_V4]),
      request: requestFor(profileBytesOf("missing"), 404).request,
    });
    expect(notFound).toEqual({ ok: false, reason: "profile_fetch_failed" });
  });

  test("a non-home_domain URL is refused before any resolution", async () => {
    let asked = false;
    const result = await fetchParticipantProfile(`https://evil.example${PROFILE_PATH}`, {
      resolve: async () => {
        asked = true;
        return [PUBLIC_V4];
      },
    });
    expect(result).toEqual({ ok: false, reason: "profile_url_not_home_domain" });
    expect(asked).toBe(false);
  });
});
