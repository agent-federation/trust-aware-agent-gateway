// Safe profile fetch tests (Issue #87).
//
// Covers the failure matrix required by the Slice 1 authorization: non-home_domain
// URL, non-HTTPS, redirect, private/link-local range, metadata address,
// oversized body, slow response and DNS failure — each with its own reason code.
// No test reaches the public network: resolution/transport are injected, and the
// real-transport integration test uses only a loopback TLS server.

import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer as createHttpsServer } from "node:https";
import { tmpdir } from "node:os";
import path from "node:path";
import {
  type AddressClass,
  classifyIpAddress,
  createPinnedLookup,
  deriveIdentityPublicationUrl,
  deriveProfileUrl,
  fetchIdentityPublication,
  fetchParticipantProfile,
  IDENTITY_PUBLICATION_MAX_BYTES,
  IDENTITY_PUBLICATION_PATH,
  type PinnedRequest,
  type PinnedRequestParams,
  PROFILE_MAX_BYTES,
  PROFILE_PATH,
  requestPinnedProfile,
  validateProfileUrl,
} from "../src/federationFetch.js";
import { profileBytesOf } from "../src/participantProfile.js";

const PUBLIC_V4 = { address: "93.184.216.34", family: 4 };
const PUBLIC_V6 = { address: "2606:4700:4700::1111", family: 6 };

function resolverFor(addresses: readonly { address: string; family?: number }[]) {
  return async (): Promise<readonly { address: string; family?: number }[]> => addresses;
}

function requestFor(
  body: Uint8Array,
  status = 200,
  contentType: string | null = "application/json",
): {
  request: PinnedRequest;
  calls: PinnedRequestParams[];
} {
  const calls: PinnedRequestParams[] = [];
  const request: PinnedRequest = async (params) => {
    calls.push(params);
    return {
      ok: true,
      status,
      body,
      ...(contentType === null ? {} : { contentType }),
    };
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
      "localhost",
      "127.0.0.1",
      "8.8.8.8",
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
      ["2001:4860:4860::8888", "public"],
      ["64:ff9b::808:808", "public"],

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
      ["::ffff:8.8.8.8", "private"],
      ["fe80::1%eth0", "private"],

      // IANA IPv6 Special-Purpose / unclassified fail-closed ranges.
      ["fec0::1", "private"], // deprecated site-local fec0::/10
      ["64:ff9b:1::1", "private"], // local-use NAT64 64:ff9b:1::/48
      ["64:ff9b:1::a00:1", "private"], // local-use NAT64 embedding private IPv4
      ["64:ff9b::a00:1", "private"], // well-known NAT64 embedding 10.0.0.1
      ["64:ff9b::c0a8:101", "private"], // well-known NAT64 embedding 192.168.1.1
      ["2001:2::1", "private"], // benchmarking 2001:2::/48
      ["2001:10::1", "private"], // deprecated ORCHID 2001:10::/28
      ["2001:20::1", "private"], // ORCHIDv2 2001:20::/28
      ["2001:30::1", "private"], // DETs 2001:30::/28
      ["2001::1", "private"], // Teredo 2001::/32
      ["2001:db8::1", "private"], // documentation
      ["2002:0a00:0001::1", "private"], // 6to4 embedding 10.0.0.1
      ["3fff::1", "private"], // documentation 3fff::/20
      ["5f00::1", "private"], // SRv6 SIDs 5f00::/16
      ["2620:4f:8000::1", "private"], // AS112 direct delegation
      ["ff00::1", "private"], // multicast (outside global unicast)
      ["::8.8.8.8", "private"], // IPv4-compatible, unclassified special space
      ["100:0:0:1::1", "private"], // dummy IPv6 prefix

      ["169.254.169.254", "metadata"],
      ["169.254.170.2", "metadata"],
      ["100.100.100.200", "metadata"],
      ["::ffff:169.254.169.254", "metadata"],
      ["64:ff9b::a9fe:a9fe", "metadata"], // NAT64 embedding 169.254.169.254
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

    const localhost = await fetchParticipantProfile("agent.localhost", {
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
      request: async () => ({
        ok: true,
        status: 200,
        body: new Uint8Array(),
        contentType: "application/json",
      }),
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

  test("enforces application/json content type and the 16,384-byte profile limit", async () => {
    const wrongType = await fetchParticipantProfile("participant.example", {
      resolve: resolverFor([PUBLIC_V4]),
      request: requestFor(profileBytesOf("{}"), 200, "text/plain").request,
    });
    expect(wrongType).toEqual({ ok: false, reason: "profile_content_type_invalid" });

    const missingType = await fetchParticipantProfile("participant.example", {
      resolve: resolverFor([PUBLIC_V4]),
      request: requestFor(profileBytesOf("{}"), 200, null).request,
    });
    expect(missingType).toEqual({ ok: false, reason: "profile_content_type_invalid" });

    // Content-Type parameters are allowed; the media type must be JSON.
    const withCharset = await fetchParticipantProfile("participant.example", {
      resolve: resolverFor([PUBLIC_V4]),
      request: requestFor(profileBytesOf("{}"), 200, "application/json; charset=utf-8").request,
    });
    expect(withCharset.ok).toBe(true);
    expect(PROFILE_MAX_BYTES).toBe(16_384);
  });

  test("real local TLS transport pins the IP and verifies the original hostname", async () => {
    const openssl = spawnSync("openssl", ["version"], { encoding: "utf8" });
    expect(openssl.status).toBe(0);
    const dir = mkdtempSync(path.join(tmpdir(), "tagw-tls-fetch-"));
    try {
      const keyPath = path.join(dir, "key.pem");
      const certPath = path.join(dir, "cert.pem");
      const generated = spawnSync(
        "openssl",
        [
          "req",
          "-x509",
          "-newkey",
          "rsa:2048",
          "-nodes",
          "-keyout",
          keyPath,
          "-out",
          certPath,
          "-days",
          "1",
          "-subj",
          "/CN=participant.test",
          "-addext",
          "subjectAltName=DNS:participant.test",
        ],
        { encoding: "utf8" },
      );
      expect(generated.status, generated.stderr).toBe(0);
      const key = readFileSync(keyPath, "utf8");
      const cert = readFileSync(certPath, "utf8");
      const seen: { host: string | undefined; url: string | undefined }[] = [];
      const server = createHttpsServer({ key, cert }, (request, response) => {
        seen.push({ host: request.headers.host, url: request.url });
        response.writeHead(200, { "content-type": "application/json" });
        response.end('{"profile_version":"0.1.0"}');
      });
      await new Promise<void>((resolve, reject) => {
        server.once("error", reject);
        server.listen(0, "127.0.0.1", () => resolve());
      });
      try {
        const address = server.address();
        if (address === null || typeof address === "string") {
          throw new Error("local TLS server did not expose a TCP port");
        }
        const port = address.port;
        const response = await requestPinnedProfile({
          url: new URL(`https://participant.test:${port}${PROFILE_PATH}`),
          address: "127.0.0.1",
          family: 4,
          timeoutMs: 5_000,
          maxBytes: 1024,
          ca: cert,
        });
        expect(response.ok).toBe(true);
        if (response.ok) {
          expect(response.status).toBe(200);
          expect(new TextDecoder().decode(response.body)).toBe('{"profile_version":"0.1.0"}');
        }
        // The hostname is not resolvable locally; the request only reached the
        // local server because the pinned address was used.
        expect(seen).toEqual([
          {
            host: `participant.test:${port}`,
            url: "/.well-known/agent-federation/profile.json",
          },
        ]);

        // Same pinned IP and CA, but a hostname the certificate does not cover:
        // certificate/hostname verification still uses the original hostname.
        const wrongHost = await requestPinnedProfile({
          url: new URL(`https://wrong.test:${port}${PROFILE_PATH}`),
          address: "127.0.0.1",
          family: 4,
          timeoutMs: 5_000,
          maxBytes: 1024,
          ca: cert,
        });
        expect(wrongHost).toEqual({ ok: false, reason: "profile_fetch_failed" });
        expect(seen).toHaveLength(1);
      } finally {
        await new Promise<void>((resolve) => server.close(() => resolve()));
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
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

describe("identity publication fetch safety matrix", () => {
  test("uses the fixed identity publication path with the 64 KiB / 5 s envelope", async () => {
    const bytes = profileBytesOf('{"format":"agent-federation/identity-publication/v0"}');
    const { request, calls } = requestFor(bytes);
    const result = await fetchIdentityPublication("participant.example", {
      resolve: resolverFor([PUBLIC_V4]),
      request,
    });
    expect(result).toEqual({
      ok: true,
      url: `https://participant.example${IDENTITY_PUBLICATION_PATH}`,
      bytes,
    });
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url.href).toBe(`https://participant.example${IDENTITY_PUBLICATION_PATH}`);
    expect(calls[0]?.maxBytes).toBe(IDENTITY_PUBLICATION_MAX_BYTES);
    expect(IDENTITY_PUBLICATION_MAX_BYTES).toBe(64 * 1024);
    expect((calls[0]?.timeoutMs ?? 0) > 0).toBe(true);
  });

  test("accepts a publication larger than the profile bound up to 64 KiB", async () => {
    const large = new Uint8Array(32 * 1024).fill(0x20);
    const result = await fetchIdentityPublication("participant.example", {
      resolve: resolverFor([PUBLIC_V4]),
      request: requestFor(large).request,
    });
    expect(result.ok).toBe(true);
    const oversized = await fetchIdentityPublication("participant.example", {
      resolve: resolverFor([PUBLIC_V4]),
      request: requestFor(new Uint8Array(IDENTITY_PUBLICATION_MAX_BYTES + 1)).request,
    });
    expect(oversized).toEqual({ ok: false, reason: "profile_body_too_large" });
  });

  test("rejects malformed home_domains before any resolution with identity_url_invalid", async () => {
    let asked = false;
    const result = await fetchIdentityPublication("https://participant.example/path", {
      resolve: async () => {
        asked = true;
        return [PUBLIC_V4];
      },
    });
    expect(result).toEqual({ ok: false, reason: "identity_url_invalid" });
    expect(asked).toBe(false);
    expect(deriveIdentityPublicationUrl("localhost")).toEqual({
      ok: false,
      reason: "identity_url_invalid",
    });
  });

  test("redirect, private, metadata, oversized and slow publications have distinct reasons", async () => {
    const base = {
      resolve: resolverFor([PUBLIC_V4]),
      request: requestFor(new Uint8Array()).request,
    };
    expect(
      await fetchIdentityPublication("participant.example", {
        ...base,
        request: requestFor(new Uint8Array(), 302).request,
      }),
    ).toEqual({ ok: false, reason: "profile_redirect" });
    expect(
      await fetchIdentityPublication("participant.example", {
        resolve: resolverFor([{ address: "10.0.0.5", family: 4 }]),
        request: base.request,
      }),
    ).toEqual({ ok: false, reason: "profile_private_address" });
    expect(
      await fetchIdentityPublication("participant.example", {
        resolve: resolverFor([{ address: "169.254.169.254", family: 4 }]),
        request: base.request,
      }),
    ).toEqual({ ok: false, reason: "profile_metadata_address" });
    expect(
      await fetchIdentityPublication("participant.example", {
        ...base,
        maxBytes: 4,
        request: requestFor(profileBytesOf("12345")).request,
      }),
    ).toEqual({ ok: false, reason: "profile_body_too_large" });
    expect(
      await fetchIdentityPublication("participant.example", {
        resolve: resolverFor([PUBLIC_V6]),
        request: () => new Promise(() => undefined),
        timeoutMs: 20,
      }),
    ).toEqual({ ok: false, reason: "profile_timeout" });
    expect(
      await fetchIdentityPublication("participant.example", {
        ...base,
        request: requestFor(profileBytesOf("{}"), 200, "text/plain").request,
      }),
    ).toEqual({ ok: false, reason: "profile_content_type_invalid" });
  });

  test("unreachable or missing publications collapse to identity_fetch_failed", async () => {
    const request = requestFor(new Uint8Array()).request;
    expect(
      await fetchIdentityPublication("participant.example", {
        resolve: async () => {
          throw new Error("ENOTFOUND hidden detail");
        },
        request,
      }),
    ).toEqual({ ok: false, reason: "identity_fetch_failed" });
    expect(
      await fetchIdentityPublication("participant.example", {
        resolve: resolverFor([]),
        request,
      }),
    ).toEqual({ ok: false, reason: "identity_fetch_failed" });
    expect(
      await fetchIdentityPublication("participant.example", {
        resolve: resolverFor([PUBLIC_V4]),
        request: requestFor(new Uint8Array(), 404).request,
      }),
    ).toEqual({ ok: false, reason: "identity_fetch_failed" });
  });
});
