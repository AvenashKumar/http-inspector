import { test, expect, request } from "@playwright/test";
import {
  isPrivateIP,
  isPrivateHost,
  checkTargetPublic,
  sanitizeCustomHeaders,
  planRedirect,
  isSecretHeaderName,
  redactSecretHeaders,
  sameOriginRequest,
  createRateLimiter,
} from "../src/index";

// The pure checks below import the Worker source, so they test this branch
// wherever they run. The API checks at the bottom talk to E2E_BASE_URL,
// which CI points at the live site, so each one skips itself until the
// deployment it is talking to actually returns a read token.
const baseURL = process.env.E2E_BASE_URL || "https://http.avenash-kumar.com";
const proxyServer = process.env.HTTPS_PROXY || process.env.https_proxy;
const api = () => request.newContext(proxyServer && !baseURL.includes("localhost") ? { proxy: { server: proxyServer } } : {});

test.describe("SSRF address checks", () => {
  test("private, reserved, and embedded addresses are refused", () => {
    const blocked = [
      "127.0.0.1", "0.0.0.0", "10.0.0.5", "172.16.0.1", "172.31.255.255", "192.168.1.1",
      "169.254.169.254", "100.64.0.1", "100.127.255.1", "192.0.0.170", "192.0.2.1",
      "192.88.99.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1",
      "240.0.0.1", "255.255.255.255",
      "::", "::1", "fc00::1", "fd00::1", "fe80::1", "fec0::1", "ff02::1", "100::1",
      "2001:db8::1", "2001::1", "5f00::1", "::ffff:7f00:1", "::ffff:a9fe:a9fe",
      // NAT64 and 6to4 carry a plain IPv4 inside, so they are judged by it.
      "64:ff9b::a9fe:a9fe", "64:ff9b::7f00:1", "64:ff9b:1::1", "2002:7f00:1::", "2002:a9fe:a9fe::",
      "not-an-ip", "999.1.1.1", "::gggg",
    ];
    for (const ip of blocked) expect(isPrivateIP(ip), ip).toBe(true);
  });

  test("ordinary public addresses still pass", () => {
    for (const ip of ["8.8.8.8", "1.1.1.1", "100.128.0.1", "172.32.0.1", "192.0.1.1", "198.20.0.1", "2606:4700:4700::1111", "2001:4860:4860::8888", "64:ff9b::808:808", "2002:808:808::"]) {
      expect(isPrivateIP(ip), ip).toBe(false);
    }
  });

  test("the URL parser normalizes the classic spellings before the check", async () => {
    // Decimal, hex, octal, short, and trailing-dot forms all arrive at the
    // check as a plain dotted quad, which is why the literal test is enough.
    for (const url of ["http://2130706433/", "http://0x7f000001/", "http://0177.0.0.1/", "http://127.1/", "http://0/", "http://127.0.0.1./", "http://2852039166/", "http://[::ffff:127.0.0.1]/", "http://[64:ff9b::a9fe:a9fe]/", "http://localhost./", "http://printer.local./"]) {
      expect(await checkTargetPublic(new URL(url)), url).not.toBeNull();
    }
    expect(isPrivateHost("localhost")).toBe(true);
    expect(isPrivateHost("example.com")).toBe(false);
  });

  test("credentials, odd ports, and non-http schemes are refused", async () => {
    expect(await checkTargetPublic(new URL("https://user:pass@example.com/"))).toContain("Authorization header");
    expect(await checkTargetPublic(new URL("https://example.com:9999/"))).toContain("ports");
    expect(await checkTargetPublic(new URL("file:///etc/passwd"))).toContain("http");
  });

  test("a public name that resolves privately is refused, and no answer means no fetch", async () => {
    const doh = (answers: { type: number; data: string }[]) => async () =>
      new Response(JSON.stringify({ Answer: answers }), { headers: { "content-type": "application/dns-json" } });
    // Fresh hostnames per case, so the 60 second DNS cache cannot blend them.
    expect(await checkTargetPublic(new URL("https://rebind-a.example.test/"), doh([{ type: 1, data: "169.254.169.254" }]) as any)).toContain("private");
    expect(await checkTargetPublic(new URL("https://mixed-b.example.test/"), doh([{ type: 1, data: "8.8.8.8" }, { type: 28, data: "fd00::1" }]) as any)).toContain("private");
    expect(await checkTargetPublic(new URL("https://empty-c.example.test/"), doh([]) as any)).toContain("Could not verify");
    expect(await checkTargetPublic(new URL("https://public-d.example.test/"), doh([{ type: 1, data: "8.8.8.8" }]) as any)).toBeNull();
  });
});

test.describe("Outgoing request hygiene", () => {
  test("routing and spoofing headers are dropped, ordinary ones survive", () => {
    const { headers, error } = sanitizeCustomHeaders([
      { name: "Host", value: "internal.example" },
      { name: "Content-Length", value: "5" },
      { name: "Transfer-Encoding", value: "chunked" },
      { name: "CF-Connecting-IP", value: "1.2.3.4" },
      { name: "X-Forwarded-For", value: "1.2.3.4" },
      { name: "User-Agent", value: "spoofed" },
      { name: "Authorization", value: "Bearer example" },
      { name: "X-Trace", value: "abc" },
    ]);
    expect(error).toBeNull();
    expect(headers).toEqual({ authorization: "Bearer example", "x-trace": "abc" });
  });

  test("header count, name, and value are bounded", () => {
    expect(sanitizeCustomHeaders(Array.from({ length: 51 }, (_, i) => ({ name: `x-h-${i}`, value: "v" }))).error).toContain("Too many");
    expect(sanitizeCustomHeaders([{ name: "bad name", value: "v" }]).error).toContain("name");
    expect(sanitizeCustomHeaders([{ name: "x-a", value: "v\r\nInjected: 1" }]).error).toContain("value");
    expect(sanitizeCustomHeaders([{ name: "x-a", value: "x".repeat(8193) }]).error).toContain("too long");
  });

  test("secrets never cross an origin on a redirect", () => {
    const from = new URL("https://api.example.com/login");
    const to = new URL("https://elsewhere.example.net/collect");
    const planned = planRedirect(307, "POST", from, to, { authorization: "Bearer example", cookie: "s=1", "x-api-key": "k", "x-trace": "abc", "content-type": "application/json" }, "{}");
    expect(planned.headers).toEqual({ "x-trace": "abc", "content-type": "application/json" });
    const same = planRedirect(307, "POST", from, new URL("https://api.example.com/next"), { authorization: "Bearer example" }, "{}");
    expect(same.headers.authorization).toBe("Bearer example");
    expect(same.method).toBe("POST");
    expect(same.body).toBe("{}");
  });

  test("303 and a POSTed 301/302 become a GET with no body", () => {
    const a = new URL("https://api.example.com/a");
    const b = new URL("https://api.example.com/b");
    for (const status of [301, 302, 303]) {
      const planned = planRedirect(status, "POST", a, b, { "content-type": "application/json" }, "{\"secret\":true}");
      expect(planned.method, String(status)).toBe("GET");
      expect(planned.body).toBeUndefined();
      expect(planned.headers["content-type"]).toBeUndefined();
    }
    expect(planRedirect(308, "PUT", a, b, {}, "x").method).toBe("PUT");
  });

  test("the secret header pattern catches the long tail", () => {
    for (const name of ["authorization", "x-amz-security-token", "private-token", "x-gitlab-token", "apikey", "x-api-key", "stripe-signature", "set-cookie", "x-session-id"]) {
      expect(isSecretHeaderName(name), name).toBe(true);
    }
    for (const name of ["content-type", "x-trace", "cf-connecting-ip", "accept"]) {
      expect(isSecretHeaderName(name), name).toBe(false);
    }
    expect(redactSecretHeaders([{ name: "x-gitlab-token", value: "abc" }])[0].value).toBe("[redacted]");
  });

  test("cross-site browser requests are told apart from plain API clients", () => {
    const req = (headers: Record<string, string>) => new Request("https://http.avenash-kumar.com/api/inspect", { method: "POST", headers });
    expect(sameOriginRequest(req({}))).toBe(true);
    expect(sameOriginRequest(req({ origin: "https://http.avenash-kumar.com" }))).toBe(true);
    expect(sameOriginRequest(req({ origin: "https://evil.example" }))).toBe(false);
    expect(sameOriginRequest(req({ "sec-fetch-site": "cross-site" }))).toBe(false);
    expect(sameOriginRequest(req({ origin: "not a url" }))).toBe(false);
  });

  test("the rate limiter map does not grow without bound", () => {
    const limiter = createRateLimiter(5, 60_000);
    for (let i = 0; i < 12000; i++) limiter.check(`key-${i}`, 1_000_000);
    expect(limiter.check("fresh", 1_000_000).allowed).toBe(true);
  });
});

test.describe("Inbox read token, against the deployed site", () => {
  test("@api-new the endpoint id alone cannot read, delete, or simulate", async () => {
    const ctx = await api();
    const inbox = await (await ctx.post(`${baseURL}/api/webhooks`, { data: {} })).json();
    test.skip(!inbox.readToken, "the deployment under test does not issue read tokens yet");
    const auth = { headers: { "x-inbox-token": inbox.readToken } };

    // A sender needs no token, which is the whole point of the endpoint.
    const posted = await ctx.post(`${baseURL}/hook/${inbox.id}`, { data: { event: "test" } });
    expect(posted.status()).toBe(200);

    for (const res of [
      await ctx.get(`${baseURL}/api/webhooks/${inbox.id}`),
      await ctx.get(`${baseURL}/api/webhooks/${inbox.id}/requests`),
      await ctx.post(`${baseURL}/api/webhooks/${inbox.id}/simulate`, { data: {} }),
      await ctx.delete(`${baseURL}/api/webhooks/${inbox.id}/requests`),
      await ctx.get(`${baseURL}/api/webhooks/${inbox.id}/requests`, { headers: { "x-inbox-token": "0".repeat(64) } }),
    ]) {
      // The same 404 an unknown id gets, so the id is not even confirmed.
      expect(res.status()).toBe(404);
    }

    const after = await ctx.get(`${baseURL}/api/webhooks/${inbox.id}/requests`, auth);
    expect(after.status()).toBe(200);
    expect((await after.json()).requests).toHaveLength(1);
    await ctx.dispose();
  });

  test("@api-new a cross-site form post cannot drive the inspector", async () => {
    const ctx = await api();
    const inbox = await (await ctx.post(`${baseURL}/api/webhooks`, { data: {} })).json();
    test.skip(!inbox.readToken, "the deployment under test does not have the origin check yet");
    const crossSite = await ctx.post(`${baseURL}/api/inspect`, {
      headers: { origin: "https://evil.example", "content-type": "application/json" },
      data: { method: "GET", url: "https://example.com" },
    });
    expect(crossSite.status()).toBe(403);
    const plain = await ctx.post(`${baseURL}/api/inspect`, {
      headers: { "content-type": "text/plain" },
      data: JSON.stringify({ method: "GET", url: "https://example.com" }),
    });
    expect(plain.status()).toBe(415);
    await ctx.dispose();
  });
});
