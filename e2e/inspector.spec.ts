import { test, expect, request } from "@playwright/test";

const baseURL = process.env.E2E_BASE_URL || "https://http.avenash-kumar.com";
const proxyServer = process.env.HTTPS_PROXY || process.env.https_proxy;
// The endpoint id only posts; reading needs the private token. The
// conditional keeps these tests green against a deployment that does
// not return one yet, since CI runs them against the live site.
const auth = (inbox: any) => (inbox && inbox.readToken ? { headers: { "x-inbox-token": inbox.readToken } } : {});
const api = () => request.newContext(proxyServer && !baseURL.includes("localhost") ? { proxy: { server: proxyServer } } : {});

async function inspect(ctx: Awaited<ReturnType<typeof api>>, data: Record<string, unknown>) {
  return ctx.post(`${baseURL}/api/inspect`, { data });
}

test.describe("HTTP Inspector", () => {
  test("@api health returns ok", async () => {
    const ctx = await api();
    const res = await ctx.get(`${baseURL}/health`);
    expect(res.status()).toBe(200);
    expect(await res.json()).toEqual({ ok: true });
    await ctx.dispose();
  });

  test("@api inspect example.com returns 200 with real timing and headers", async () => {
    const ctx = await api();
    const res = await inspect(ctx, { method: "GET", url: "https://example.com", followRedirects: true, timeoutMs: 10000 });
    expect(res.status(), await res.text()).toBe(200);
    const data = await res.json();
    expect(data.status).toBe(200);
    expect(data.totalMs).toBeGreaterThan(0);
    expect(data.ttfbMs).toBeGreaterThanOrEqual(0);
    expect(Array.isArray(data.headers)).toBe(true);
    expect(data.headers.length).toBeGreaterThan(0);
    expect(data.timing.dnsMs).toBeNull();
    await ctx.dispose();
  });

  test("@api inspect a 404 URL returns 404, and a bad URL is rejected", async () => {
    const ctx = await api();
    const notFound = await inspect(ctx, { method: "GET", url: "https://example.com/this-page-does-not-exist-xyz", followRedirects: true, timeoutMs: 10000 });
    expect(notFound.status()).toBe(200);
    expect((await notFound.json()).status).toBe(404);
    const bad = await inspect(ctx, { method: "GET", url: "not-a-url" });
    expect(bad.status()).toBe(400);
    const local = await inspect(ctx, { method: "GET", url: "http://localhost:3000/" });
    expect(local.status()).toBe(400);
    await ctx.dispose();
  });

  test("@api-new subdomains for example.com returns only direct children", async () => {
    const ctx = await api();
    const res = await ctx.get(`${baseURL}/api/subdomains?host=example.com`);
    expect(res.status(), await res.text()).toBe(200);
    const data = await res.json();
    expect(data.host).toBe("example.com");
    expect(["crt.sh", "Cert Spotter"]).toContain(data.source);
    expect(Array.isArray(data.subdomains)).toBe(true);
    expect(data.subdomains).toContain("www.example.com");
    for (const sub of data.subdomains) {
      expect(sub.endsWith(".example.com")).toBe(true);
      expect(sub.split(".").length).toBe(3);
    }
    expect(data.totalFound).toBe(data.subdomains.length);
    expect(typeof data.note).toBe("string");
    await ctx.dispose();
  });

  test("@api-new subdomains of a subdomain returns its direct children", async () => {
    const ctx = await api();
    const res = await ctx.get(`${baseURL}/api/subdomains?host=app.usmobile.com`);
    expect(res.status(), await res.text()).toBe(200);
    const data = await res.json();
    expect(data.host).toBe("app.usmobile.com");
    for (const sub of data.subdomains) {
      expect(sub.endsWith(".app.usmobile.com")).toBe(true);
      expect(sub.split(".").length).toBe(4);
    }
    await ctx.dispose();
  });

  test("@api-new subdomains rejects a bad host", async () => {
    const ctx = await api();
    const bad = await ctx.get(`${baseURL}/api/subdomains?host=not-a-domain`);
    expect(bad.status()).toBe(400);
    const local = await ctx.get(`${baseURL}/api/subdomains?host=localhost`);
    expect(local.status()).toBe(400);
    const missing = await ctx.get(`${baseURL}/api/subdomains`);
    expect(missing.status()).toBe(400);
    await ctx.dispose();
  });

  test("@api redirect chain is recorded when following, and stops at the first redirect when not", async () => {
    const ctx = await api();
    const followed = await inspect(ctx, { method: "GET", url: "https://httpbin.org/redirect/3", followRedirects: true, timeoutMs: 15000 });
    expect(followed.status()).toBe(200);
    const followedData = await followed.json();
    expect(followedData.status).toBe(200);
    expect(followedData.redirects.length).toBe(3);
    const stopped = await inspect(ctx, { method: "GET", url: "https://httpbin.org/redirect/3", followRedirects: false, timeoutMs: 15000 });
    expect(stopped.status()).toBe(200);
    const stoppedData = await stopped.json();
    expect(stoppedData.status).toBe(302);
    expect(stoppedData.redirects).toEqual([]);
    await ctx.dispose();
  });

  test("@api-new inspect returns the final URL after redirects", async () => {
    const ctx = await api();
    const chain = await inspect(ctx, { method: "GET", url: `${baseURL}/demo/redirect/3`, followRedirects: true, timeoutMs: 15000 });
    expect(chain.status()).toBe(200);
    const data = await chain.json();
    expect(data.redirects.length).toBe(3);
    expect(data.finalUrl).toContain("/demo/redirect/0");
    expect(data.finalUrl).not.toBe(data.url);
    const plain = await inspect(ctx, { method: "GET", url: `${baseURL}/demo/200`, followRedirects: true, timeoutMs: 10000 });
    const plainData = await plain.json();
    expect(plainData.finalUrl).toBe(plainData.url);
    await ctx.dispose();
  });

  test("@api-new cert lookup returns issuer and validity for example.com", async () => {
    const ctx = await api();
    const res = await ctx.get(`${baseURL}/api/cert?host=example.com`);
    expect(res.status(), await res.text()).toBe(200);
    const data = await res.json();
    expect(data.host).toBe("example.com");
    expect(data.source).toBe("crt.sh");
    expect(typeof data.issuer).toBe("string");
    expect(data.issuer.length).toBeGreaterThan(0);
    expect(Date.parse(data.notBefore)).not.toBeNaN();
    expect(Date.parse(data.notAfter)).not.toBeNaN();
    expect(typeof data.daysLeft).toBe("number");
    expect(data.expired).toBe(false);
    expect(typeof data.note).toBe("string");
    const bad = await ctx.get(`${baseURL}/api/cert?host=not-a-domain`);
    expect(bad.status()).toBe(400);
    const local = await ctx.get(`${baseURL}/api/cert?host=localhost`);
    expect(local.status()).toBe(400);
    await ctx.dispose();
  });

  test("@api-new cert lookup reports an expired certificate", async () => {
    const ctx = await api();
    const res = await ctx.get(`${baseURL}/api/cert?host=expired.badssl.com`);
    expect(res.status(), await res.text()).toBe(200);
    const data = await res.json();
    expect(data.host).toBe("expired.badssl.com");
    expect(data.expired).toBe(true);
    expect(data.daysLeft).toBeLessThanOrEqual(0);
    await ctx.dispose();
  });

  test("@api POST returns the target's real status, not a canned one", async () => {
    const ctx = await api();
    const res = await inspect(ctx, { method: "POST", url: "https://example.com", followRedirects: true, timeoutMs: 10000 });
    expect(res.status()).toBe(200);
    expect((await res.json()).status).toBe(405);
    await ctx.dispose();
  });

  test("@api inspect with custom headers is accepted", async () => {
    const ctx = await api();
    const res = await inspect(ctx, {
      method: "GET",
      url: "https://example.com",
      headers: [{ name: "X-E2E-Test", value: "playwright" }],
      followRedirects: true,
      timeoutMs: 10000,
    });
    expect(res.status()).toBe(200);
    expect((await res.json()).status).toBe(200);
    await ctx.dispose();
  });

  test("@api-new image inspect returns a media type and no binary body", async () => {
    const ctx = await api();
    const res = await inspect(ctx, { method: "GET", url: `${baseURL}/demo/image`, followRedirects: true, timeoutMs: 15000 });
    expect(res.status(), await res.text()).toBe(200);
    const data = await res.json();
    expect(data.status).toBe(200);
    expect(data.mediaType).toBe("image");
    expect(data.body).toBe("");
    expect(data.previewUrl).toContain("/demo/image");
    await ctx.dispose();
  });

  test("@api-new demo pages return the exact scenario they promise", async () => {
    const ctx = await api();
    const ok = await inspect(ctx, { method: "GET", url: `${baseURL}/demo/200`, followRedirects: true, timeoutMs: 10000 });
    expect((await ok.json()).status).toBe(200);
    const missing = await inspect(ctx, { method: "GET", url: `${baseURL}/demo/404`, followRedirects: true, timeoutMs: 10000 });
    expect((await missing.json()).status).toBe(404);
    const headers = await inspect(ctx, { method: "GET", url: `${baseURL}/demo/headers`, followRedirects: true, timeoutMs: 10000 });
    const headersData = await headers.json();
    expect(headersData.status).toBe(200);
    expect(headersData.body).toContain("http-inspector");
    const chain = await inspect(ctx, { method: "GET", url: `${baseURL}/demo/redirect/3`, followRedirects: true, timeoutMs: 10000 });
    const chainData = await chain.json();
    expect(chainData.status).toBe(200);
    expect(chainData.redirects.length).toBe(3);
    await ctx.dispose();
  });

  test("@api webhook inbox create, simulate, and requests round trip", async () => {
    const ctx = await api();
    const created = await ctx.post(`${baseURL}/api/webhooks`, { data: {} });
    expect(created.status()).toBe(201);
    const inbox = await created.json();
    expect(inbox.id).toMatch(/^[0-9a-f]{32}$/);
    expect(inbox.endpoint).toContain(`/hook/${inbox.id}`);
    const empty = await ctx.get(`${baseURL}/api/webhooks/${inbox.id}/requests`, auth(inbox));
    expect((await empty.json()).requests).toEqual([]);
    const sim = await ctx.post(`${baseURL}/api/webhooks/${inbox.id}/simulate`, { data: {}, ...auth(inbox) });
    expect(sim.status()).toBe(200);
    const after = await ctx.get(`${baseURL}/api/webhooks/${inbox.id}/requests`, auth(inbox));
    const requests = (await after.json()).requests;
    expect(requests.length).toBe(1);
    expect(requests[0].method).toBe("POST");
    expect(requests[0].source).toBe("simulate");
    await ctx.dispose();
  });

  test("@api-new webhook metadata returns the inbox and 404s for unknown ids", async () => {
    const ctx = await api();
    const created = await ctx.post(`${baseURL}/api/webhooks`, { data: {} });
    expect(created.status()).toBe(201);
    const inbox = await created.json();
    const meta = await ctx.get(`${baseURL}/api/webhooks/${inbox.id}`, auth(inbox));
    expect(meta.status()).toBe(200);
    const metaData = await meta.json();
    expect(metaData.id).toBe(inbox.id);
    expect(metaData.expiresAt).toBeGreaterThan(metaData.createdAt);
    const missing = await ctx.get(`${baseURL}/api/webhooks/00000000`);
    expect(missing.status()).toBe(404);
    await ctx.dispose();
  });

  test("@api webhook simulate and hook post on an unknown inbox return 404", async () => {
    const ctx = await api();
    const sim = await ctx.post(`${baseURL}/api/webhooks/00000000/simulate`, { data: {} });
    expect(sim.status()).toBe(404);
    const hook = await ctx.post(`${baseURL}/hook/00000000`, { data: { hello: "world" } });
    expect(hook.status()).toBe(404);
    await ctx.dispose();
  });

  test("@api a real request to a webhook endpoint is recorded", async () => {
    const ctx = await api();
    const created = await ctx.post(`${baseURL}/api/webhooks`, { data: {} });
    const inbox = await created.json();
    const posted = await ctx.post(`${baseURL}/hook/${inbox.id}?source=test`, {
      data: { event: "ping" },
      headers: { "content-type": "application/json", "x-e2e": "yes" },
    });
    expect(posted.status()).toBe(200);
    const after = await ctx.get(`${baseURL}/api/webhooks/${inbox.id}/requests`, auth(inbox));
    const requests = (await after.json()).requests;
    expect(requests.length).toBe(1);
    expect(requests[0].method).toBe("POST");
    expect(requests[0].source).toBe("live");
    expect(requests[0].body_text).toContain("ping");
    await ctx.dispose();
  });

  test("@api-new webhook request stores its query string", async () => {
    const ctx = await api();
    const created = await ctx.post(`${baseURL}/api/webhooks`, { data: {} });
    const inbox = await created.json();
    const posted = await ctx.post(`${baseURL}/hook/${inbox.id}?source=ux-review&x=1`, {
      data: { event: "ping" },
      headers: { "content-type": "application/json" },
    });
    expect(posted.status()).toBe(200);
    const after = await ctx.get(`${baseURL}/api/webhooks/${inbox.id}/requests`, auth(inbox));
    const requests = (await after.json()).requests;
    expect(requests.length).toBe(1);
    // The query string was stored all along, the row just never showed it.
    expect(requests[0].query).toBe("?source=ux-review&x=1");
    await ctx.dispose();
  });

  test("@api-new webhook requests can be deleted one by one and cleared", async () => {
    const ctx = await api();
    const created = await ctx.post(`${baseURL}/api/webhooks`, { data: {} });
    const inbox = await created.json();
    await ctx.post(`${baseURL}/api/webhooks/${inbox.id}/simulate`, { data: {}, ...auth(inbox) });
    await ctx.post(`${baseURL}/api/webhooks/${inbox.id}/simulate`, { data: {}, ...auth(inbox) });
    let list = (await (await ctx.get(`${baseURL}/api/webhooks/${inbox.id}/requests`, auth(inbox))).json()).requests;
    expect(list.length).toBe(2);
    const one = await ctx.delete(`${baseURL}/api/webhooks/${inbox.id}/requests/${list[0].id}`, auth(inbox));
    expect(one.status()).toBe(200);
    list = (await (await ctx.get(`${baseURL}/api/webhooks/${inbox.id}/requests`, auth(inbox))).json()).requests;
    expect(list.length).toBe(1);
    const missing = await ctx.delete(`${baseURL}/api/webhooks/${inbox.id}/requests/00000000-0000-0000-0000-000000000000`, auth(inbox));
    expect(missing.status()).toBe(404);
    const cleared = await ctx.delete(`${baseURL}/api/webhooks/${inbox.id}/requests`, auth(inbox));
    expect(cleared.status()).toBe(200);
    expect((await cleared.json()).deleted).toBe(1);
    list = (await (await ctx.get(`${baseURL}/api/webhooks/${inbox.id}/requests`, auth(inbox))).json()).requests;
    expect(list).toEqual([]);
    const unknownInbox = await ctx.delete(`${baseURL}/api/webhooks/00000000/requests`);
    expect(unknownInbox.status()).toBe(404);
    await ctx.dispose();
  });

  test("@api-new security headers are present on the homepage and the API", async () => {
    const ctx = await api();
    const home = await ctx.get(`${baseURL}/`);
    expect(home.status()).toBe(200);
    const csp = home.headers()["content-security-policy"] || "";
    expect(csp).toContain("default-src 'self'");
    expect(csp).toContain("script-src 'self' 'sha256-");
    expect(csp).not.toContain("unsafe-inline");
    expect(csp).toContain("frame-ancestors 'none'");
    expect((home.headers()["x-frame-options"] || "").toLowerCase()).toBe("deny");
    expect(home.headers()["referrer-policy"]).toBe("no-referrer");
    expect(home.headers()["permissions-policy"] || "").toContain("camera=()");
    if (!baseURL.includes("localhost")) {
      // HSTS comes from Cloudflare's edge, not the Worker, so it is only
      // present on the live site.
      expect(home.headers()["strict-transport-security"] || "").toContain("max-age=");
    }
    const health = await ctx.get(`${baseURL}/health`);
    expect(health.status()).toBe(200);
    expect((health.headers()["content-security-policy"] || "")).toContain("default-src 'self'");
    await ctx.dispose();
  });

  test("@api-new secret headers are redacted at storage, other headers are kept", async () => {
    const ctx = await api();
    const created = await ctx.post(`${baseURL}/api/webhooks`, { data: {} });
    const inbox = await created.json();
    const posted = await ctx.post(`${baseURL}/hook/${inbox.id}`, {
      data: { event: "ping" },
      headers: {
        "content-type": "application/json",
        authorization: "Bearer secret-token-123",
        "x-api-key": "key-abc-123",
        cookie: "session=abc123",
        "x-e2e": "keep-me",
      },
    });
    expect(posted.status()).toBe(200);
    const after = await ctx.get(`${baseURL}/api/webhooks/${inbox.id}/requests`, auth(inbox));
    const requests = (await after.json()).requests;
    expect(requests.length).toBe(1);
    const stored = JSON.parse(requests[0].headers_json);
    const byName = Object.fromEntries(stored.map((h: { name: string; value: string }) => [h.name.toLowerCase(), h.value]));
    expect(byName.authorization).toBe("[redacted]");
    expect(byName["x-api-key"]).toBe("[redacted]");
    expect(byName.cookie).toBe("[redacted]");
    expect(byName["x-e2e"]).toBe("keep-me");
    await ctx.dispose();
  });

  test("@api-new a body over 256 KB is rejected with 413 and not stored", async () => {
    const ctx = await api();
    const created = await ctx.post(`${baseURL}/api/webhooks`, { data: {} });
    const inbox = await created.json();
    const big = "x".repeat(300 * 1024);
    const posted = await ctx.post(`${baseURL}/hook/${inbox.id}`, {
      data: big,
      headers: { "content-type": "text/plain" },
    });
    expect(posted.status()).toBe(413);
    const after = await ctx.get(`${baseURL}/api/webhooks/${inbox.id}/requests`, auth(inbox));
    expect((await after.json()).requests).toEqual([]);
    await ctx.dispose();
  });

  test("@api-new unknown inbox ids return 404 on every read and write endpoint", async () => {
    const ctx = await api();
    const unknown = "00000000000000000000000000000000";
    const meta = await ctx.get(`${baseURL}/api/webhooks/${unknown}`);
    expect(meta.status()).toBe(404);
    const list = await ctx.get(`${baseURL}/api/webhooks/${unknown}/requests`);
    expect(list.status()).toBe(404);
    const sim = await ctx.post(`${baseURL}/api/webhooks/${unknown}/simulate`, { data: {} });
    expect(sim.status()).toBe(404);
    const hook = await ctx.post(`${baseURL}/hook/${unknown}`, { data: { hello: "world" } });
    expect(hook.status()).toBe(404);
    const cleared = await ctx.delete(`${baseURL}/api/webhooks/${unknown}/requests`);
    expect(cleared.status()).toBe(404);
    await ctx.dispose();
  });

  test("@api-new inspect blocks private and local targets", async () => {
    const ctx = await api();
    for (const url of ["http://127.0.0.1/", "http://169.254.169.254/latest/meta-data/", "http://localhost:8080/", "http://10.0.0.5/", "http://192.168.1.1/"]) {
      const res = await inspect(ctx, { method: "GET", url, followRedirects: true, timeoutMs: 10000 });
      expect(res.status()).toBe(400);
      expect(await res.text()).toContain("Private and local addresses are blocked");
    }
    await ctx.dispose();
  });

  test("@api-new inspect blocks non-allowed ports", async () => {
    const ctx = await api();
    const res = await inspect(ctx, { method: "GET", url: "https://example.com:9999/", followRedirects: true, timeoutMs: 10000 });
    expect(res.status()).toBe(400);
    expect(await res.text()).toContain("Only ports 80, 443, 8080, and 8443 are allowed");
    await ctx.dispose();
  });

  test("@api-new inspect blocks a redirect to an internal target", async () => {
    const ctx = await api();
    const res = await inspect(ctx, { method: "GET", url: "https://httpbin.org/redirect-to?url=http://127.0.0.1/", followRedirects: true, timeoutMs: 15000 });
    expect(res.status()).toBe(400);
    expect(await res.text()).toContain("Redirect blocked");
    await ctx.dispose();
  });

  test("@api-new inspect rejects an oversized request body", async () => {
    const ctx = await api();
    const res = await inspect(ctx, { method: "POST", url: "https://example.com", body: "x".repeat(250 * 1024), followRedirects: false, timeoutMs: 10000 });
    expect(res.status()).toBe(400);
    expect(await res.text()).toContain("Request body too large");
    await ctx.dispose();
  });

  test("homepage loads with request bar, theme toggle, and favicon", async ({ page }) => {
    await page.goto("/");
    await expect(page.locator("#url")).toBeVisible();
    await expect(page.locator("#method")).toBeVisible();
    await expect(page.locator("#inspect-btn")).toBeVisible();
    const fav = await page.request.get("/favicon.svg");
    expect(fav.status()).toBe(200);
    expect(fav.headers()["content-type"]).toContain("image/svg+xml");
    await page.locator("#theme-dark").click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    await page.locator("#theme-light").click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  });

  test("theme choice persists across reload", async ({ page }) => {
    await page.goto("/");
    await page.locator("#theme-dark").click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    await page.reload();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    await page.locator("#theme-light").click();
  });

  test("inspect in the UI shows result, waterfall, and history", async ({ page }) => {
    await page.goto("/");
    await page.locator("#url").fill("https://example.com");
    await page.locator("#inspect-btn").click();
    await expect(page.locator("#r-status")).toHaveText("200", { timeout: 20000 });
    await expect(page.locator("#tab-headers")).toBeVisible();
    await page.locator(".tab[data-tab='body']").click();
    await expect(page.locator("#tab-body")).toBeVisible();
    await expect(page.locator("#history")).toContainText("example.com");
  });

  test("subdomains tab shows direct subdomains after inspect", async ({ page }) => {
    await page.goto("/");
    await page.locator("#url").fill("https://example.com");
    await page.locator("#inspect-btn").click();
    await expect(page.locator("#r-status")).toHaveText("200", { timeout: 20000 });
    await page.locator(".tab[data-tab='subdomains']").click();
    await expect(page.locator("#tab-subdomains")).toContainText("www.example.com", { timeout: 30000 });
  });

  test("try-example fills the URL and inspects it", async ({ page }) => {
    await page.goto("/");
    await page.locator('button[data-url="https://www.avenash-kumar.com"]').click();
    await expect(page.locator("#url")).toHaveValue("https://www.avenash-kumar.com");
    await expect(page.locator("#r-status")).toHaveText("200", { timeout: 20000 });
  });

  test("copy as cURL shows the command", async ({ page }) => {
    await page.goto("/");
    await page.locator("#url").fill("https://example.com");
    await page.locator("#inspect-btn").click();
    await expect(page.locator("#r-status")).toHaveText("200", { timeout: 20000 });
    await page.locator("#copy-curl").click();
    await expect(page.locator("#copy-msg")).toHaveText(/Copied\.|curl -X GET 'https:\/\/example\.com'/);
  });

  test("image URL shows a preview, not binary garbage", async ({ page }) => {
    await page.goto("/");
    await page.locator("#url").fill(`${baseURL}/demo/image`);
    await page.locator("#inspect-btn").click();
    await expect(page.locator("#r-status")).toHaveText("200", { timeout: 20000 });
    await page.locator(".tab[data-tab='body']").click();
    await expect(page.locator("#tab-body img")).toBeVisible();
  });

  test("export JSON downloads the inspection result", async ({ page }) => {
    await page.goto("/");
    await page.locator("#url").fill(`${baseURL}/demo/200`);
    await page.locator("#inspect-btn").click();
    await expect(page.locator("#r-status")).toHaveText("200", { timeout: 20000 });
    const download = page.waitForEvent("download");
    await page.locator("#export-json").click();
    const dl = await download;
    expect(dl.suggestedFilename()).toContain(".json");
  });

  test("redirect chain try-example runs the demo chain and shows its hops", async ({ page }) => {
    await page.goto("/");
    await page.locator('button[data-url$="/demo/redirect/3"]').click();
    await expect(page.locator("#url")).toHaveValue(/\/demo\/redirect\/3$/);
    await expect(page.locator("#r-status")).toHaveText("200", { timeout: 20000 });
    await page.locator(".tab[data-tab='redirects']").click();
    await expect(page.locator("#tab-redirects")).toContainText("/demo/redirect/2");
  });

  test("redirect banner shows the final URL without opening the Redirects tab", async ({ page }) => {
    await page.goto("/");
    await page.locator('button[data-url$="/demo/redirect/3"]').click();
    await expect(page.locator("#r-status")).toHaveText("200", { timeout: 20000 });
    const banner = page.locator("#r-redirect-banner");
    await expect(banner).toBeVisible();
    await expect(banner).toContainText("Redirected 3x");
    await expect(banner).toContainText("/demo/redirect/0");
    await expect(banner).toContainText("(302)");
  });

  test("headers tab groups, searches, and checks security headers", async ({ page }) => {
    await page.goto("/");
    await page.locator("#url").fill("https://github.com");
    await page.locator("#inspect-btn").click();
    await expect(page.locator("#r-status")).toHaveText("200", { timeout: 20000 });
    const headersTab = page.locator("#tab-headers");
    await expect(headersTab.locator("#header-search")).toBeVisible();
    await expect(headersTab).toContainText("Security headers");
    for (const name of ["HSTS", "CSP", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy"]) {
      const row = headersTab.locator(".security-check-row", { hasText: name });
      await expect(row).toContainText(/Pass|Fail/);
    }
    // github.com sends HSTS, CSP, X-Frame-Options, and X-Content-Type-Options.
    for (const name of ["HSTS", "CSP", "X-Frame-Options", "X-Content-Type-Options"]) {
      await expect(headersTab.locator(".security-check-row", { hasText: name })).toContainText("Pass");
    }
    await expect(headersTab).toContainText("Security (");
    await expect(headersTab).toContainText("Caching (");
    await expect(headersTab).toContainText("Content-Security-Policy");
    // The CSP is parsed into one directive per line, and a long directive
    // collapses behind a Show full toggle.
    await expect(headersTab.locator(".csp-directive").first()).toBeVisible();
    await expect(headersTab.locator(".header-long").first()).toBeVisible();
    await headersTab.locator("#header-search").fill("cache-control");
    await expect(headersTab).toContainText("cache-control");
    await expect(headersTab).not.toContainText("content-security-policy");
    await expect(headersTab).toContainText("Security headers");
    await headersTab.locator("#header-search").fill("zzz-no-such-header");
    await expect(headersTab).toContainText("No headers match");
  });

  test("inspection updates the address bar and a shared link auto-runs", async ({ page }) => {
    await page.goto("/");
    await page.locator("#url").fill("https://example.com");
    await page.locator("#inspect-btn").click();
    await expect(page.locator("#r-status")).toHaveText("200", { timeout: 20000 });
    await expect(page).toHaveURL(/\/\?url=https%3A%2F%2Fexample\.com&method=GET/);
    await page.goto("/?url=https%3A%2F%2Fexample.com&method=GET");
    await expect(page.locator("#url")).toHaveValue("https://example.com");
    await expect(page.locator("#method")).toHaveValue("GET");
    await expect(page.locator("#r-status")).toHaveText("200", { timeout: 20000 });
  });

  test("TLS tab shows certificate issuer and expiry from Certificate Transparency", async ({ page }) => {
    await page.goto("/");
    await page.locator("#url").fill("https://example.com");
    await page.locator("#inspect-btn").click();
    await expect(page.locator("#r-status")).toHaveText("200", { timeout: 20000 });
    await page.locator(".tab[data-tab='tls']").click();
    await expect(page.locator("#tab-tls")).toContainText("Issuer", { timeout: 30000 });
    await expect(page.locator("#tab-tls")).toContainText("Valid until");
    await expect(page.locator("#tab-tls")).toContainText("Valid, expires in");
    await expect(page.locator("#tab-tls")).toContainText("Certificate Transparency");
  });

  test("TLS tab flags an expired certificate", async ({ page }) => {
    await page.goto("/");
    await page.locator("#url").fill("https://expired.badssl.com/");
    await page.locator("#inspect-btn").click();
    // The fetch itself fails on the expired certificate, so the status is
    // an error, but the TLS tab still looks the certificate up.
    await expect(page.locator("#r-status")).toHaveText("error", { timeout: 30000 });
    await page.locator(".tab[data-tab='tls']").click();
    await expect(page.locator("#tab-tls")).toContainText("Expired", { timeout: 30000 });
  });

  test("timing shows only real bars with the Workers limit behind an info toggle", async ({ page }) => {
    await page.goto("/");
    await page.locator("#url").fill("https://example.com");
    await page.locator("#inspect-btn").click();
    await expect(page.locator("#r-status")).toHaveText("200", { timeout: 20000 });
    const waterfall = page.locator("#waterfall");
    await expect(waterfall).toContainText("TTFB");
    await expect(waterfall).toContainText("Download");
    await expect(waterfall).toContainText("Total");
    await expect(waterfall).not.toContainText("DNS");
    await expect(waterfall).not.toContainText("TLS");
    const note = page.locator(".timing-note");
    await expect(note.locator("summary")).toContainText("Why are DNS, TCP, and TLS not shown?");
    await expect(note.locator("p")).toBeHidden();
    await note.locator("summary").click();
    await expect(note.locator("p")).toBeVisible();
    await expect(note.locator("p")).toContainText("not exposed by Workers fetch");
  });

  test("recent inspections are expandable", async ({ page }) => {
    await page.goto("/");
    await page.locator("#url").fill("https://example.com");
    await page.locator("#inspect-btn").click();
    await expect(page.locator("#r-status")).toHaveText("200", { timeout: 20000 });
    const row = page.locator(".history-item").first();
    await expect(row).toBeVisible();
    await row.locator("summary").click();
    await expect(row.locator(".history-detail")).toContainText("Headers", { timeout: 10000 });
  });

  test("clear history empties the recent inspections", async ({ page }) => {
    await page.goto("/");
    await page.locator("#url").fill("https://example.com");
    await page.locator("#inspect-btn").click();
    await expect(page.locator("#r-status")).toHaveText("200", { timeout: 20000 });
    await expect(page.locator("#history")).toContainText("example.com");
    await page.locator("#clear-history").click();
    await expect(page.locator("#history")).not.toContainText("example.com");
  });

  test("webhook inbox creates, simulates, and shows expandable headers", async ({ page }) => {
    await page.goto("/");
    await page.locator("#mode-webhook").click();
    await page.locator("#create-inbox").click();
    await expect(page.locator("#inbox-url")).toContainText("/hook/");
    await page.locator("#simulate-hook").click();
    const item = page.locator(".hook-item").first();
    await expect(item).toBeVisible();
    // A simulated request is a test, not a live one, and the newest request
    // auto-expands, so it is already open without a click.
    await expect(item).toContainText("Test (from this page)");
    await expect(item).toHaveJSProperty("open", true);
    await item.locator("summary").click();
    await expect(item).toHaveJSProperty("open", false);
    await item.locator("summary").click();
    await expect(item).toHaveJSProperty("open", true);
    await expect(item).toContainText("Headers");
    await expect(item).toContainText("content-type");
  });

  test("webhook inbox shows new requests live without clicking Refresh", async ({ page }) => {
    await page.goto("/");
    await page.locator("#mode-webhook").click();
    await page.locator("#create-inbox").click();
    await expect(page.locator("#inbox-url")).toContainText("/hook/");
    await expect(page.locator("#hook-live")).toContainText("Live");
    await page.locator("#simulate-hook").click();
    await expect(page.locator(".hook-item")).toHaveCount(1);
    const first = page.locator(".hook-item").first();
    // The newest request auto-expands, so only click it open if needed.
    if (!(await first.evaluate((el: HTMLDetailsElement) => el.open))) {
      await first.locator("summary").click();
    }
    await expect(first).toHaveJSProperty("open", true);
    const endpoint = (await page.locator("#inbox-url").textContent()) || "";
    const posted = await page.request.post(endpoint, { data: { event: "poll-test" } });
    expect(posted.ok()).toBeTruthy();
    // No Refresh click here: the 3 second poll must pick the new request up.
    await expect(page.locator(".hook-item")).toHaveCount(2, { timeout: 10000 });
    // The real request is labelled, the newest one carries a New badge and
    // auto-expands, and the item opened before the poll stays open.
    await expect(page.locator(".hook-item").first()).toContainText("Real request");
    await expect(page.locator(".hook-item").first()).toContainText("New");
    await expect(page.locator(".hook-item").first()).toHaveJSProperty("open", true);
    await expect(page.locator(".hook-item").nth(1)).toHaveJSProperty("open", true);
    await expect(page.locator("#hook-status")).toContainText("Listening, 2 requests");
  });

  test("webhook inbox uses one expiry format and shows content type and size once", async ({ page }) => {
    await page.goto("/");
    await page.locator("#mode-webhook").click();
    await page.locator("#create-inbox").click();
    await expect(page.locator("#inbox-url")).toContainText("/hook/");
    await page.locator("#simulate-hook").click();
    const item = page.locator(".hook-item").first();
    await expect(item).toBeVisible();
    // One expiry format: the status line and the inbox meta line both read
    // "in Xh Ym", never "1d 0h" on one and "23h 59m" on the other.
    await expect(page.locator("#hook-status")).toContainText(/expires in \d+h \d+m/);
    await expect(page.locator("#inbox-meta")).toContainText(/expires in \d+h \d+m/);
    await expect(page.locator("#inbox")).not.toContainText("1d ");
    // The row header shows only the time; content type and size live only
    // in the "From ..." summary line.
    const meta = item.locator(".hook-meta");
    await expect(meta).not.toContainText("application/json");
    await expect(meta).not.toContainText("·");
    const summary = item.locator(".hook-summary");
    await expect(summary).toContainText("application/json");
    await expect(summary).toContainText(/ \d+(\.\d+)? (B|KB)/);
  });

  test("webhook request shows query table, pretty body, split headers, and redacted cookie", async ({ page }) => {
    await page.goto("/");
    await page.locator("#mode-webhook").click();
    await page.locator("#create-inbox").click();
    await expect(page.locator("#inbox-url")).toContainText("/hook/");
    await expect(page.locator("#inbox")).toContainText("Anyone with this URL can read requests, do not send production secrets.");
    const endpoint = (await page.locator("#inbox-url").textContent()) || "";
    const posted = await page.request.post(endpoint.trim() + "?source=ux-review&x=1", {
      data: '{"event":"ping","n":1}',
      headers: { "content-type": "application/json", cookie: "cf_clearance=secret-value", "x-forwarded-for": "203.0.113.7", "x-custom-sender": "yes" },
    });
    expect(posted.ok()).toBeTruthy();
    const item = page.locator(".hook-item").first();
    await expect(item).toBeVisible({ timeout: 10000 });
    await expect(item).toContainText("Real request");
    // The query string is its own table now, not dropped.
    await expect(item.locator(".hook-query")).toContainText("source");
    await expect(item.locator(".hook-query")).toContainText("ux-review");
    // Sender IP, content type, and size in the summary line.
    await expect(item).toContainText("From 203.0.113.7");
    // Sender headers shown, infrastructure headers collapsed.
    await expect(item).toContainText("x-custom-sender: yes");
    const infra = item.locator("details", { hasText: "Infrastructure headers" });
    await expect(infra).toHaveJSProperty("open", false);
    await expect(infra).toContainText("x-forwarded-for");
    // The cookie value is redacted in the display.
    await expect(item).not.toContainText("secret-value");
    await expect(item).toContainText("cookie: [redacted]");
    // Pretty body is indented JSON, Raw is the exact compact body.
    await expect(item.locator(".body-pretty")).toContainText('"event": "ping"');
    await item.locator("[data-body-tab='raw']").click();
    await expect(item.locator(".body-raw")).toHaveText('{"event":"ping","n":1}');
    await expect(item.locator(".body-raw")).toBeVisible();
    await expect(item.locator(".body-pretty")).toBeHidden();
  });

  test("webhook requests can be filtered, deleted, and cleared", async ({ page }) => {
    await page.goto("/");
    await page.locator("#mode-webhook").click();
    await page.locator("#create-inbox").click();
    await expect(page.locator("#inbox-url")).toContainText("/hook/");
    await page.locator("#simulate-hook").click();
    await expect(page.locator(".hook-item")).toHaveCount(1);
    await expect(page.locator("#hook-count")).toHaveText("1 request");
    const endpoint = (await page.locator("#inbox-url").textContent()) || "";
    const got = await page.request.get(endpoint.trim());
    expect(got.ok()).toBeTruthy();
    await expect(page.locator(".hook-item")).toHaveCount(2, { timeout: 10000 });
    await expect(page.locator("#hook-count")).toHaveText("2 requests");
    await page.locator("#hook-method-filter").selectOption("GET");
    await expect(page.locator(".hook-item")).toHaveCount(1);
    await expect(page.locator("#hook-count")).toHaveText("1 of 2 requests");
    await page.locator("#hook-method-filter").selectOption("all");
    await expect(page.locator(".hook-item")).toHaveCount(2);
    await page.locator(".hook-item").first().locator("[data-action='delete-request']").click();
    await expect(page.locator(".hook-item")).toHaveCount(1, { timeout: 10000 });
    page.on("dialog", (d) => d.accept());
    await page.locator("#hook-clear-all").click();
    await expect(page.locator(".hook-item")).toHaveCount(0, { timeout: 10000 });
    await expect(page.locator("#hook-count")).toHaveText("0 requests");
  });

  test("webhook endpoint wraps at 390px and expiry reads as relative time", async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto("/");
    await page.locator("#mode-webhook").click();
    await page.locator("#create-inbox").click();
    await expect(page.locator("#inbox-url")).toContainText("/hook/");
    const box = await page.locator("#inbox-url").boundingBox();
    expect(box).not.toBeNull();
    expect(box!.width).toBeLessThanOrEqual(390);
    await expect(page.locator("#inbox-meta")).toContainText(/expires in \d+[hdm]/);
    await page.locator("#recent-inboxes summary").click();
    await expect(page.locator("label[for='open-inbox-id']")).toBeVisible();
    const id = ((await page.locator("#inbox-url").textContent()) || "").split("/hook/")[1].trim();
    await expect(page.locator("#inbox-list")).toContainText("Expires in");
    await expect(page.locator(`[aria-label='Open inbox ${id}']`)).toBeVisible();
  });

  test("webhook create shows the endpoint, try-it snippets, and status line", async ({ page }) => {
    await page.goto("/");
    await page.locator("#mode-webhook").click();
    await page.locator("#create-inbox").click();
    await expect(page.locator("#inbox-url")).toContainText("/hook/");
    await expect(page.locator("#endpoint-row")).toHaveClass(/endpoint-highlight/);
    await expect(page.locator("#copy-inbox")).toBeVisible();
    await expect(page.locator("#copy-inbox")).toHaveText("Copy endpoint");
    await expect(page.locator("#try-it")).toBeVisible();
    const endpoint = (await page.locator("#inbox-url").textContent()) || "";
    await expect(page.locator("#try-snippet")).toContainText(endpoint.trim());
    await expect(page.locator("#try-snippet")).toContainText("curl -X POST");
    await page.locator(".try-tab[data-snippet='node']").click();
    await expect(page.locator("#try-snippet")).toContainText("fetch(");
    await page.locator(".try-tab[data-snippet='python']").click();
    await expect(page.locator("#try-snippet")).toContainText("requests.post(");
    await expect(page.locator("#try-it")).toContainText("GitHub: Settings > Webhooks > Payload URL");
    await expect(page.locator("#hook-status")).toContainText("Listening, 0 requests, expires in");
    // My inboxes and Open by ID live in the collapsed Recent inboxes
    // section at the bottom, not above the current inbox.
    await expect(page.locator("#open-inbox-id")).toBeHidden();
    await page.locator("#recent-inboxes summary").click();
    await expect(page.locator("#open-inbox-id")).toBeVisible();
  });

  test("webhook inbox is reopenable after reload and via ?inbox=", async ({ page }) => {
    await page.goto("/");
    await page.locator("#mode-webhook").click();
    await page.locator("#create-inbox").click();
    await expect(page.locator("#inbox-url")).toContainText("/hook/");
    const endpoint = (await page.locator("#inbox-url").textContent()) || "";
    const id = endpoint.split("/hook/")[1].trim();
    expect(id.length).toBeGreaterThan(0);
    await page.locator("#simulate-hook").click();
    await expect(page.locator(".hook-item").first()).toBeVisible();
    await page.reload();
    await page.locator("#mode-webhook").click();
    await page.locator("#recent-inboxes summary").click();
    await expect(page.locator("#inbox-list")).toContainText(id);
    await page.goto(`/?inbox=${id}`);
    await expect(page.locator("#webhook-pane")).toBeVisible();
    await expect(page.locator("#inspect-pane")).toBeHidden();
    await expect(page.locator("#inbox-url")).toContainText(`/hook/${id}`);
    await expect(page.locator(".hook-item").first()).toBeVisible();
    await expect(page.locator(".hook-item").first()).toContainText("POST");
  });

  test("recent inspections hide in webhook mode and show in inspect mode", async ({ page }) => {
    await page.goto("/");
    await expect(page.locator("#history-section")).toBeVisible();
    await page.locator("#mode-webhook").click();
    await expect(page.locator("#history-section")).toBeHidden();
    await expect(page.locator("#webhook-pane")).toBeVisible();
    await page.locator("#mode-inspect").click();
    await expect(page.locator("#history-section")).toBeVisible();
    await expect(page.locator("#inspect-pane")).toBeVisible();
  });

  test("webhook inbox opens from the Open by ID box", async ({ page }) => {
    await page.goto("/");
    await page.locator("#mode-webhook").click();
    await page.locator("#create-inbox").click();
    await expect(page.locator("#inbox-url")).toContainText("/hook/");
    const endpoint = (await page.locator("#inbox-url").textContent()) || "";
    const id = endpoint.split("/hook/")[1].trim();
    await page.locator("#simulate-hook").click();
    await expect(page.locator(".hook-item").first()).toBeVisible();
    await page.reload();
    await page.locator("#mode-webhook").click();
    await page.locator("#recent-inboxes summary").click();
    await page.locator("#open-inbox-id").fill(id);
    await page.locator("#open-inbox").click();
    await expect(page.locator("#inbox-url")).toContainText(`/hook/${id}`);
    await expect(page.locator(".hook-item").first()).toBeVisible();
    await expect(page.locator(".hook-item").first()).toContainText("POST");
  });

  test("@api-new demo cookies returns two separate set-cookie values", async () => {
    const ctx = await api();
    const res = await inspect(ctx, { method: "GET", url: `${baseURL}/demo/cookies`, followRedirects: true, timeoutMs: 10000 });
    expect(res.status(), await res.text()).toBe(200);
    const data = await res.json();
    expect(data.status).toBe(200);
    expect(data.cookies).toHaveLength(2);
    expect(data.cookies.join("\n")).toContain("demo=ok");
    expect(data.cookies.join("\n")).toContain("tracking=abc");
    await ctx.dispose();
  });

  test("status explanation shows for a 404 and hides for a 200", async ({ page }) => {
    await page.goto("/");
    await page.locator("#url").fill(`${baseURL}/demo/404`);
    await page.locator("#inspect-btn").click();
    await expect(page.locator("#r-status")).toHaveText("404", { timeout: 20000 });
    const explain = page.locator("#r-status-explain");
    await expect(explain).toBeVisible();
    await expect(explain).toContainText("Not found: nothing lives at this URL.");
    await page.locator("#url").fill(`${baseURL}/demo/200`);
    await page.locator("#inspect-btn").click();
    await expect(page.locator("#r-status")).toHaveText("200", { timeout: 20000 });
    await expect(explain).toBeHidden();
  });

  test("cookies tab parses set-cookie flags and warns on missing ones", async ({ page }) => {
    await page.goto("/");
    await page.locator("#url").fill(`${baseURL}/demo/cookies`);
    await page.locator("#inspect-btn").click();
    await expect(page.locator("#r-status")).toHaveText("200", { timeout: 20000 });
    await page.locator(".tab[data-tab='cookies']").click();
    const tab = page.locator("#tab-cookies");
    await expect(tab).toContainText("Warning: tracking is missing HttpOnly, Secure, SameSite.");
    await expect(tab.locator("thead")).toContainText("HttpOnly");
    const demoRow = tab.locator("tr", { hasText: "demo" });
    await expect(demoRow).toContainText("Yes");
    await expect(demoRow).toContainText("Lax");
    await expect(tab.locator("tr", { hasText: "tracking" })).toContainText("Missing");
    await expect(tab).toContainText("HttpOnly keeps JavaScript from reading the cookie");
  });

  test("subdomains tab filters, copies all, and exports", async ({ page }) => {
    await page.goto("/");
    await page.locator("#url").fill("https://example.com");
    await page.locator("#inspect-btn").click();
    await expect(page.locator("#r-status")).toHaveText("200", { timeout: 20000 });
    await page.locator(".tab[data-tab='subdomains']").click();
    const tab = page.locator("#tab-subdomains");
    await expect(tab.locator("#subdomain-filter")).toBeVisible({ timeout: 30000 });
    await expect(tab.locator("#subdomain-copy-all")).toBeVisible();
    await expect(tab.locator("#subdomain-export")).toBeVisible();
    await expect(tab).toContainText("only subdomains with a TLS certificate appear");
    await expect(tab).toContainText("www.example.com", { timeout: 30000 });
    await tab.locator("#subdomain-filter").fill("www");
    await expect(tab).toContainText("www.example.com");
    await tab.locator("#subdomain-filter").fill("zzz-no-such-subdomain");
    await expect(tab).toContainText("No subdomains match");
    await tab.locator("#subdomain-filter").fill("");
    await tab.locator("#subdomain-copy-all").click();
    await expect(tab.locator("#subdomain-copy-msg")).toHaveText(/Copied \d+ subdomains\./);
    const download = page.waitForEvent("download");
    await tab.locator("#subdomain-export").click();
    const dl = await download;
    expect(dl.suggestedFilename()).toBe("subdomains-example.com.txt");
  });

  test("import from cURL fills method, headers, and body", async ({ page }) => {
    await page.goto("/");
    await page.locator("#curl-input").fill(`curl -X POST 'https://example.com/api' -H 'Content-Type: application/json' -H 'X-Test: yes' --data '{"a":1}'`);
    await page.locator("#curl-import-btn").click();
    await expect(page.locator("#method")).toHaveValue("POST");
    await expect(page.locator("#url")).toHaveValue("https://example.com/api");
    await expect(page.locator("#headers")).toHaveValue("Content-Type: application/json\nX-Test: yes");
    await expect(page.locator("#body")).toHaveValue('{"a":1}');
    await expect(page.locator("#curl-import-msg")).toContainText("Imported POST https://example.com/api.");
    // No -X, but with data, curl defaults to POST.
    await page.locator("#curl-input").fill("curl https://example.com/submit -d 'x=1'");
    await page.locator("#curl-import-btn").click();
    await expect(page.locator("#method")).toHaveValue("POST");
    await expect(page.locator("#url")).toHaveValue("https://example.com/submit");
    await expect(page.locator("#body")).toHaveValue("x=1");
    // A paste with no URL at all reports the problem instead of guessing.
    await page.locator("#curl-input").fill("not a curl command at all");
    await page.locator("#curl-import-btn").click();
    await expect(page.locator("#curl-import-msg")).toContainText("Could not find a URL");
  });

  test("@api-new dns lookup returns A, AAAA, CNAME, MX, and TXT records", async () => {
    const ctx = await api();
    const res = await ctx.get(`${baseURL}/api/dns?host=example.com`);
    expect(res.status(), await res.text()).toBe(200);
    const data = await res.json();
    expect(data.host).toBe("example.com");
    expect(Array.isArray(data.records.a)).toBe(true);
    expect(data.records.a.length).toBeGreaterThan(0);
    for (const ip of data.records.a) expect(ip).toMatch(/^\d+\.\d+\.\d+\.\d+$/);
    expect(Array.isArray(data.records.aaaa)).toBe(true);
    expect(Array.isArray(data.records.cname)).toBe(true);
    expect(Array.isArray(data.records.mx)).toBe(true);
    expect(Array.isArray(data.records.txt)).toBe(true);
    expect(data.totalFound).toBeGreaterThan(0);
    expect(typeof data.note).toBe("string");
    const bad = await ctx.get(`${baseURL}/api/dns?host=not-a-domain`);
    expect(bad.status()).toBe(400);
    const local = await ctx.get(`${baseURL}/api/dns?host=localhost`);
    expect(local.status()).toBe(400);
    const missing = await ctx.get(`${baseURL}/api/dns`);
    expect(missing.status()).toBe(400);
    await ctx.dispose();
  });

  test("@api-new dns lookup of an unresolvable host says so instead of returning empty records", async () => {
    const ctx = await api();
    const res = await ctx.get(`${baseURL}/api/dns?host=this-host-does-not-exist-xyz.example.com`);
    expect(res.status()).toBe(404);
    const data = await res.json();
    expect(data.error).toMatch(/No DNS records found/);
    await ctx.dispose();
  });

  test("@api-new inspect reports compression and no HTTP version", async () => {
    const ctx = await api();
    const res = await inspect(ctx, { method: "GET", url: `${baseURL}/demo/200`, followRedirects: true, timeoutMs: 10000 });
    expect(res.status()).toBe(200);
    const data = await res.json();
    expect(data.transport).toBeDefined();
    expect(data.transport.httpVersion).toBeNull();
    expect(data.transport.httpVersionNote).toMatch(/does not expose the HTTP version/);
    await ctx.dispose();
  });

  test("@api-new demo big returns a body over the 200 KB cap", async () => {
    const ctx = await api();
    const res = await ctx.get(`${baseURL}/demo/big`);
    expect(res.status()).toBe(200);
    const text = await res.text();
    expect(text.length).toBeGreaterThan(200 * 1024);
    await ctx.dispose();
  });

  test("DNS tab shows A records after inspect", async ({ page }) => {
    await page.goto("/");
    await page.locator("#url").fill("https://example.com");
    await page.locator("#inspect-btn").click();
    await expect(page.locator("#r-status")).toHaveText("200", { timeout: 20000 });
    await page.locator(".tab[data-tab='dns']").click();
    const tab = page.locator("#tab-dns");
    await expect(tab).toContainText("DNS records", { timeout: 30000 });
    await expect(tab).toContainText("Cloudflare DNS-over-HTTPS");
    await expect(tab).toContainText(/A \(\d+\)/);
  });

  test("compare diffs two inspections from history and highlights what changed", async ({ page }) => {
    await page.goto("/");
    await page.locator("#url").fill(`${baseURL}/demo/200`);
    await page.locator("#inspect-btn").click();
    await expect(page.locator("#r-status")).toHaveText("200", { timeout: 20000 });
    await page.locator("#url").fill(`${baseURL}/demo/404`);
    await page.locator("#inspect-btn").click();
    await expect(page.locator("#r-status")).toHaveText("404", { timeout: 20000 });
    await expect(page.locator("#compare-a option")).toHaveCount(2);
    await expect(page.locator("#compare-b option")).toHaveCount(2);
    await page.locator("#compare-btn").click();
    const result = page.locator("#compare-result");
    await expect(result).toContainText("difference");
    expect(await result.locator(".diff-changed").count()).toBeGreaterThan(0);
    await expect(result).toContainText("200");
    await expect(result).toContainText("404");
  });

  test("JSON body shows a pretty viewer with a Raw toggle", async ({ page }) => {
    await page.goto("/");
    await page.locator("#url").fill(`${baseURL}/demo/200`);
    await page.locator("#inspect-btn").click();
    await expect(page.locator("#r-status")).toHaveText("200", { timeout: 20000 });
    await page.locator(".tab[data-tab='body']").click();
    const tab = page.locator("#tab-body");
    await expect(tab.locator(".body-json-pretty")).toContainText('"demo": "ok"');
    await tab.locator('[data-json-tab="raw"]').click();
    await expect(tab.locator(".body-json-raw")).toBeVisible();
    await expect(tab.locator(".body-json-pretty")).toBeHidden();
    await tab.locator('[data-json-tab="pretty"]').click();
    await expect(tab.locator(".body-json-pretty")).toBeVisible();
  });

  test("truncated marker and transport line show in the Body tab", async ({ page }) => {
    await page.goto("/");
    await page.locator("#url").fill(`${baseURL}/demo/big`);
    await page.locator("#inspect-btn").click();
    await expect(page.locator("#r-status")).toHaveText("200", { timeout: 20000 });
    await page.locator(".tab[data-tab='body']").click();
    const tab = page.locator("#tab-body");
    await expect(tab).toContainText("Body truncated: showing the first 200 KB of the response.");
    await expect(tab).toContainText("HTTP version: not exposed by Workers fetch.");
    await expect(tab).toContainText("Compression:");
  });

  test("Ctrl+Enter inspects from the URL field", async ({ page }) => {
    await page.goto("/");
    await page.locator("#url").fill(`${baseURL}/demo/200`);
    await page.locator("#url").press("Control+Enter");
    await expect(page.locator("#r-status")).toHaveText("200", { timeout: 20000 });
  });

  test("copy as fetch and copy as Python show the snippet", async ({ page }) => {
    await page.goto("/");
    await page.locator("#url").fill("https://example.com");
    await page.locator("#inspect-btn").click();
    await expect(page.locator("#r-status")).toHaveText("200", { timeout: 20000 });
    await page.locator("#copy-fetch").click();
    await expect(page.locator("#copy-msg")).toHaveText(/Copied as fetch\.|fetch\("https:\/\/example\.com"/);
    await page.locator("#copy-python").click();
    await expect(page.locator("#copy-msg")).toHaveText(/Copied as Python\.|import requests/);
  });
});
