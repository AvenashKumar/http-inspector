import { test, expect, request } from "@playwright/test";

// The security headers checker page. The grading rules themselves are
// covered without a browser in test/headers-grade.test.mjs; this file covers
// what only a browser can prove: the page is served at its clean URL, the
// form is wired to POST /api/inspect, a grade and a fix snippet render, and
// the theme toggle and share links work.
const baseURL = process.env.E2E_BASE_URL || "https://http.avenash-kumar.com";
const proxyServer = process.env.HTTPS_PROXY || process.env.https_proxy;
const api = () => request.newContext(proxyServer && !baseURL.includes("localhost") ? { proxy: { server: proxyServer } } : {});

test.describe("Security headers checker", () => {
  test("the page loads at its clean URL with its own SEO metadata and FAQ", async ({ page }) => {
    const response = await page.goto("/security-headers-checker");
    expect(response?.status()).toBe(200);
    await expect(page).toHaveTitle(/Security Headers Checker/);
    await expect(page.locator("h1")).toContainText("Security headers checker");
    await expect(page.locator('link[rel="canonical"]')).toHaveAttribute("href", "https://http.avenash-kumar.com/security-headers-checker");
    await expect(page.locator('meta[property="og:title"]')).toHaveCount(1);
    // Indexable text, not an empty shell that fills in with JavaScript.
    await expect(page.locator(".headers-table")).toContainText("Content-Security-Policy");
    await expect(page.locator(".faq-item")).toHaveCount(6);
    const ld = JSON.parse((await page.locator('script[type="application/ld+json"]').textContent()) || "{}");
    expect(ld["@graph"].map((x: { "@type": string }) => x["@type"])).toEqual(["WebApplication", "FAQPage"]);
    // The schema has to describe the FAQ a visitor can actually read.
    expect(ld["@graph"][1].mainEntity).toHaveLength(6);
  });

  test("the demo page grades F and shows a fix for every platform", async ({ page }) => {
    await page.goto("/security-headers-checker");
    await page.getByRole("button", { name: "A demo page with no security headers" }).click();
    await expect(page.locator(".grade-letter")).toHaveText("F", { timeout: 20_000 });
    await expect(page.locator(".grade-check")).toHaveCount(6);
    await expect(page.locator("#grade-result")).toContainText("Content-Security-Policy");
    // Cloudflare Workers is the default, and the CSP warning travels with it.
    await expect(page.locator("#fix-snippet")).toContainText("withSecurityHeaders");
    await expect(page.locator("#fix-snippet")).toContainText("Report-Only first");
    await page.getByRole("button", { name: "nginx" }).click();
    await expect(page.locator("#fix-snippet")).toContainText('add_header X-Content-Type-Options "nosniff" always;');
    await page.getByRole("button", { name: "Apache" }).click();
    await expect(page.locator("#fix-snippet")).toContainText("Header always set");
    await page.getByRole("button", { name: "Express" }).click();
    await expect(page.locator("#fix-snippet")).toContainText("res.setHeader");
  });

  test("a shared check link re-runs, and a bare domain works", async ({ page }) => {
    await page.goto(`/security-headers-checker?url=${encodeURIComponent(`${baseURL}/demo/headers`)}`);
    await expect(page.locator(".grade-letter")).toHaveText("F", { timeout: 20_000 });
    await expect(page.locator("#checker-url")).toHaveValue(`${baseURL}/demo/headers`);
    await expect(page.getByRole("link", { name: "Open the full inspection" })).toHaveAttribute("href", /\?url=/);
    await page.locator("#checker-url").fill("example.com");
    await page.getByRole("button", { name: "Check headers" }).click();
    await expect(page.locator(".grade-url")).toContainText("example.com", { timeout: 20_000 });
    await expect(page.locator(".grade-letter")).toHaveText(/^[ABCDF]$/);
  });

  test("the checker explains that it cannot grade its own host", async ({ page }) => {
    // A Worker cannot fetch its own custom domain, and an in-process copy
    // would miss Cloudflare's HSTS, so the honest answer is an explanation
    // plus the curl command rather than a wrong grade.
    await page.goto("/security-headers-checker");
    await page.locator("#checker-url").fill(`${baseURL}/`);
    await page.getByRole("button", { name: "Check headers" }).click();
    await expect(page.locator("#checker-error")).toContainText("cannot grade its own host");
    await expect(page.locator("#checker-error")).toContainText("curl -sI");
  });

  test("a private address is refused by the same SSRF check the inspector uses", async ({ page }) => {
    await page.goto("/security-headers-checker");
    await page.locator("#checker-url").fill("http://127.0.0.1/");
    await page.getByRole("button", { name: "Check headers" }).click();
    await expect(page.locator("#checker-error")).toBeVisible();
    await expect(page.locator("#checker-error")).toContainText(/Private|blocked/i);
    await expect(page.locator(".grade-letter")).toHaveCount(0);
  });

  test("the theme toggle is visible, switches, and is remembered", async ({ page }) => {
    await page.goto("/security-headers-checker");
    await page.locator("#theme-dark").click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    await page.reload();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    await page.locator("#theme-light").click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  });

  test("checks are not stored in the browser", async ({ page }) => {
    await page.goto("/security-headers-checker");
    await page.getByRole("button", { name: "A demo page with no security headers" }).click();
    await expect(page.locator(".grade-letter")).toHaveText("F", { timeout: 20_000 });
    const keys = await page.evaluate(() => Object.keys(localStorage));
    // The theme is the only thing this page may keep.
    expect(keys.filter((k) => k !== "http-inspector-theme")).toEqual([]);
  });

  test("@api sitemap and robots cover the site and keep inboxes out", async () => {
    const ctx = await api();
    const sitemap = await ctx.get(`${baseURL}/sitemap.xml`);
    expect(sitemap.status()).toBe(200);
    const xml = await sitemap.text();
    expect(xml).toContain("<loc>https://http.avenash-kumar.com/</loc>");
    expect(xml).toContain("<loc>https://http.avenash-kumar.com/security-headers-checker</loc>");
    expect(xml).not.toContain("/hook/");
    const robots = await ctx.get(`${baseURL}/robots.txt`);
    expect(robots.status()).toBe(200);
    const text = await robots.text();
    expect(text).toContain("Sitemap: https://http.avenash-kumar.com/sitemap.xml");
    expect(text).toContain("Disallow: /hook/");
    expect(text).toContain("Disallow: /api/");
    await ctx.dispose();
  });

  test("the homepage links to the checker", async ({ page }) => {
    await page.goto("/");
    const links = page.locator('a[href="/security-headers-checker"]');
    expect(await links.count()).toBeGreaterThanOrEqual(2);
  });
});
