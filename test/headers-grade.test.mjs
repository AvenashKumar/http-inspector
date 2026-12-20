// Unit tests for the security headers grading logic. They use the built-in
// Node test runner, so there is no new dependency: npm run test:unit.
// The browser behavior (page loads, form, snippet tabs) is covered by
// e2e/security-headers.spec.ts, which runs in CI.
import test from "node:test";
import assert from "node:assert/strict";
// The page loads headers-grade.js as a classic script that sets a global,
// so the tests import it for that same side effect. One copy of the logic.
import "../public/headers-grade.js";

const { gradeHeaders, gradeFor, fixSnippet, PLATFORMS } = globalThis.HeadersGrade;

const h = (name, value) => ({ name, value });
const check = (result, id) => result.checks.find((c) => c.id === id);

// The headers this site itself sends (src/index.ts plus Cloudflare's HSTS),
// which makes a good real-world passing case rather than an invented one.
const OWN_SITE = [
  h("content-security-policy", "default-src 'self'; script-src 'self' 'sha256-Bx91BCSPVG4lXxxNb9r5UlxxTJy2jfGvUtK9GcHcvd8='; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"),
  h("strict-transport-security", "max-age=15552000; includeSubDomains; preload"),
  h("x-frame-options", "DENY"),
  h("referrer-policy", "no-referrer"),
  h("permissions-policy", "camera=(), microphone=(), geolocation=()"),
  h("x-content-type-options", "nosniff"),
];

test("this site's own headers score 100 and grade A", () => {
  const r = gradeHeaders(OWN_SITE, { finalUrl: "https://http.avenash-kumar.com/" });
  assert.equal(r.score, 100);
  assert.equal(r.grade, "A");
  assert.deepEqual(r.counts, { pass: 6, warn: 0, fail: 0 });
  assert.equal(fixSnippet("cloudflare", r.checks), "");
});

test("unsafe-inline in style-src alone does not fail the CSP check", () => {
  const r = gradeHeaders(OWN_SITE, { finalUrl: "https://example.com/" });
  assert.equal(check(r, "csp").status, "pass");
});

test("no security headers at all grades F with a fix for every check", () => {
  const r = gradeHeaders([h("content-type", "text/html"), h("server", "nginx")], { finalUrl: "https://example.com/" });
  assert.equal(r.score, 0);
  assert.equal(r.grade, "F");
  assert.equal(r.counts.fail, 6);
  assert.ok(r.checks.every((c) => c.fix && c.fix.value));
});

test("grade boundaries", () => {
  assert.equal(gradeFor(100), "A");
  assert.equal(gradeFor(90), "A");
  assert.equal(gradeFor(89), "B");
  assert.equal(gradeFor(75), "B");
  assert.equal(gradeFor(60), "C");
  assert.equal(gradeFor(40), "D");
  assert.equal(gradeFor(39), "F");
  assert.equal(gradeFor(0), "F");
});

test("a missing CSP costs more than a missing Permissions-Policy", () => {
  const withoutCsp = gradeHeaders(OWN_SITE.filter((x) => x.name !== "content-security-policy"), { finalUrl: "https://example.com/" });
  const withoutPermissions = gradeHeaders(OWN_SITE.filter((x) => x.name !== "permissions-policy"), { finalUrl: "https://example.com/" });
  // Losing the CSP also loses frame-ancestors, but X-Frame-Options is still
  // there, so frame protection should keep passing on its own.
  assert.equal(check(withoutCsp, "frame").status, "pass");
  assert.ok(withoutCsp.score < withoutPermissions.score);
});

test("CSP frame-ancestors counts as frame protection without X-Frame-Options", () => {
  const r = gradeHeaders([h("content-security-policy", "default-src 'self'; frame-ancestors 'none'")], { finalUrl: "https://example.com/" });
  assert.equal(check(r, "frame").status, "pass");
});

test("frame-ancestors * and ALLOW-FROM are warnings, a junk XFO value fails", () => {
  assert.equal(check(gradeHeaders([h("content-security-policy", "default-src 'self'; frame-ancestors *")], {}), "frame").status, "warn");
  assert.equal(check(gradeHeaders([h("x-frame-options", "ALLOW-FROM https://example.com")], {}), "frame").status, "warn");
  assert.equal(check(gradeHeaders([h("x-frame-options", "SAME-ORIGIN")], {}), "frame").status, "fail");
});

test("a report-only CSP is a warning, not a pass", () => {
  const r = gradeHeaders([h("content-security-policy-report-only", "default-src 'self'")], { finalUrl: "https://example.com/" });
  assert.equal(check(r, "csp").status, "warn");
  assert.equal(check(r, "csp").points, 12.5);
});

test("inline scripts and eval weaken a CSP, a nonce excuses unsafe-inline", () => {
  const inline = gradeHeaders([h("content-security-policy", "default-src 'self'; script-src 'self' 'unsafe-inline'")], {});
  assert.equal(check(inline, "csp").status, "warn");
  assert.match(check(inline, "csp").finding, /unsafe-inline/);
  const evalCsp = gradeHeaders([h("content-security-policy", "script-src 'self' 'unsafe-eval'")], {});
  assert.equal(check(evalCsp, "csp").status, "warn");
  const nonce = gradeHeaders([h("content-security-policy", "script-src 'nonce-abc123' 'unsafe-inline' 'strict-dynamic'")], {});
  assert.equal(check(nonce, "csp").status, "pass");
  const noScript = gradeHeaders([h("content-security-policy", "img-src 'self'; frame-ancestors 'none'")], {});
  assert.equal(check(noScript, "csp").status, "warn");
});

test("HSTS: short max-age warns, max-age=0 fails, plain HTTP is called out", () => {
  assert.equal(check(gradeHeaders([h("strict-transport-security", "max-age=300; includeSubDomains")], { finalUrl: "https://e.com/" }), "hsts").status, "warn");
  assert.equal(check(gradeHeaders([h("strict-transport-security", "max-age=31536000")], { finalUrl: "https://e.com/" }), "hsts").status, "warn");
  assert.equal(check(gradeHeaders([h("strict-transport-security", "max-age=0")], { finalUrl: "https://e.com/" }), "hsts").status, "fail");
  const http = gradeHeaders([h("strict-transport-security", "max-age=31536000; includeSubDomains")], { finalUrl: "http://e.com/" });
  assert.equal(check(http, "hsts").status, "warn");
  assert.match(check(http, "hsts").finding, /plain HTTP/);
});

test("referrer policy uses the last recognized value, like a browser", () => {
  assert.equal(check(gradeHeaders([h("referrer-policy", "no-referrer, strict-origin-when-cross-origin")], {}), "referrer").status, "pass");
  assert.equal(check(gradeHeaders([h("referrer-policy", "unsafe-url")], {}), "referrer").status, "warn");
  assert.equal(check(gradeHeaders([h("referrer-policy", "banana")], {}), "referrer").status, "fail");
});

test("header names are case insensitive and repeats are folded", () => {
  const r = gradeHeaders([h("X-Content-Type-Options", "nosniff"), h("Referrer-Policy", "no-referrer"), h("referrer-policy", "strict-origin")], {});
  assert.equal(check(r, "nosniff").status, "pass");
  assert.equal(check(r, "referrer").status, "pass");
});

test("junk input does not throw", () => {
  for (const input of [undefined, null, [], [null, {}, { name: "x" }, h("content-security-policy", ";;;")]]) {
    const r = gradeHeaders(input, {});
    assert.equal(r.checks.length, 6);
    assert.ok(r.score >= 0 && r.score <= 100);
  }
});

test("every platform snippet contains only the headers that need work", () => {
  const r = gradeHeaders(OWN_SITE.filter((x) => !["permissions-policy", "x-content-type-options"].includes(x.name)), { finalUrl: "https://example.com/" });
  for (const p of PLATFORMS) {
    const snippet = fixSnippet(p.id, r.checks);
    assert.match(snippet, /nosniff/, p.id);
    assert.match(snippet, /camera=\(\)/, p.id);
    assert.doesNotMatch(snippet, /max-age=31536000/, p.id + " should not repeat a passing HSTS");
  }
  assert.match(fixSnippet("nginx", r.checks), /add_header X-Content-Type-Options "nosniff" always;/);
  assert.match(fixSnippet("apache", r.checks), /Header always set/);
  assert.match(fixSnippet("express", r.checks), /res\.setHeader/);
  assert.match(fixSnippet("cloudflare", r.checks), /new Headers\(response\.headers\)/);
});

test("a CSP fix always carries the report-only warning", () => {
  const r = gradeHeaders([], { finalUrl: "https://example.com/" });
  for (const p of PLATFORMS) assert.match(fixSnippet(p.id, r.checks), /Report-Only first/, p.id);
});

test("snippets and findings never contain an em dash", () => {
  const r = gradeHeaders([], { finalUrl: "http://example.com/" });
  const text = PLATFORMS.map((p) => fixSnippet(p.id, r.checks)).join("\n") + r.checks.map((c) => c.why + c.finding).join("\n");
  assert.ok(!text.includes("\u2014"));
});
