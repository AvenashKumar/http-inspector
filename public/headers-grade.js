// Security headers grading, kept as pure functions with no DOM and no
// network, so the checker page and the unit tests (test/headers-grade.test.mjs)
// run exactly the same logic. The page fetches headers through the existing
// POST /api/inspect, which means this file never talks to the target itself
// and the SSRF checks in src/index.ts stay the only gate.
//
// Scoring is weighted out of 100, not a plain count of headers present,
// because a missing Content-Security-Policy matters more than a missing
// Permissions-Policy. A header that is present but weak (a short HSTS
// max-age, a CSP that still allows inline scripts) earns half its points and
// a plain-language note, rather than a pass it has not earned.

(function (root, factory) {
  // A plain global, because the page loads this as a classic script under
  // a strict CSP. The unit tests import the file for this same side effect,
  // which keeps one copy of the logic instead of a browser copy and a
  // Node copy that can drift apart.
  root.HeadersGrade = factory();
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  // Recommended values. These are deliberately conservative starters, not
  // values copied from any one site: HSTS does not ask for preload (that is
  // hard to undo), and the CSP is a starting point the page tells people to
  // test in report-only mode first.
  const FIXES = {
    "content-security-policy":
      "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: https:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
  };

  const CHECKS = [
    {
      id: "csp",
      label: "Content-Security-Policy",
      short: "CSP",
      points: 25,
      fixName: "content-security-policy",
      why: "Limits what the page can load and run, so an injected script has nowhere to come from. This is the strongest header here and also the easiest to break a site with, so it carries the most points and deserves a report-only trial first.",
    },
    {
      id: "hsts",
      label: "Strict-Transport-Security",
      short: "HSTS",
      points: 20,
      fixName: "strict-transport-security",
      why: "Tells browsers to only use HTTPS for this site, which blocks downgrade attacks on later visits. It only takes effect when the browser receives it over HTTPS.",
    },
    {
      id: "frame",
      label: "Frame protection",
      short: "X-Frame-Options",
      points: 15,
      fixName: "x-frame-options",
      why: "Stops other sites embedding this page in a frame, which blocks clickjacking. Either X-Frame-Options or a CSP frame-ancestors directive counts, because modern browsers honor both.",
    },
    {
      id: "nosniff",
      label: "X-Content-Type-Options",
      short: "X-Content-Type-Options",
      points: 15,
      fixName: "x-content-type-options",
      why: "Stops browsers guessing a content type, so an uploaded text file cannot be sniffed and run as a script.",
    },
    {
      id: "referrer",
      label: "Referrer-Policy",
      short: "Referrer-Policy",
      points: 10,
      fixName: "referrer-policy",
      why: "Limits what the browser sends in the Referer header when a visitor follows a link away, which keeps private URLs and tokens in paths from leaking to other sites.",
    },
    {
      id: "permissions",
      label: "Permissions-Policy",
      short: "Permissions-Policy",
      points: 15,
      fixName: "permissions-policy",
      why: "Switches off browser features the page does not need, like the camera and microphone, for the page itself and anything it embeds.",
    },
  ];

  function headerMap(headers) {
    const map = {};
    for (const h of headers || []) {
      if (!h || typeof h.name !== "string") continue;
      const name = h.name.toLowerCase().trim();
      // A repeated header can arrive as separate rows. Joining with a comma
      // matches how HTTP itself folds repeated fields, and the parsers below
      // are written to read that shape.
      map[name] = map[name] === undefined ? String(h.value ?? "") : map[name] + ", " + String(h.value ?? "");
    }
    return map;
  }

  function parseCsp(value) {
    const directives = {};
    for (const part of String(value || "").split(";")) {
      const tokens = part.trim().split(/\s+/).filter(Boolean);
      if (!tokens.length) continue;
      const name = tokens[0].toLowerCase();
      // First directive wins, which is what browsers do with a repeat.
      if (!(name in directives)) directives[name] = tokens.slice(1);
    }
    return directives;
  }

  // Each evaluator returns { status, finding, value } where status is
  // "pass", "warn" (present but weak, half points), or "fail" (missing,
  // disabled, or a value browsers ignore).
  function checkCsp(map) {
    const value = map["content-security-policy"];
    if (!value || !value.trim()) {
      if (map["content-security-policy-report-only"]) {
        return {
          status: "warn",
          value: map["content-security-policy-report-only"],
          finding: "Only a report-only policy is sent. That is a good trial step, but report-only blocks nothing, so the site is not protected yet. Promote the policy to Content-Security-Policy once the reports are clean.",
        };
      }
      return { status: "fail", value: null, finding: "No Content-Security-Policy. The browser will load and run whatever the page, or anything injected into it, asks for." };
    }
    const d = parseCsp(value);
    const script = d["script-src"] || d["default-src"];
    const problems = [];
    if (!script) {
      problems.push("neither script-src nor default-src is set, so scripts are not restricted at all");
    } else {
      const lower = script.map((t) => t.toLowerCase());
      const hasNonceOrHash = lower.some((t) => t.startsWith("'nonce-") || t.startsWith("'sha256-") || t.startsWith("'sha384-") || t.startsWith("'sha512-") || t === "'strict-dynamic'");
      // 'unsafe-inline' next to a nonce or hash is ignored by modern
      // browsers and kept only for old ones, so it is not flagged here.
      if (lower.includes("'unsafe-inline'") && !hasNonceOrHash) problems.push("scripts still allow 'unsafe-inline', which lets an injected inline script run and removes much of the protection");
      if (lower.includes("'unsafe-eval'")) problems.push("scripts allow 'unsafe-eval', which permits eval and similar string-to-code paths");
      if (lower.includes("*")) problems.push("scripts allow * (any origin), so the policy does not really limit where code comes from");
      if (lower.includes("data:")) problems.push("scripts allow data: URLs, which is another way for injected code to run");
    }
    if (problems.length) {
      return { status: "warn", value, finding: "A policy is enforced, but " + problems.join("; ") + "." };
    }
    return { status: "pass", value, finding: "A policy is enforced and script sources are restricted without inline scripts or eval." };
  }

  function checkHsts(map, finalUrl) {
    const value = map["strict-transport-security"];
    const isHttp = /^http:/i.test(String(finalUrl || ""));
    if (!value || !value.trim()) {
      return {
        status: "fail",
        value: null,
        finding: isHttp
          ? "No HSTS, and this URL answered over plain HTTP. Move the site to HTTPS first, then add the header, because browsers ignore HSTS sent over HTTP."
          : "No HSTS. A first visit, or a typed bare domain, can still be downgraded to plain HTTP.",
      };
    }
    const match = /max-age\s*=\s*"?(\d+)"?/i.exec(value);
    if (!match) return { status: "fail", value, finding: "The header is sent without a readable max-age, so browsers ignore it." };
    const maxAge = Number(match[1]);
    if (maxAge === 0) return { status: "fail", value, finding: "max-age=0 switches HSTS off and tells browsers to forget the policy." };
    const notes = [];
    if (isHttp) notes.push("it arrived over plain HTTP, where browsers ignore it, so it protects nothing until the site serves HTTPS");
    if (maxAge < 15552000) notes.push("max-age is " + maxAge + " seconds (under 180 days), which leaves a long gap between visits unprotected");
    if (!/includesubdomains/i.test(value)) notes.push("includeSubDomains is missing, so subdomains are not covered");
    if (notes.length) return { status: "warn", value, finding: "HSTS is sent, but " + notes.join("; ") + "." };
    return { status: "pass", value, finding: "HSTS is sent with a long max-age and includeSubDomains." + (/preload/i.test(value) ? " The preload directive is present too." : "") };
  }

  function checkFrame(map) {
    const csp = parseCsp(map["content-security-policy"] || "");
    const ancestors = csp["frame-ancestors"];
    const xfo = (map["x-frame-options"] || "").trim();
    if (ancestors && ancestors.length) {
      if (ancestors.includes("*")) {
        return { status: "warn", value: "frame-ancestors " + ancestors.join(" "), finding: "frame-ancestors allows * (any site), so any site can still frame this page." };
      }
      return { status: "pass", value: "frame-ancestors " + ancestors.join(" "), finding: "The CSP frame-ancestors directive limits who may frame this page." + (xfo ? " X-Frame-Options is sent as well, which covers older browsers." : "") };
    }
    if (!xfo) return { status: "fail", value: null, finding: "Neither X-Frame-Options nor a CSP frame-ancestors directive is sent, so any site can frame this page." };
    const upper = xfo.toUpperCase();
    if (upper === "DENY" || upper === "SAMEORIGIN") return { status: "pass", value: xfo, finding: "X-Frame-Options: " + xfo + " stops other sites framing this page." };
    if (upper.startsWith("ALLOW-FROM")) return { status: "warn", value: xfo, finding: "ALLOW-FROM is obsolete and modern browsers ignore it. Use the CSP frame-ancestors directive to allow named sites." };
    return { status: "fail", value: xfo, finding: "\"" + xfo + "\" is not a value browsers recognize, so the header is ignored. The valid values are DENY and SAMEORIGIN." };
  }

  function checkNosniff(map) {
    const value = (map["x-content-type-options"] || "").trim();
    if (!value) return { status: "fail", value: null, finding: "No X-Content-Type-Options. Browsers may sniff a response into a different type than the server declared." };
    if (value.toLowerCase() === "nosniff") return { status: "pass", value, finding: "nosniff is set, so browsers trust the declared content type." };
    return { status: "fail", value, finding: "\"" + value + "\" is not recognized. nosniff is the only value this header has." };
  }

  const REFERRER_OK = ["no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin", "origin", "origin-when-cross-origin"];
  function checkReferrer(map) {
    const raw = (map["referrer-policy"] || "").trim();
    if (!raw) return { status: "fail", value: null, finding: "No Referrer-Policy. The browser default still sends the origin to other sites, and older browsers send more." };
    // With several comma separated values, browsers use the last one they
    // recognize, which is how sites ship a fallback plus a newer policy.
    const tokens = raw.split(",").map((t) => t.trim().toLowerCase()).filter(Boolean);
    const known = tokens.filter((t) => REFERRER_OK.includes(t) || t === "unsafe-url" || t === "no-referrer-when-downgrade");
    const effective = known[known.length - 1];
    if (!effective) return { status: "fail", value: raw, finding: "\"" + raw + "\" is not a policy browsers recognize, so the header is ignored." };
    if (effective === "unsafe-url") return { status: "warn", value: raw, finding: "unsafe-url sends the full URL, path and query included, to every site a visitor goes to next." };
    if (effective === "no-referrer-when-downgrade") return { status: "warn", value: raw, finding: "no-referrer-when-downgrade still sends the full URL to other HTTPS sites. strict-origin-when-cross-origin is the safer common choice." };
    return { status: "pass", value: raw, finding: effective + " keeps the path and query out of cross-site Referer headers." };
  }

  function checkPermissions(map) {
    const value = (map["permissions-policy"] || "").trim();
    if (!value) {
      const legacy = (map["feature-policy"] || "").trim();
      if (legacy) return { status: "warn", value: legacy, finding: "Only the old Feature-Policy header is sent. Browsers have moved to Permissions-Policy, so rename it and update the syntax." };
      return { status: "fail", value: null, finding: "No Permissions-Policy. Features like the camera and microphone stay available to the page and to anything it embeds, subject only to the visitor's prompt." };
    }
    return { status: "pass", value, finding: "A Permissions-Policy is sent, so the listed features are limited for this page and its embeds." };
  }

  const EVALUATORS = { csp: checkCsp, hsts: checkHsts, frame: checkFrame, nosniff: checkNosniff, referrer: checkReferrer, permissions: checkPermissions };

  function gradeFor(score) {
    if (score >= 90) return "A";
    if (score >= 75) return "B";
    if (score >= 60) return "C";
    if (score >= 40) return "D";
    return "F";
  }

  // headers: the [{ name, value }] array POST /api/inspect returns.
  // options.finalUrl matters for HSTS, which means nothing over plain HTTP.
  function gradeHeaders(headers, options) {
    const map = headerMap(headers);
    const finalUrl = (options && options.finalUrl) || "";
    const checks = CHECKS.map((c) => {
      const r = EVALUATORS[c.id](map, finalUrl);
      const earned = r.status === "pass" ? c.points : r.status === "warn" ? c.points / 2 : 0;
      return {
        id: c.id,
        label: c.label,
        short: c.short,
        why: c.why,
        status: r.status,
        present: r.value !== null && r.value !== undefined,
        value: r.value ?? null,
        finding: r.finding,
        points: earned,
        maxPoints: c.points,
        fix: r.status === "pass" ? null : { name: c.fixName, value: FIXES[c.fixName] },
      };
    });
    const score = Math.round(checks.reduce((n, c) => n + c.points, 0));
    return {
      score,
      maxScore: 100,
      grade: gradeFor(score),
      checks,
      counts: {
        pass: checks.filter((c) => c.status === "pass").length,
        warn: checks.filter((c) => c.status === "warn").length,
        fail: checks.filter((c) => c.status === "fail").length,
      },
    };
  }

  // --- Fix snippets ---
  // One snippet covers every header that needs work, in the syntax of the
  // place people actually set headers. The CSP comment travels with the
  // snippet, because pasting a strict CSP into production untested is the
  // classic way to take your own site down.
  const PLATFORMS = [
    { id: "cloudflare", label: "Cloudflare Workers" },
    { id: "nginx", label: "nginx" },
    { id: "apache", label: "Apache" },
    { id: "express", label: "Express" },
  ];

  function titleCaseHeader(name) {
    return name.split("-").map((p) => (p ? p[0].toUpperCase() + p.slice(1) : p)).join("-");
  }

  function fixSnippet(platform, checks) {
    const fixes = (checks || []).filter((c) => c.fix).map((c) => c.fix);
    if (!fixes.length) return "";
    const hasCsp = fixes.some((f) => f.name === "content-security-policy");
    const cspNote = "Test the CSP as Content-Security-Policy-Report-Only first, fix what the reports show, then enforce it.";
    if (platform === "nginx") {
      const lines = ["# In your server {} block. Note that a location {} with its own", "# add_header lines drops these, so repeat them there if you have any.", "# Remove any older line for the same header, or nginx sends both."];
      if (hasCsp) lines.push("# " + cspNote);
      for (const f of fixes) lines.push('add_header ' + titleCaseHeader(f.name) + ' "' + f.value + '" always;');
      return lines.join("\n");
    }
    if (platform === "apache") {
      const lines = ["# In .htaccess or the virtual host, with mod_headers enabled."];
      if (hasCsp) lines.push("# " + cspNote);
      lines.push("<IfModule mod_headers.c>");
      for (const f of fixes) lines.push('  Header always set ' + titleCaseHeader(f.name) + ' "' + f.value + '"');
      lines.push("</IfModule>");
      return lines.join("\n");
    }
    if (platform === "express") {
      const lines = ["// Before your routes. Helmet sets most of these for you; this is the", "// explicit version, so you can see exactly what is being sent."];
      if (hasCsp) lines.push("// " + cspNote);
      lines.push("app.use((req, res, next) => {");
      for (const f of fixes) lines.push('  res.setHeader("' + titleCaseHeader(f.name) + '", "' + f.value + '");');
      lines.push("  next();", "});");
      return lines.join("\n");
    }
    // Cloudflare Workers, the default, since this site runs on one. The
    // header copy matters: asset and fetch responses can have immutable
    // headers, which is the same detail withSecurityHeaders in src/index.ts
    // handles.
    const lines = ["// Wrap whatever your Worker returns. On a plain Cloudflare site with", "// no Worker, the same headers fit in a Transform Rule instead."];
    if (hasCsp) lines.push("// " + cspNote);
    lines.push("const SECURITY_HEADERS = {");
    for (const f of fixes) lines.push('  "' + f.name + '": "' + f.value + '",');
    lines.push(
      "};",
      "",
      "function withSecurityHeaders(response) {",
      "  const headers = new Headers(response.headers);",
      "  // set, not set-if-missing: a weak header already present should",
      "  // be replaced, not kept.",
      "  for (const [name, value] of Object.entries(SECURITY_HEADERS)) {",
      "    headers.set(name, value);",
      "  }",
      "  return new Response(response.body, {",
      "    status: response.status, statusText: response.statusText, headers,",
      "  });",
      "}",
      "",
      "export default {",
      "  async fetch(request, env) {",
      "    return withSecurityHeaders(await handle(request, env));",
      "  },",
      "};"
    );
    return lines.join("\n");
  }

  return { CHECKS, FIXES, PLATFORMS, gradeHeaders, gradeFor, fixSnippet, parseCsp };
});
