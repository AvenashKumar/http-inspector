// Security headers checker page. It deliberately has no endpoint of its
// own: the form posts to the existing POST /api/inspect, so every check
// inherits that handler's SSRF protection (private and local addresses
// blocked, resolved IPs verified, every redirect hop re-checked, web ports
// only, rate limits, capped bodies). Grading happens here in the browser
// with headers-grade.js, and nothing about a check is stored anywhere, not
// on the server and not in localStorage.

const $ = (id) => document.getElementById(id);
let lastResult = null;
let lastGrade = null;
let snippetPlatform = "cloudflare";

function setTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme);
  try { localStorage.setItem("http-inspector-theme", theme); } catch (e) {}
  $("theme-light").classList.toggle("active", theme === "light");
  $("theme-dark").classList.toggle("active", theme === "dark");
  $("theme-light").setAttribute("aria-pressed", theme === "light");
  $("theme-dark").setAttribute("aria-pressed", theme === "dark");
}
$("theme-light").addEventListener("click", () => setTheme("light"));
$("theme-dark").addEventListener("click", () => setTheme("dark"));
setTheme(document.documentElement.getAttribute("data-theme") || "light");

// Same escaping as app.js, for the same reason: header values and URLs come
// from a site nobody here controls, and they land in text and in attributes.
function esc(s) { return String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;"); }

// People type "example.com" into a checker, not a full URL. The server still
// does the real validation; this only saves a round trip for the obvious case.
function normalizeUrl(raw) {
  const text = String(raw || "").trim();
  if (!text) return "";
  if (/^[a-z][a-z0-9+.-]*:/i.test(text)) return text;
  return "https://" + text;
}

async function copyText(text, msgEl, label) {
  try {
    await navigator.clipboard.writeText(text);
    msgEl.textContent = label || "Copied";
  } catch (e) {
    msgEl.textContent = "Copy was blocked by the browser. Select the text and copy it manually.";
  }
  setTimeout(() => { msgEl.textContent = ""; }, 3000);
}

const BADGES = {
  pass: { text: "Pass", cls: "grade-badge-pass" },
  warn: { text: "Needs work", cls: "grade-badge-warn" },
  fail: { text: "Missing", cls: "grade-badge-fail" },
};

function valueHtml(check) {
  if (!check.present) return "";
  const v = String(check.value);
  if (v.length > 220) {
    return `<details class="grade-value"><summary>What the site sent (${v.length} characters)</summary><code>${esc(v)}</code></details>`;
  }
  return `<p class="grade-value"><code>${esc(v)}</code></p>`;
}

function renderFixes() {
  const el = $("grade-fixes");
  if (!lastGrade) { el.innerHTML = ""; return; }
  const snippet = window.HeadersGrade.fixSnippet(snippetPlatform, lastGrade.checks);
  if (!snippet) {
    el.innerHTML = `<h3>Nothing to fix</h3><p class="muted">Every header this checker grades is present and set sensibly. Headers are only one layer, so this is a good result rather than a clean bill of health for the whole site.</p>`;
    return;
  }
  const tabs = window.HeadersGrade.PLATFORMS.map((p) =>
    `<button type="button" class="try-tab${p.id === snippetPlatform ? " active" : ""}" data-platform="${p.id}" aria-pressed="${p.id === snippetPlatform}">${esc(p.label)}</button>`
  ).join("");
  const needsCsp = lastGrade.checks.some((c) => c.id === "csp" && c.fix);
  el.innerHTML =
    `<h3>The fix, ready to paste</h3>` +
    `<p class="muted">One snippet covering every header above that is missing or weak. Passing headers are left out, so pasting this will not overwrite a policy you already tuned.</p>` +
    (needsCsp ? `<p class="grade-caution">The Content-Security-Policy in here is a strict starter, not a policy written for your site. It will break inline scripts, external fonts, analytics, and embeds until you allow them. Send it as Content-Security-Policy-Report-Only first, read the reports, then enforce it.</p>` : "") +
    `<div class="try-tabs" role="group" aria-label="Where you set headers">${tabs}</div>` +
    `<pre class="snippet-block" id="fix-snippet">${esc(snippet)}</pre>` +
    `<div class="try-actions"><button class="btn btn-secondary" type="button" id="copy-fix">Copy the fix</button><span id="copy-fix-msg" class="copy-msg"></span></div>`;
  el.querySelectorAll("[data-platform]").forEach((b) => b.addEventListener("click", () => {
    snippetPlatform = b.dataset.platform;
    renderFixes();
  }));
  $("copy-fix").addEventListener("click", () => copyText(snippet, $("copy-fix-msg"), "Fix copied"));
}

function render(result) {
  const grade = window.HeadersGrade.gradeHeaders(result.headers || [], { finalUrl: result.finalUrl || result.url });
  lastResult = result;
  lastGrade = grade;
  const finalUrl = result.finalUrl || result.url || "";
  const redirects = Array.isArray(result.redirects) ? result.redirects.length : 0;

  const notes = [];
  if (redirects) notes.push(`The URL redirected ${redirects} time${redirects === 1 ? "" : "s"}, and the grade is for the final response. Redirect hops have their own headers, and HSTS on the first HTTPS hop is what protects the chain.`);
  if (result.status && (result.status < 200 || result.status >= 300)) notes.push(`The final response was ${result.status}, not a normal page. Error and redirect responses often carry fewer headers than the pages visitors actually load, so check a URL that returns 200 before acting on this grade.`);
  if (result.contentType && !/text\/html/i.test(result.contentType)) notes.push(`This response is ${result.contentType.split(";")[0]}, not an HTML page. The grade is written for web pages: an API response genuinely needs nosniff and HSTS, but a Content-Security-Policy matters far less when no browser renders the body.`);

  $("grade-result").innerHTML =
    `<div class="grade-summary">` +
      `<div class="grade-letter grade-${grade.grade.toLowerCase()}" aria-label="Grade ${grade.grade}">${grade.grade}</div>` +
      `<div class="grade-summary-text">` +
        `<p class="grade-score">${grade.score} out of 100</p>` +
        `<p class="grade-url">${esc(finalUrl)}</p>` +
        `<p class="muted">Status ${esc(result.status ?? "unknown")} ${esc(result.statusText || "")}, checked just now from the server side. ${grade.counts.pass} of 6 checks pass${grade.counts.warn ? `, ${grade.counts.warn} need${grade.counts.warn === 1 ? "s" : ""} work` : ""}${grade.counts.fail ? `, ${grade.counts.fail} missing or ignored` : ""}.</p>` +
      `</div>` +
    `</div>` +
    notes.map((n) => `<p class="status-explain">${esc(n)}</p>`).join("") +
    `<div class="grade-checks">` + grade.checks.map((c) => {
      const badge = BADGES[c.status];
      const badgeText = c.status === "fail" && c.present ? "Ignored" : badge.text;
      return `<article class="grade-check">` +
        `<div class="grade-check-head"><h3>${esc(c.label)}</h3><span class="grade-badge ${badge.cls}">${badgeText}</span><span class="grade-points">${c.points} / ${c.maxPoints}</span></div>` +
        `<p>${esc(c.finding)}</p>` +
        valueHtml(c) +
        (c.fix ? `<p class="grade-fix-line">Recommended: <code>${esc(c.fix.name)}: ${esc(c.fix.value)}</code></p>` : "") +
        `<p class="muted grade-why">${esc(c.why)}</p>` +
      `</article>`;
    }).join("") + `</div>` +
    `<div id="grade-fixes" class="grade-fixes"></div>` +
    `<div class="grade-next">` +
      `<a class="btn btn-secondary" href="/?url=${encodeURIComponent(result.url || finalUrl)}&amp;method=GET">Open the full inspection</a>` +
      `<button class="btn btn-secondary" type="button" id="copy-share">Copy a link to this check</button>` +
      `<span id="copy-share-msg" class="copy-msg"></span>` +
      `<p class="muted">The link re-runs the check when someone opens it, so it always shows the site as it is now rather than a frozen snapshot. Nothing about your checks is stored, here or on the server.</p>` +
    `</div>`;
  $("grade-result").classList.remove("hidden");
  renderFixes();
  $("copy-share").addEventListener("click", () => {
    const link = location.origin + "/security-headers-checker?url=" + encodeURIComponent(result.url || finalUrl);
    copyText(link, $("copy-share-msg"), "Link copied");
  });
}

async function runCheck(rawUrl) {
  const url = normalizeUrl(rawUrl);
  const errorEl = $("checker-error");
  errorEl.classList.add("hidden");
  if (!url) return;
  // A Worker cannot fetch its own custom domain, which is why src/index.ts
  // answers the /demo/ pages in process. Every other page on this host would
  // come back as a confusing fetch failure, so say what is happening and
  // give people the one command that shows them the real thing. Serving the
  // page in process instead would grade a response without Cloudflare's
  // HSTS on it, which is not the response any visitor receives.
  try {
    const target = new URL(url);
    if (target.hostname === location.hostname && !target.pathname.startsWith("/demo/")) {
      errorEl.textContent = "This checker cannot grade its own host. A Cloudflare Worker cannot fetch its own custom domain, and faking the response in process would miss the HSTS header Cloudflare's edge adds, so the grade would be wrong. Run curl -sI " + target.origin + "/ to see the headers this site really sends, or try the demo page below.";
      errorEl.classList.remove("hidden");
      return;
    }
  } catch (e) { /* the server gives the real validation message */ }
  const btn = $("check-btn");
  btn.disabled = true;
  btn.textContent = "Checking...";
  $("checker-status").textContent = "Fetching " + url + " from the server side.";
  try {
    const res = await fetch("/api/inspect", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ method: "GET", url, followRedirects: true, timeoutMs: 15000 }),
    });
    const data = await res.json().catch(() => null);
    if (!res.ok || !data) {
      throw new Error((data && data.error) || "The check could not run (status " + res.status + ").");
    }
    if (data.error && !data.status) throw new Error(data.error);
    try { history.replaceState(null, "", "/security-headers-checker?url=" + encodeURIComponent(url)); } catch (e) {}
    render(data);
    $("checker-status").textContent = "";
    $("grade-result").scrollIntoView({ behavior: "smooth", block: "nearest" });
  } catch (e) {
    $("checker-status").textContent = "";
    errorEl.textContent = e.message || "The check could not run.";
    errorEl.classList.remove("hidden");
  } finally {
    btn.disabled = false;
    btn.textContent = "Check headers";
  }
}

$("checker-form").addEventListener("submit", (e) => {
  e.preventDefault();
  runCheck($("checker-url").value);
});
document.querySelectorAll("[data-example]").forEach((b) => b.addEventListener("click", () => {
  $("checker-url").value = b.dataset.example;
  runCheck(b.dataset.example);
}));

// A shared link (?url=...) fills the form and runs the check again, the same
// contract the inspector's share links already have.
const shared = new URLSearchParams(location.search).get("url");
if (shared) {
  $("checker-url").value = shared;
  runCheck(shared);
}
