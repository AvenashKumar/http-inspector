const $ = (id) => document.getElementById(id);
let lastResult = null;
let lastRequest = null;
let inboxId = null;
// The private read token for the open inbox. The endpoint id alone only
// lets a sender post; this token, kept in this browser, opens the captures.
let inboxToken = null;
function inboxHeaders(extra) {
  const h = { ...(extra || {}) };
  if (inboxToken) h["x-inbox-token"] = inboxToken;
  return h;
}
let hookPollTimer = null;
let hookPollBusy = false;
let lastHookKey = "";
let hookSocket = null;
let hookSocketRetryTimer = null;
let hookSocketWanted = false;
let inboxExpiresAt = 0;
let hookRequestCount = 0;
let hookSeenIds = new Set();
let hookListRendered = false;
let trySnippetLang = "curl";
let lastHookList = [];
let hookMethodFilter = "all";

function setTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme);
  try { localStorage.setItem("http-inspector-theme", theme); } catch (e) {}
  $("theme-light").classList.toggle("active", theme === "light");
  $("theme-dark").classList.toggle("active", theme === "dark");
  $("theme-light").setAttribute("aria-pressed", theme === "light");
  $("theme-dark").setAttribute("aria-pressed", theme === "dark");
}
function initTheme() {
  const saved = document.documentElement.getAttribute("data-theme") || "light";
  setTheme(saved);
}
$("theme-light").addEventListener("click", () => setTheme("light"));
$("theme-dark").addEventListener("click", () => setTheme("dark"));

function parseHeaders(text) {
  return text.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => {
    const i = l.indexOf(":");
    if (i < 0) return null;
    return { name: l.slice(0, i).trim(), value: l.slice(i + 1).trim() };
  }).filter(Boolean);
}
function fmtMs(v) { return v == null ? "n/a" : v + " ms"; }
function fmtBytes(v) { return v == null ? "n/a" : v < 1024 ? v + " B" : (v / 1024).toFixed(1) + " KB"; }
// Escapes for both text content and quoted attributes. The quote escaping
// matters: fetched URLs and subdomain names are placed inside src, href,
// and data-url attributes, so a " in one of them must not break out of the
// attribute and inject markup.
function esc(s) { return String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;"); }

const HISTORY_KEY = "http-inspector-history";
const INBOXES_KEY = "http-inspector-inboxes";
function readHistory() {
  try { return JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]"); } catch (e) { return []; }
}
// History stores a sanitized copy: secret-bearing response headers are
// redacted and cookies are dropped, so a session token from the target is
// never saved in plain text. The response body is kept, since it is the
// content the visitor chose to inspect.
function sanitizeResult(result) {
  if (!result || typeof result !== "object") return result;
  const copy = { ...result };
  if (Array.isArray(copy.headers)) {
    copy.headers = copy.headers.map((h) => ({ name: h.name, value: isSecretHeader(h.name) ? "[redacted]" : h.value }));
  }
  copy.cookies = [];
  return copy;
}

function saveHistory(result) {
  try {
    const stored = sanitizeResult(result);
    const list = readHistory().filter((x) => x.id !== stored.id);
    list.unshift(stored);
    localStorage.setItem(HISTORY_KEY, JSON.stringify(list.slice(0, 50)));
  } catch (e) {}
}
function mediaPreviewHtml(r) {
  // No preview URL means the Worker saw a redirect and refused to point
  // this browser at it. Loading it here would follow the Location header
  // from the visitor's own network, which is exactly what the server-side
  // SSRF check exists to prevent.
  if (r.previewUrl === "") return `<p class="muted">No preview for a redirect response. Follow the redirect in the inspector, or turn on Follow redirects, so the final URL gets checked before anything loads it.</p>` + (r.body ? `<pre class="tab-body">${esc(r.body)}</pre>` : "");
  const url = esc(r.previewUrl || r.url || "");
  const links = `<p><a href="${url}" target="_blank" rel="noopener noreferrer">Open original</a> , <a href="${url}" download>Download</a></p>`;
  if (r.mediaType === "image") return `<img src="${url}" alt="Preview of ${url}" style="max-width:100%;height:auto;border-radius:8px">` + links;
  if (r.mediaType === "audio") return `<audio controls src="${url}" style="width:100%"></audio>` + links;
  if (r.mediaType === "video") return `<video controls src="${url}" style="max-width:100%"></video>` + links;
  if (r.mediaType === "pdf") return `<embed src="${url}" type="application/pdf" style="width:100%;height:480px;border-radius:8px">` + links;
  if (r.mediaType === "binary") return `<p>Binary content (${esc(r.contentType || "unknown type")}, ${fmtBytes(r.sizeBytes)}). Shown as a preview link, not as text.</p>` + links;
  return `<pre class="tab-body">${esc(r.body || r.error || "Empty body.")}</pre>`;
}

function loadHistory() {
  const list = readHistory();
  $("history").innerHTML = list.length ? list.map((x) => `
    <details class="hook-item history-item" data-id="${esc(x.id)}">
      <summary><strong>${esc(x.status || "error")}</strong> ${esc(x.method)} ${esc(x.url)} , ${new Date(x.createdAt).toLocaleString()} , ${fmtMs(x.totalMs)}</summary>
      <div class="history-detail"><p><strong>Status:</strong> ${esc(x.status || "error")} ${esc(x.statusText || "")} , <strong>TTFB:</strong> ${fmtMs(x.ttfbMs)} , <strong>Total:</strong> ${fmtMs(x.totalMs)} , <strong>Size:</strong> ${fmtBytes(x.sizeBytes)} , <strong>Content type:</strong> ${esc(x.contentType || "n/a")}</p><p class="muted">Redirects</p><pre class="tab-body">${esc((x.redirects && x.redirects.length) ? x.redirects.map((r) => `${r.status} -> ${r.location} (${r.ms} ms)`).join("\n") : "No redirects followed.")}</pre><p class="muted">Headers</p><pre class="tab-body">${esc((x.headers || []).map((h) => `${h.name}: ${h.value}`).join("\n") || "No headers returned.")}</pre><p class="muted">Body</p>${mediaPreviewHtml(x)}</div>
      <button type="button" class="btn btn-secondary inspect-again" data-url="${esc(x.url)}" data-method="${esc(x.method)}">Inspect again</button>
    </details>`).join("") : "<p class='muted'>No inspections yet.</p>";
  $("history").querySelectorAll(".inspect-again").forEach((b) => b.addEventListener("click", (e) => {
    e.preventDefault();
    $("url").value = b.dataset.url; $("method").value = b.dataset.method;
    $("inspect-form").requestSubmit();
  }));
  renderCompareSelectors();
}
$("clear-history").addEventListener("click", () => { try { localStorage.removeItem(HISTORY_KEY); } catch (e) {} loadHistory(); });

// --- Subdomains tab: filter, count, Copy all, Export ---
// The list comes from Certificate Transparency logs, so only names with
// certificates appear. The note from the API says so on every render.
let lastSubdomains = null;

function renderSubdomains(query, keepFocus) {
  const el = $("tab-subdomains");
  if (!lastSubdomains) return;
  const { host, list, totalFound, truncated, note } = lastSubdomains;
  const q = (query || "").toLowerCase();
  const shown = list.filter((s) => !q || s.toLowerCase().includes(q));
  const count = truncated
    ? `Showing ${list.length} of ${totalFound} direct subdomains`
    : `${totalFound} direct subdomain${totalFound === 1 ? "" : "s"}`;
  el.innerHTML = `<p><strong>${esc(count)}</strong> of ${esc(host)}. Click one to inspect it.</p>` +
    `<div class="subdomain-toolbar"><input id="subdomain-filter" class="subdomain-filter" type="search" placeholder="Filter subdomains..." value="${esc(query || "")}" aria-label="Filter subdomains"><button class="btn btn-secondary" type="button" id="subdomain-copy-all">Copy all</button><button class="btn btn-secondary" type="button" id="subdomain-export">Export</button><span id="subdomain-copy-msg" class="copy-msg"></span></div>` +
    (shown.length
      ? `<ul class="subdomain-list">` + shown.map((s) => `<li><button type="button" class="subdomain-link" data-url="https://${esc(s)}">${esc(s)}</button></li>`).join("") + `</ul>`
      : `<p class="muted">No subdomains match "${esc(query || "")}".</p>`) +
    `<p class="muted">${esc(note || "")}</p>`;
  const input = $("subdomain-filter");
  input.addEventListener("input", () => renderSubdomains(input.value, true));
  if (keepFocus) {
    input.focus();
    try { input.setSelectionRange(input.value.length, input.value.length); } catch (e) {}
  }
  el.querySelectorAll(".subdomain-link").forEach((b) => b.addEventListener("click", () => {
    $("url").value = b.dataset.url;
    $("inspect-form").requestSubmit();
  }));
  // Copy all and Export take the full list, not just the filtered view,
  // since that is what "all" means. The message states the count.
  $("subdomain-copy-all").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(list.join("\n"));
      $("subdomain-copy-msg").textContent = `Copied ${list.length} subdomain${list.length === 1 ? "" : "s"}.`;
    } catch (e) { $("subdomain-copy-msg").textContent = "Copy failed."; }
  });
  $("subdomain-export").addEventListener("click", () => {
    const blob = new Blob([list.join("\n") + "\n"], { type: "text/plain" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `subdomains-${host}.txt`;
    a.click();
    URL.revokeObjectURL(a.href);
    $("subdomain-copy-msg").textContent = "Downloaded.";
  });
}

async function loadSubdomains(url) {
  const el = $("tab-subdomains");
  let host = "";
  try { host = new URL(url).hostname; } catch (e) { el.textContent = "Could not determine the domain for this URL."; return; }
  el.innerHTML = `<p class="muted">Looking up subdomains of ${esc(host)}...</p>`;
  try {
    const r = await fetch(`/api/subdomains?host=${encodeURIComponent(host)}`);
    const d = await r.json();
    if (!r.ok || d.error) { el.innerHTML = `<p>${esc(d.error || "Subdomain lookup failed.")}</p><p class="muted">${esc(d.note || "")}</p>`; return; }
    lastSubdomains = { host, list: d.subdomains || [], totalFound: d.totalFound || 0, truncated: !!d.truncated, note: d.note || "" };
    renderSubdomains("");
  } catch (err) {
    el.innerHTML = `<p>Subdomain lookup failed: ${esc(err.message)}</p>`;
  }
}

// --- DNS tab: A, AAAA, CNAME, MX, and TXT from DNS-over-HTTPS ---
// A host with no records at all is an error from the API, and the tab says
// so in plain words instead of showing a blank list.
const DNS_RECORD_TYPES = [["a", "A"], ["aaaa", "AAAA"], ["cname", "CNAME"], ["mx", "MX"], ["txt", "TXT"]];

async function loadDns(url) {
  const el = $("tab-dns");
  let host = "";
  try { host = new URL(url).hostname; } catch (e) { el.textContent = "Could not determine the domain for this URL."; return; }
  el.innerHTML = `<p class="muted">Looking up DNS records for ${esc(host)}...</p>`;
  try {
    const r = await fetch(`/api/dns?host=${encodeURIComponent(host)}`);
    const d = await r.json();
    if (!r.ok || d.error) {
      el.innerHTML = `<p>${esc(d.error || "DNS lookup failed.")}</p><p class="muted">No DNS records are shown because the lookup did not return any. Check the spelling of the domain, or the domain may not exist.</p>`;
      return;
    }
    const records = d.records || {};
    const sections = DNS_RECORD_TYPES.map(([key, label]) => {
      const list = records[key] || [];
      return `<h4>${label} (${list.length})</h4>` + (list.length ? `<ul class="dns-list">` + list.map((v) => `<li>${esc(v)}</li>`).join("") + `</ul>` : `<p class="muted">No ${label} records.</p>`);
    }).join("");
    el.innerHTML = `<p><strong>${esc(d.totalFound)} DNS record${d.totalFound === 1 ? "" : "s"}</strong> for ${esc(d.host)}.</p>` + sections + `<p class="muted">${esc(d.note || "")}</p>`;
  } catch (err) {
    el.innerHTML = `<p>DNS lookup failed: ${esc(err.message)}</p>`;
  }
}

// --- Compare: diff two inspections from history ---
// History lives in this browser only, so the diff is client side. Status,
// final URL, timing, size, content type, redirects, and body are compared
// row by row, and headers are listed as only-in-A, only-in-B, or changed.
function compareLabel(x) {
  return `${x.status != null ? x.status : "error"} ${x.method || ""} ${x.url || ""} , ${x.createdAt ? new Date(x.createdAt).toLocaleString() : ""}`;
}

function renderCompareSelectors() {
  const aSel = $("compare-a"), bSel = $("compare-b");
  if (!aSel || !bSel) return;
  const list = readHistory();
  // Only a choice the visitor made by hand is kept across re-renders.
  // Otherwise A defaults to the newest entry and B to the one before it,
  // so the two slots never start on the same entry.
  const keepA = compareAChosen ? aSel.value : "";
  const keepB = compareBChosen ? bSel.value : "";
  const options = list.map((x) => `<option value="${esc(x.id)}">${esc(compareLabel(x))}</option>`).join("");
  aSel.innerHTML = options;
  bSel.innerHTML = options;
  if (keepA && list.some((x) => x.id === keepA)) aSel.value = keepA;
  else if (list.length) aSel.selectedIndex = 0;
  if (keepB && list.some((x) => x.id === keepB)) bSel.value = keepB;
  else if (list.length > 1) bSel.selectedIndex = 1;
  else if (list.length) bSel.selectedIndex = 0;
  const hint = $("compare-hint");
  if (hint) hint.textContent = list.length < 2 ? "Inspect at least two URLs to compare them." : "";
}

function headerMap(headers) {
  const map = new Map();
  for (const h of headers || []) {
    const key = String(h.name || "").toLowerCase();
    if (!map.has(key)) map.set(key, []);
    map.get(key).push(String(h.value ?? ""));
  }
  return map;
}

function diffInspections(a, b) {
  const rows = [];
  const row = (label, va, vb) => rows.push({ label, a: String(va ?? ""), b: String(vb ?? ""), changed: String(va ?? "") !== String(vb ?? "") });
  row("Status", a.status != null ? `${a.status} ${a.statusText || ""}`.trim() : "error", b.status != null ? `${b.status} ${b.statusText || ""}`.trim() : "error");
  row("Final URL", a.finalUrl || a.url || "", b.finalUrl || b.url || "");
  row("Time to first byte", fmtMs(a.ttfbMs), fmtMs(b.ttfbMs));
  row("Total", fmtMs(a.totalMs), fmtMs(b.totalMs));
  row("Size", fmtBytes(a.sizeBytes), fmtBytes(b.sizeBytes));
  row("Content type", a.contentType || "n/a", b.contentType || "n/a");
  row("Redirects", String((a.redirects || []).length), String((b.redirects || []).length));
  const bodyA = a.body || "", bodyB = b.body || "";
  row("Body", bodyA === bodyB ? `Identical, ${fmtBytes(bodyA.length)}` : `Different, A ${fmtBytes(bodyA.length)}, B ${fmtBytes(bodyB.length)}`, bodyA === bodyB ? `Identical, ${fmtBytes(bodyB.length)}` : `Different, A ${fmtBytes(bodyA.length)}, B ${fmtBytes(bodyB.length)}`);
  return rows;
}

function headerDiff(a, b) {
  const ma = headerMap(a.headers), mb = headerMap(b.headers);
  const changes = [];
  for (const name of [...new Set([...ma.keys(), ...mb.keys()])].sort()) {
    const va = ma.get(name), vb = mb.get(name);
    if (!va) changes.push(`Only in B: ${name}: ${vb.join(", ")}`);
    else if (!vb) changes.push(`Only in A: ${name}: ${va.join(", ")}`);
    else if (va.join("\n") !== vb.join("\n")) changes.push(`Changed: ${name}: "${va.join(", ")}" -> "${vb.join(", ")}"`);
  }
  return changes;
}

function renderCompare() {
  const el = $("compare-result");
  const list = readHistory();
  const a = list.find((x) => x.id === $("compare-a").value);
  const b = list.find((x) => x.id === $("compare-b").value);
  if (!a || !b) { el.innerHTML = `<p class="muted">Pick two inspections to compare.</p>`; return; }
  if (a.id === b.id) { el.innerHTML = `<p class="muted">Pick two different inspections, A and B are the same entry.</p>`; return; }
  const rows = diffInspections(a, b);
  const changes = headerDiff(a, b);
  const changedCount = rows.filter((r) => r.changed).length + changes.length;
  el.innerHTML = `<p><strong>${changedCount} difference${changedCount === 1 ? "" : "s"}</strong> between A and B.</p>` +
    `<table class="hook-query compare-table"><thead><tr><th></th><th>A: ${esc(compareLabel(a))}</th><th>B: ${esc(compareLabel(b))}</th></tr></thead><tbody>` +
    rows.map((r) => `<tr class="${r.changed ? "diff-changed" : ""}"><th>${esc(r.label)}</th><td>${esc(r.a)}</td><td>${esc(r.b)}</td></tr>`).join("") +
    `</tbody></table>` +
    (changes.length ? `<p class="muted">Headers</p><ul class="compare-headers">` + changes.map((c) => `<li>${esc(c)}</li>`).join("") + `</ul>` : `<p class="muted">Headers are identical.</p>`);
}
let compareAChosen = false;
let compareBChosen = false;
$("compare-a").addEventListener("change", () => { compareAChosen = true; });
$("compare-b").addEventListener("change", () => { compareBChosen = true; });
$("compare-btn").addEventListener("click", renderCompare);

// --- Body tab: JSON viewer, truncated marker, compression, HTTP version ---
// The JSON view pretty prints a JSON body, with a Raw toggle for the exact
// text. The truncated marker shows when the API capped the body at 200 KB.
// Compression comes from the content-encoding header when the server sent
// one; the HTTP version is never guessed, Workers fetch does not expose it.
function isJsonContentType(contentType) {
  const ct = String(contentType || "").split(";")[0].trim().toLowerCase();
  return ct === "application/json" || ct.endsWith("+json");
}

function renderBody(r) {
  const el = $("tab-body");
  const encoding = (r.transport && r.transport.compression) || headerValue(r.headers, "content-encoding") || "";
  const transportLine = `<p class="body-meta">Compression: ${esc(encoding ? encoding + " (content-encoding header)" : "none reported, Workers fetch may decompress responses automatically")} · HTTP version: not exposed by Workers fetch.</p>`;
  const truncatedNote = r.truncated ? `<p class="truncated-note">Body truncated: showing the first 200 KB of the response.</p>` : "";
  if (r.mediaType === "text" && isJsonContentType(r.contentType)) {
    let pretty = null;
    try { pretty = JSON.stringify(JSON.parse(r.body || ""), null, 2); } catch (e) { pretty = null; }
    if (pretty !== null) {
      el.innerHTML = transportLine + truncatedNote +
        `<div class="body-tabs" role="group" aria-label="Body view"><button type="button" class="body-tab active" data-json-tab="pretty">Pretty</button><button type="button" class="body-tab" data-json-tab="raw">Raw</button></div>` +
        `<pre class="tab-body body-json-pretty">${esc(pretty)}</pre><pre class="tab-body body-json-raw hidden">${esc(r.body || "")}</pre>`;
      el.querySelectorAll("[data-json-tab]").forEach((btn) => btn.addEventListener("click", () => {
        const tab = btn.dataset.jsonTab;
        el.querySelectorAll("[data-json-tab]").forEach((x) => x.classList.toggle("active", x === btn));
        el.querySelector(".body-json-pretty").classList.toggle("hidden", tab !== "pretty");
        el.querySelector(".body-json-raw").classList.toggle("hidden", tab !== "raw");
      }));
      return;
    }
  }
  el.innerHTML = transportLine + truncatedNote + mediaPreviewHtml(r);
}

// --- Headers tab: groups, search, security check, long values ---
// One line per header group, so the security, caching, cookie, and CORS
// headers are easy to find instead of one long alphabetical list.
const SECURITY_HEADERS_CHECK = [
  { name: "strict-transport-security", label: "HSTS", why: "Tells browsers to only use HTTPS for this site, blocking downgrade attacks." },
  { name: "content-security-policy", label: "CSP", why: "Limits what the page can load and run, blocking injected scripts." },
  { name: "x-frame-options", label: "X-Frame-Options", why: "Stops other sites embedding this page in a frame, blocking clickjacking." },
  { name: "x-content-type-options", label: "X-Content-Type-Options", why: "Stops browsers guessing a content type, blocking MIME sniffing attacks." },
  { name: "referrer-policy", label: "Referrer-Policy", why: "Limits what the browser sends in the Referer header, protecting visitor privacy." },
  { name: "permissions-policy", label: "Permissions-Policy", why: "Switches off browser features the page does not need, like the camera and microphone." },
];

function headerGroupName(name) {
  const n = String(name || "").toLowerCase();
  if (["strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy", "cross-origin-embedder-policy", "cross-origin-opener-policy", "cross-origin-resource-policy", "x-xss-protection", "expect-ct", "x-permitted-cross-domain-policies"].includes(n)) return "Security";
  if (["cache-control", "expires", "etag", "last-modified", "age", "vary", "pragma", "date"].includes(n)) return "Caching";
  if (n === "set-cookie" || n === "cookie") return "Cookies";
  if (n.startsWith("access-control-")) return "CORS";
  return "Other";
}
const HEADER_GROUP_ORDER = ["Security", "Caching", "Cookies", "CORS", "Other"];

// A Content-Security-Policy is one long line on the wire (github.com sends
// about 6 KB of it), so it is split into one directive per line. Any other
// value over 200 characters collapses behind a Show full toggle.
function formatHeaderValue(name, value) {
  const v = String(value ?? "");
  if (String(name || "").toLowerCase() === "content-security-policy") {
    const directives = v.split(";").map((d) => d.trim()).filter(Boolean);
    return directives.map((d) => {
      if (d.length > 200) {
        return `<details class="header-long"><summary><span class="csp-directive">${esc(d.slice(0, 200))}... Show full directive (${d.length} characters)</span></summary><span class="csp-directive">${esc(d)}</span></details>`;
      }
      return `<span class="csp-directive">${esc(d)}</span>`;
    }).join("");
  }
  if (v.length > 200) {
    return `<details class="header-long"><summary>${esc(v.slice(0, 200))}... Show full value (${v.length} characters)</summary>${esc(v)}</details>`;
  }
  return esc(v);
}

function renderHeaders(headers, query, keepFocus) {
  const el = $("tab-headers");
  const q = (query || "").toLowerCase();
  const list = (headers || []).filter((h) => !q || h.name.toLowerCase().includes(q) || String(h.value).toLowerCase().includes(q));
  const check = SECURITY_HEADERS_CHECK.map((c) => {
    const found = (headers || []).find((h) => h.name.toLowerCase() === c.name);
    return { ...c, present: !!found };
  });
  const groups = {};
  for (const h of list) {
    const g = headerGroupName(h.name);
    (groups[g] = groups[g] || []).push(h);
  }
  const groupHtml = HEADER_GROUP_ORDER.filter((g) => groups[g] && groups[g].length).map((g) => {
    const rows = groups[g].map((h) => `<div class="header-row"><span class="header-name">${esc(h.name)}</span><span class="header-value">${formatHeaderValue(h.name, h.value)}</span></div>`).join("");
    return `<details class="header-group" open><summary>${esc(g)} (${groups[g].length})</summary>${rows}</details>`;
  }).join("");
  el.innerHTML = `<input id="header-search" class="header-search" type="search" placeholder="Search headers..." value="${esc(query || "")}" aria-label="Search headers">` +
    `<div class="security-check"><h4>Security headers</h4>` + check.map((c) => `<div class="security-check-row"><span>${esc(c.label)}</span><span class="${c.present ? "badge-pass" : "badge-fail"}">${c.present ? "Pass" : "Fail"}</span><span class="why">${esc(c.why)}</span></div>`).join("") + `</div>` +
    (groupHtml || `<p class="muted">No headers match "${esc(query || "")}".</p>`);
  const input = $("header-search");
  input.addEventListener("input", () => renderHeaders(headers, input.value, true));
  if (keepFocus) {
    input.focus();
    try { input.setSelectionRange(input.value.length, input.value.length); } catch (e) {}
  }
}

// --- TLS tab: certificate from Certificate Transparency ---
// Workers fetch does not expose the TLS version or cipher, so the tab shows
// the latest certificate issued for the host instead: issuer, validity
// dates, and expiry, from the same crt.sh data as the subdomain lookup.
async function loadCert(url) {
  const el = $("tab-tls");
  let host = "";
  let proto = "";
  try { const u = new URL(url); host = u.hostname; proto = u.protocol; } catch (e) { el.textContent = "Could not determine the host for this URL."; return; }
  if (proto !== "https:") {
    el.textContent = "No TLS: this URL uses plain HTTP, so there is no certificate.";
    return;
  }
  el.innerHTML = `<p class="muted">Looking up the certificate for ${esc(host)}...</p>`;
  try {
    const r = await fetch(`/api/cert?host=${encodeURIComponent(host)}`);
    const d = await r.json();
    if (!r.ok) {
      el.innerHTML = `<p>${esc(d.error || "Certificate lookup failed.")}</p><p class="muted">Workers fetch does not expose the TLS version or cipher for the outgoing connection.</p>`;
      return;
    }
    const status = d.expired
      ? `<span class="cert-expired">Expired</span>`
      : `<span class="cert-valid">Valid, expires in ${d.daysLeft} day${d.daysLeft === 1 ? "" : "s"}</span>`;
    el.innerHTML = `<table class="cert-table"><tbody>` +
      `<tr><th>Host</th><td>${esc(d.host)}</td></tr>` +
      `<tr><th>Issuer</th><td>${esc(d.issuer || "Unknown")}</td></tr>` +
      `<tr><th>Common name</th><td>${esc(d.commonName || "")}</td></tr>` +
      `<tr><th>Valid from</th><td>${esc(new Date(d.notBefore).toLocaleString())}</td></tr>` +
      `<tr><th>Valid until</th><td>${esc(new Date(d.notAfter).toLocaleString())}</td></tr>` +
      `<tr><th>Status</th><td>${status}</td></tr>` +
      `</tbody></table><p class="muted">${esc(d.note || "")}</p>`;
  } catch (err) {
    el.innerHTML = `<p>Certificate lookup failed: ${esc(err.message)}</p><p class="muted">Workers fetch does not expose the TLS version or cipher for the outgoing connection.</p>`;
  }
}

// --- Status explanations: what a 3xx, 4xx, or 5xx means, in plain words ---
// A 2xx needs none, the verdict already says OK. Each entry says what the
// status means and what to check next.
const STATUS_EXPLANATIONS = {
  301: "Moved permanently: this URL has a new home. Update bookmarks and links to the final URL.",
  302: "Found: a temporary redirect. The final URL is the one that answered, the old one still works.",
  303: "See other: the server asks for a GET on another URL, usually after a form was submitted.",
  304: "Not modified: the cached copy is still fresh, so there is nothing new to fetch.",
  307: "Temporary redirect: same as 302, but the method and body are kept on the next request.",
  308: "Permanent redirect: same as 301, but the method and body are kept on the next request.",
  400: "Bad request: the server could not understand the request. Check the URL, the query string, and the body format.",
  401: "Unauthorized: this request needs login credentials. A missing login gives 401, while a login without access gives 403, so check the auth header or token first.",
  403: "Forbidden: the server understood the request but refuses it. This is about permission, not login: a missing login gives 401, a login without access gives 403.",
  404: "Not found: nothing lives at this URL. Check the spelling, or the page was moved or deleted.",
  405: "Method not allowed: this URL exists but does not accept this method. Try GET, or check the API docs for the right verb.",
  408: "Request timeout: the server gave up waiting for the request. Try again, it may be a slow network.",
  409: "Conflict: the request clashes with the current state, for example a duplicate or an outdated version. Check what changed since the last successful request.",
  410: "Gone: this URL used to exist and was removed on purpose. Update the link, it is not coming back.",
  413: "Content too large: the request body is bigger than the server accepts. Send less data, or split the upload.",
  415: "Unsupported media type: the server does not accept this content type. Check the Content-Type header and the body format.",
  422: "Unprocessable: the server understood the request but the data fails validation. Check the body fields against the API docs.",
  429: "Too many requests: you hit a rate limit. Wait before retrying, and check the Retry-After header for how long.",
  500: "Internal server error: something broke on the target server. There is nothing to fix on your side, try again later.",
  501: "Not implemented: the server does not support this method or feature. Check the API docs for what it accepts.",
  502: "Bad gateway: the server in front failed to get a good answer from the upstream server behind it. The upstream is down or broken, retry later.",
  503: "Service unavailable: the server is temporarily down or overloaded. Wait and retry.",
  504: "Gateway timeout: the upstream server took too long to answer. Retry later, the target may be slow or down.",
};
function statusExplanation(status) {
  if (status == null || status < 300) return "";
  if (STATUS_EXPLANATIONS[status]) return STATUS_EXPLANATIONS[status];
  if (status < 400) return "Redirect: follow the Location header to reach the final URL.";
  if (status < 500) return "Client error: check the URL, method, headers, and auth.";
  return "Server error: the target server returned an error status. Try again later.";
}

// --- Cookies tab: parse each Set-Cookie and check its flags ---
// One row per cookie: name, value, and whether HttpOnly, Secure, and
// SameSite are set. A missing flag is a warning, not a failure: a cookie
// that JavaScript never reads does not need HttpOnly, but a session cookie
// without Secure and SameSite is worth a second look. SameSite=None without
// Secure is rejected by browsers, so that gets its own warning.
function parseSetCookie(raw) {
  const parts = String(raw || "").split(";").map((p) => p.trim()).filter(Boolean);
  const first = parts.shift() || "";
  const eq = first.indexOf("=");
  const name = eq >= 0 ? first.slice(0, eq).trim() : first.trim();
  const value = eq >= 0 ? first.slice(eq + 1).trim() : "";
  const attrs = {};
  for (const p of parts) {
    const i = p.indexOf("=");
    if (i < 0) attrs[p.toLowerCase()] = true;
    else attrs[p.slice(0, i).trim().toLowerCase()] = p.slice(i + 1).trim();
  }
  return { name, value, attrs };
}
function renderCookies(cookies) {
  const el = $("tab-cookies");
  const list = cookies || [];
  if (!list.length) { el.textContent = "No set-cookie headers."; return; }
  const rows = list.map(parseSetCookie);
  const warnings = [];
  for (const c of rows) {
    const missing = [];
    if (!c.attrs.httponly) missing.push("HttpOnly");
    if (!c.attrs.secure) missing.push("Secure");
    if (!("samesite" in c.attrs)) missing.push("SameSite");
    if (missing.length) warnings.push(`${c.name || "(unnamed cookie)"} is missing ${missing.join(", ")}`);
    if (String(c.attrs.samesite || "").toLowerCase() === "none" && !c.attrs.secure) {
      warnings.push(`${c.name || "(unnamed cookie)"} sets SameSite=None without Secure, browsers will reject it`);
    }
  }
  const checkCell = (ok) => ok ? `<span class="badge-pass">Yes</span>` : `<span class="badge-fail">Missing</span>`;
  el.innerHTML = (warnings.length
    ? `<p class="cookie-warn">Warning: ${esc(warnings.join("; "))}.</p>`
    : `<p class="muted">All cookies set HttpOnly, Secure, and SameSite.</p>`) +
    `<table class="hook-query"><thead><tr><th>Cookie</th><th>Value</th><th>HttpOnly</th><th>Secure</th><th>SameSite</th></tr></thead><tbody>` +
    rows.map((c) => `<tr><td>${esc(c.name)}</td><td>${esc(c.value.length > 80 ? c.value.slice(0, 80) + "..." : c.value)}</td><td>${checkCell(!!c.attrs.httponly)}</td><td>${checkCell(!!c.attrs.secure)}</td><td>${"samesite" in c.attrs ? esc(String(c.attrs.samesite || "set")) : `<span class="badge-fail">Missing</span>`}</td></tr>`).join("") +
    `</tbody></table>` +
    `<p class="muted">HttpOnly keeps JavaScript from reading the cookie, Secure sends it only over HTTPS, and SameSite limits when the browser sends it to other sites.</p>`;
}

function showResult(r) {
  lastResult = r;
  $("result").classList.remove("hidden");
  $("inspect-error").classList.add("hidden");
  $("r-status").textContent = r.status != null ? r.status : "error";
  $("r-status-text").textContent = r.statusText || "";
  $("r-ttfb").textContent = fmtMs(r.ttfbMs);
  $("r-total").textContent = fmtMs(r.totalMs);
  $("r-size").textContent = fmtBytes(r.sizeBytes);
  $("r-type").textContent = r.contentType || "n/a";
  $("r-verdict").textContent = r.verdict || (r.error ? r.error : "");
  const explain = $("r-status-explain");
  const explainText = statusExplanation(r.status);
  if (explainText) { explain.textContent = explainText; explain.classList.remove("hidden"); }
  else { explain.textContent = ""; explain.classList.add("hidden"); }
  // The banner sits above the scoreboard, so a redirect is visible without
  // opening the Redirects tab.
  const banner = $("r-redirect-banner");
  const redirects = r.redirects || [];
  if (redirects.length) {
    const finalUrl = r.finalUrl || r.url || "";
    const last = redirects[redirects.length - 1];
    banner.textContent = `Redirected ${redirects.length}x -> ${finalUrl} (${last.status})`;
    banner.classList.remove("hidden");
  } else {
    banner.classList.add("hidden");
  }
  const t = r.timing || {};
  const max = Math.max(t.totalMs || 1, 1);
  const bar = (label, ms) => `<div class="bar-row"><span>${label}</span><div class="bar-track"><div class="bar-fill ${ms == null ? "na" : ""}" style="width:${ms == null ? 100 : Math.max(2, (ms / max) * 100)}%"></div></div><span>${fmtMs(ms)}</span></div>`;
  // Only real bars: DNS, TCP, and TLS timing are not exposed by Workers
  // fetch, so they are not drawn at all. The reason lives behind the info
  // toggle under the waterfall.
  $("waterfall").innerHTML = bar("TTFB", t.ttfbMs) + bar("Download", t.downloadMs) + bar("Total", t.totalMs);
  renderHeaders(r.headers || [], "");
  renderBody(r);
  // The certificate belongs to the URL actually connected to, which is the
  // final URL after redirects, not the requested one. Same for DNS.
  loadCert(r.finalUrl || r.url);
  loadDns(r.finalUrl || r.url);
  $("tab-redirects").textContent = (r.redirects && r.redirects.length) ? r.redirects.map((x) => `${x.status} -> ${x.location} (${x.ms} ms)`).join("\n") : "No redirects followed.";
  renderCookies(r.cookies);
  // Shareable link: the address bar now reflects this inspection, so the
  // same URL can be pasted to someone else and it runs again on open.
  try {
    const params = new URLSearchParams();
    params.set("url", lastRequest ? lastRequest.url : r.url);
    params.set("method", lastRequest ? lastRequest.method : (r.method || "GET"));
    history.replaceState(null, "", "/?" + params.toString() + (location.hash || ""));
  } catch (e) {}
}

// Ctrl/Cmd+Enter inspects from anywhere in the form, so a URL can be
// checked without reaching for the Inspect button.
$("inspect-form").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
    e.preventDefault();
    $("inspect-form").requestSubmit();
  }
});

$("inspect-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const method = $("method").value;
  const url = $("url").value.trim();
  const payload = { method, url, headers: parseHeaders($("headers").value), body: $("body").value || undefined, followRedirects: $("follow").checked, timeoutMs: Number($("timeout").value) };
  lastRequest = payload;
  const btn = $("inspect-btn");
  btn.disabled = true; btn.textContent = "Inspecting...";
  try {
    const r = await fetch("/api/inspect", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(payload) });
    const d = await r.json();
    if (!r.ok) { $("result").classList.add("hidden"); $("inspect-error").textContent = d.error || "Inspection failed."; $("inspect-error").classList.remove("hidden"); return; }
    showResult(d);
    loadSubdomains(url);
    saveHistory(d);
    loadHistory();
  } catch (err) {
    $("inspect-error").textContent = "Inspection failed: " + err.message;
    $("inspect-error").classList.remove("hidden");
  } finally { btn.disabled = false; btn.textContent = "Inspect"; }
});

document.querySelectorAll(".examples button").forEach((b) => b.addEventListener("click", () => {
  $("url").value = b.dataset.url;
  $("inspect-form").requestSubmit();
}));

document.querySelectorAll(".tab").forEach((t) => t.addEventListener("click", () => {
  document.querySelectorAll(".tab").forEach((x) => x.classList.remove("active"));
  t.classList.add("active");
  const name = t.dataset.tab;
  ["headers", "body", "tls", "redirects", "cookies", "subdomains", "dns"].forEach((n) => $("tab-" + n).classList.toggle("hidden", n !== name));
}));

$("copy-curl").addEventListener("click", async () => {
  if (!lastRequest || !lastResult) return;
  let cmd = `curl -X ${lastRequest.method} '${lastRequest.url}'`;
  // Secret-bearing request headers are left out, so copying a request never
  // copies an auth token or cookie.
  (lastRequest.headers || []).forEach((h) => { if (!isSecretHeader(h.name)) cmd += ` -H '${h.name}: ${h.value}'`; });
  if (lastRequest.body) cmd += ` --data '${lastRequest.body}'`;
  try { await navigator.clipboard.writeText(cmd); $("copy-msg").textContent = "Copied."; } catch (e) { $("copy-msg").textContent = cmd; }
});

// The copy formats below share the same rule as Copy as cURL: secret
// headers are left out in every format, never just in one.
function publicRequestHeaders() {
  return (lastRequest.headers || []).filter((h) => !isSecretHeader(h.name));
}
function buildFetchSnippet() {
  const req = lastRequest;
  const headers = publicRequestHeaders();
  const lines = [`fetch(${JSON.stringify(req.url)}, {`, `  method: ${JSON.stringify(req.method)},`];
  if (headers.length) {
    const obj = {};
    for (const h of headers) obj[h.name] = h.value;
    lines.push(`  headers: ${JSON.stringify(obj, null, 2).split("\n").join("\n  ")},`);
  }
  if (req.body) lines.push(`  body: ${JSON.stringify(req.body)},`);
  lines.push("});");
  return lines.join("\n");
}
function buildPythonSnippet() {
  const req = lastRequest;
  const headers = publicRequestHeaders();
  const method = String(req.method || "GET").toLowerCase();
  const simple = ["get", "post", "put", "patch", "delete", "head", "options"];
  const args = [JSON.stringify(req.url)];
  if (headers.length) {
    const obj = {};
    for (const h of headers) obj[h.name] = h.value;
    args.push(`headers=${JSON.stringify(obj)}`);
  }
  if (req.body) args.push(`data=${JSON.stringify(req.body)}`);
  const call = simple.includes(method)
    ? `requests.${method}(${args.join(", ")})`
    : `requests.request(${JSON.stringify(req.method)}, ${args.join(", ")})`;
  return `import requests\n\n${call}`;
}
$("copy-fetch").addEventListener("click", async () => {
  if (!lastRequest || !lastResult) return;
  const snippet = buildFetchSnippet();
  try { await navigator.clipboard.writeText(snippet); $("copy-msg").textContent = "Copied as fetch."; } catch (e) { $("copy-msg").textContent = snippet; }
});
$("copy-python").addEventListener("click", async () => {
  if (!lastRequest || !lastResult) return;
  const snippet = buildPythonSnippet();
  try { await navigator.clipboard.writeText(snippet); $("copy-msg").textContent = "Copied as Python."; } catch (e) { $("copy-msg").textContent = snippet; }
});

// --- Import from cURL: paste a curl command, fill the form ---
// Tokenize like a shell: single quotes, double quotes, backslash escapes,
// and line continuations. $'...' and $"..." lose the $, the quotes still
// group the text. Returns null on unbalanced quotes.
function tokenizeCurl(cmd) {
  const text = String(cmd || "").replace(/\$'/g, "'").replace(/\$"/g, '"').replace(/\\\r?\n/g, " ");
  const tokens = [];
  let cur = "", quote = null, escaped = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (escaped) { cur += ch; escaped = false; continue; }
    if (ch === "\\" && quote !== "'") { escaped = true; continue; }
    if (quote) {
      if (ch === quote) quote = null;
      else cur += ch;
      continue;
    }
    if (ch === "'" || ch === '"') { quote = ch; continue; }
    if (/\s/.test(ch)) { if (cur) { tokens.push(cur); cur = ""; } continue; }
    cur += ch;
  }
  if (quote) return null;
  if (cur) tokens.push(cur);
  return tokens;
}
const CURL_DATA_FLAGS = new Set(["-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode", "--json"]);
function parseCurlCommand(cmd) {
  const tokens = tokenizeCurl(cmd);
  if (!tokens || !tokens.length) return { error: "Paste a curl command first." };
  let i = tokens[0] === "curl" ? 1 : 0;
  let method = null, url = "", headers = [], body = null;
  const bare = [];
  const takeValue = () => (i + 1 < tokens.length ? tokens[++i] : "");
  while (i < tokens.length) {
    let t = tokens[i];
    let attached = null;
    if (t.startsWith("--") && t.includes("=")) {
      const eq = t.indexOf("=");
      attached = t.slice(eq + 1);
      t = t.slice(0, eq);
    } else if (/^-[HXd][\s\S]+$/.test(t) && t.length > 2 && !t.startsWith("--")) {
      attached = t.slice(2);
      t = t.slice(0, 2);
    }
    const value = () => (attached !== null ? attached : takeValue());
    if (t === "-X" || t === "--request") { method = value().toUpperCase(); }
    else if (t === "--url") { url = value(); }
    else if (t === "-H" || t === "--header") {
      const h = value();
      const c = h.indexOf(":");
      if (c > 0) headers.push({ name: h.slice(0, c).trim(), value: h.slice(c + 1).trim() });
    }
    else if (t === "-A" || t === "--user-agent") { headers.push({ name: "User-Agent", value: value() }); }
    else if (CURL_DATA_FLAGS.has(t)) {
      const v = value();
      if (t === "--json") {
        headers.push({ name: "Content-Type", value: "application/json" });
        headers.push({ name: "Accept", value: "application/json" });
      }
      body = v;
    }
    else if (t === "-u" || t === "--user") {
      // Basic auth, kept in the form only, never saved. Copying the
      // request back out leaves it out, like any secret header.
      const v = value();
      try { headers.push({ name: "Authorization", value: "Basic " + btoa(v) }); } catch (e) {}
    }
    else if (t.startsWith("-")) {
      // Unknown flag: ignore it. Its value, if any, is a bare token, and
      // only a token that looks like a URL can become the request URL.
      if (attached !== null) { /* value was attached, nothing to skip */ }
    }
    else { bare.push(t); }
    i++;
  }
  if (!url) {
    const urlLike = bare.find((b) => /^https?:\/\//i.test(b) || b.startsWith("//"));
    if (urlLike) url = urlLike;
    else if (bare.length === 1) url = bare[0];
    else return { error: "Could not find a URL in the pasted command." };
  }
  if (!method) method = body != null ? "POST" : "GET";
  return { method, url, headers, body };
}
$("curl-import-btn").addEventListener("click", () => {
  const parsed = parseCurlCommand($("curl-input").value);
  const msg = $("curl-import-msg");
  if (parsed.error) { msg.textContent = parsed.error; return; }
  const methodSelect = $("method");
  if (!Array.from(methodSelect.options).some((o) => o.value === parsed.method)) {
    const opt = document.createElement("option");
    opt.value = parsed.method;
    opt.textContent = parsed.method;
    methodSelect.appendChild(opt);
  }
  methodSelect.value = parsed.method;
  $("url").value = parsed.url;
  $("headers").value = parsed.headers.map((h) => `${h.name}: ${h.value}`).join("\n");
  $("body").value = parsed.body || "";
  // Open the headers box so the filled values are visible.
  const advanced = document.querySelector(".advanced");
  if (advanced) advanced.open = true;
  msg.textContent = `Imported ${parsed.method} ${parsed.url}.`;
});

$("export-json").addEventListener("click", () => {
  if (!lastResult) return;
  const blob = new Blob([JSON.stringify(sanitizeResult(lastResult), null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `http-inspector-${lastResult.status || "result"}.json`;
  a.click();
  URL.revokeObjectURL(a.href);
  $("copy-msg").textContent = "Downloaded.";
});

$("mode-inspect").addEventListener("click", () => {
  $("mode-inspect").classList.add("active"); $("mode-webhook").classList.remove("active");
  $("inspect-pane").classList.remove("hidden"); $("webhook-pane").classList.add("hidden");
  $("history-section").classList.remove("hidden");
  stopHookLive();
});
$("mode-webhook").addEventListener("click", () => {
  $("mode-webhook").classList.add("active"); $("mode-inspect").classList.remove("active");
  $("webhook-pane").classList.remove("hidden"); $("inspect-pane").classList.add("hidden");
  $("history-section").classList.add("hidden");
  if (inboxId) startHookLive();
});

function readInboxes() {
  try { return JSON.parse(localStorage.getItem(INBOXES_KEY) || "[]"); } catch (e) { return []; }
}
function saveInbox(entry) {
  try {
    const list = readInboxes().filter((x) => x.id !== entry.id);
    list.unshift(entry);
    localStorage.setItem(INBOXES_KEY, JSON.stringify(list.slice(0, 20)));
  } catch (e) {}
}
function removeInbox(id) {
  try { localStorage.setItem(INBOXES_KEY, JSON.stringify(readInboxes().filter((x) => x.id !== id))); } catch (e) {}
}
function loadInboxList() {
  const list = readInboxes();
  $("inbox-list").innerHTML = list.length ? list.map((x) => {
    const expired = Date.now() > (x.expiresAt || 0);
    return `<div class="history-row">
      <strong>${esc(x.id)}</strong>
      <span class="muted">${expired ? "Expired " + fmtRelative(x.expiresAt) : "Expires " + fmtRelative(x.expiresAt)}</span>
      <button type="button" data-open="${esc(x.id)}" aria-label="Open inbox ${esc(x.id)}">Open</button>
      <button type="button" data-forget="${esc(x.id)}" aria-label="Forget inbox ${esc(x.id)}">Forget</button>
    </div>`;
  }).join("") : "<p class='muted'>No inboxes yet in this browser.</p>";
  $("inbox-list").querySelectorAll("[data-open]").forEach((b) => b.addEventListener("click", () => openInbox(b.dataset.open)));
  $("inbox-list").querySelectorAll("[data-forget]").forEach((b) => b.addEventListener("click", () => { removeInbox(b.dataset.forget); loadInboxList(); }));
}
function inboxIdFromInput(raw) {
  const text = String(raw || "").trim();
  const frag = text.match(/[#?&]inbox=([A-Za-z0-9_-]{1,64})/);
  if (frag) return frag[1];
  const m = text.match(/\/hook\/([A-Za-z0-9_-]{1,64})/);
  if (m) return m[1];
  return text;
}
// A reopen link carries the private token in its fragment. An inbox this
// browser created already has its token saved, so opening it by ID alone
// still works here, while the bare endpoint opens nothing for anyone else.
function inboxTokenFromInput(raw, id) {
  const m = String(raw || "").match(/[#?&]token=([A-Za-z0-9_-]{1,128})/);
  if (m) return m[1];
  const saved = readInboxes().find((x) => x.id === id);
  return saved && saved.readToken ? saved.readToken : null;
}
async function openInbox(raw) {
  const id = inboxIdFromInput(raw);
  // A ?inbox= link always lands on the Webhook Inbox tab, never on Inspect.
  $("mode-webhook").click();
  $("open-inbox-error").classList.add("hidden");
  if (!id) return;
  const token = inboxTokenFromInput(raw, id);
  const r = await fetch(`/api/webhooks/${encodeURIComponent(id)}`, { headers: token ? { "x-inbox-token": token } : {} });
  if (!r.ok) {
    $("open-inbox-error").textContent = "Inbox not found, expired, or this browser does not hold its private read token. The endpoint alone only lets a sender post. Use the browser that created the inbox, or paste its full reopen link.";
    $("open-inbox-error").classList.remove("hidden");
    return;
  }
  const meta = await r.json();
  inboxId = meta.id;
  inboxToken = token;
  inboxExpiresAt = meta.expiresAt;
  hookSeenIds = new Set();
  hookListRendered = false;
  lastHookKey = "";
  $("inbox").classList.remove("hidden");
  $("inbox-url").textContent = `${location.origin}/hook/${meta.id}`;
  $("inbox-meta").textContent = `Created ${new Date(meta.createdAt).toLocaleString()}, expires ${fmtRelative(meta.expiresAt)}.`;
  renderTryIt();
  saveInbox({ id: meta.id, readToken: token, createdAt: meta.createdAt, expiresAt: meta.expiresAt });
  loadInboxList();
  refreshHooks();
  startHookLive();
}
$("open-inbox").addEventListener("click", () => openInbox($("open-inbox-id").value));

function hookListKey(list) { return list.map((x) => x.id).join(","); }

function setHookLive(text) {
  const el = $("hook-live");
  if (el) el.textContent = text;
}

// Relative time, for example "in 23h 58m" or "2h ago". One format
// everywhere (hours and minutes, never days), so the status line, the inbox
// meta line, and the inbox list can never disagree about the same expiry.
function fmtRelative(ms) {
  if (!ms) return "";
  const diff = ms - Date.now();
  const abs = Math.abs(diff);
  const mins = Math.floor(abs / 60000);
  const hours = Math.floor(mins / 60);
  let text;
  if (hours > 0) text = hours + "h " + (mins % 60) + "m";
  else if (mins > 0) text = mins + "m";
  else text = "less than a minute";
  return diff >= 0 ? "in " + text : text + " ago";
}

function bodyBytes(s) {
  const text = s || "";
  try { return new TextEncoder().encode(text).length; } catch (e) { return text.length; }
}

function headerValue(headers, name) {
  const found = (headers || []).find((h) => h.name && h.name.toLowerCase() === name);
  return found ? found.value : "";
}

// Infrastructure headers are added by Cloudflare or the browser, not by
// the sender, so they live in a collapsed section. Everything else is a
// sender header and stays visible.
function isInfraHeader(name) {
  const n = String(name || "").toLowerCase();
  if (n.startsWith("cf-")) return true;
  if (n.startsWith("x-forwarded-")) return true;
  if (n === "x-real-ip") return true;
  if (n.startsWith("sec-ch-ua")) return true;
  if (n.startsWith("sec-fetch-")) return true;
  if (n === "connection" || n === "priority") return true;
  return false;
}

// The sender IP is what Cloudflare saw: cf-connecting-ip first, then the
// first address in x-forwarded-for. Stored rows keep every header, so this
// is read from the stored headers, not from a new column.
function senderIp(headers) {
  const cf = headerValue(headers, "cf-connecting-ip");
  if (cf) return cf;
  const xff = headerValue(headers, "x-forwarded-for");
  if (xff) return xff.split(",")[0].trim();
  return "";
}

// Cookie values are never shown in full: a browser cookie, such as a
// cf_clearance token, must not leak through the display. What is stored in
// D1 is unchanged, only the display is redacted.
// Secret-bearing headers are redacted in the display (the Worker also
// redacts them at storage time, so D1 never holds them; this covers rows
// stored before that change) and left out of Copy as cURL.
const SECRET_HEADERS = new Set(["authorization", "proxy-authorization", "x-api-key", "x-auth-token", "cookie", "set-cookie"]);
const SECRET_HEADER_PATTERN = /(^|[-_])(authorization|cookie|token|secret|password|passwd|credential|api[-_]?key|apikey|private[-_]?key|session|signature)([-_]|$)/i;
function isSecretHeader(name) { const n = String(name || "").toLowerCase(); return SECRET_HEADERS.has(n) || SECRET_HEADER_PATTERN.test(n); }
function displayHeaderValue(name, value) {
  return isSecretHeader(name) ? "[redacted]" : value;
}

function prettyBodyText(text) {
  try { return JSON.stringify(JSON.parse(text), null, 2); } catch (e) { return text; }
}

// Rebuild a request as cURL from the stored row. Secret-bearing headers
// are left out, like in the display, so copying a request never copies one.
function hookCurl(x, endpoint) {
  const q = (s) => "'" + String(s).replace(/'/g, "'\\''") + "'";
  let cmd = `curl -X ${x.method || "GET"} ${q(endpoint + (x.query || ""))}`;
  let headers = [];
  try { headers = JSON.parse(x.headers_json || "[]"); } catch (e) { headers = []; }
  for (const h of headers) {
    if (isSecretHeader(h.name)) continue;
    cmd += ` -H ${q(h.name + ": " + h.value)}`;
  }
  if (x.body_text) cmd += ` --data ${q(x.body_text)}`;
  return cmd;
}

// "Listening, 3 requests, expires in 23h 41m." The page polls every 3
// seconds, and this line is what makes that visible.
function updateHookStatus() {
  const el = $("hook-status");
  if (!el) return;
  if (!inboxId) { el.textContent = ""; return; }
  const count = hookRequestCount;
  el.textContent = `Listening, ${count} request${count === 1 ? "" : "s"}, expires ${fmtRelative(inboxExpiresAt)}.`;
}

function trySnippetText(lang, endpoint) {
  const url = endpoint || "";
  if (lang === "node") return `fetch("${url}", {\n  method: "POST",\n  headers: { "content-type": "application/json" },\n  body: JSON.stringify({ event: "test", message: "Hello from HTTP Inspector" }),\n});`;
  if (lang === "python") return `import requests\n\nrequests.post("${url}", json={"event": "test", "message": "Hello from HTTP Inspector"})`;
  return `curl -X POST ${url} \\\n  -H 'content-type: application/json' \\\n  -d '{"event": "test", "message": "Hello from HTTP Inspector"}'`;
}

function renderTryIt() {
  const el = $("try-snippet");
  if (!el) return;
  el.textContent = trySnippetText(trySnippetLang, $("inbox-url").textContent || "");
}

function startHookPolling() {
  stopHookPolling();
  if (!inboxId) return;
  hookPollTimer = setInterval(() => {
    if (document.hidden || hookPollBusy) return;
    refreshHooks();
  }, 3000);
  updateHookLive();
}

function stopHookPolling() {
  if (hookPollTimer) { clearInterval(hookPollTimer); hookPollTimer = null; }
  updateHookLive();
}

// The live indicator shows the best channel that is up right now: the
// WebSocket when it is connected, otherwise the 3 second poll.
function updateHookLive() {
  if (!inboxId) { setHookLive(""); return; }
  if (hookSocket && hookSocket.readyState === WebSocket.OPEN) {
    setHookLive("Live: connected, new requests appear instantly.");
  } else if (hookPollTimer) {
    setHookLive("Live: checking for new requests every 3 seconds.");
  } else {
    setHookLive("");
  }
}

function connectHookSocket() {
  if (!inboxId) return;
  hookSocketWanted = true;
  if (hookSocketRetryTimer) { clearTimeout(hookSocketRetryTimer); hookSocketRetryTimer = null; }
  if (hookSocket) { try { hookSocket.close(); } catch (e) {} hookSocket = null; }
  let ws;
  try {
    ws = new WebSocket(location.origin.replace(/^http/, "ws") + "/ws/inbox/" + encodeURIComponent(inboxId) + (inboxToken ? "?token=" + encodeURIComponent(inboxToken) : ""));
  } catch (e) {
    scheduleHookSocketRetry();
    return;
  }
  hookSocket = ws;
  ws.addEventListener("open", () => { updateHookLive(); });
  ws.addEventListener("message", () => { refreshHooks(); });
  ws.addEventListener("close", () => {
    if (hookSocket === ws) hookSocket = null;
    updateHookLive();
    if (hookSocketWanted && inboxId) scheduleHookSocketRetry();
  });
  ws.addEventListener("error", () => { try { ws.close(); } catch (e) {} });
}

function scheduleHookSocketRetry() {
  if (hookSocketRetryTimer || !hookSocketWanted || !inboxId) return;
  hookSocketRetryTimer = setTimeout(() => { hookSocketRetryTimer = null; connectHookSocket(); }, 3000);
}

function disconnectHookSocket() {
  hookSocketWanted = false;
  if (hookSocketRetryTimer) { clearTimeout(hookSocketRetryTimer); hookSocketRetryTimer = null; }
  if (hookSocket) { try { hookSocket.close(); } catch (e) {} hookSocket = null; }
}

function startHookLive() {
  startHookPolling();
  connectHookSocket();
}

function stopHookLive() {
  stopHookPolling();
  disconnectHookSocket();
}

document.addEventListener("visibilitychange", () => {
  if (!inboxId || !hookPollTimer) return;
  if (document.hidden) setHookLive("Paused while this tab is hidden.");
  else { updateHookLive(); refreshHooks(); }
});

async function refreshHooks() {
  if (!inboxId || hookPollBusy) return;
  hookPollBusy = true;
  try {
    const r = await fetch(`/api/webhooks/${inboxId}/requests`, { headers: inboxHeaders() });
    // A 404 means the inbox is gone (unknown or expired); stop polling and
    // the live socket instead of asking every 3 seconds forever.
    if (!r.ok) {
      stopHookPolling();
      disconnectHookSocket();
      const el = $("hook-status");
      if (el) el.textContent = "This inbox is gone (not found or expired). Create a new one to keep testing.";
      return;
    }
    const d = await r.json();
    const list = d.requests || [];
    hookRequestCount = list.length;
    updateHookStatus();
    // Skip re-rendering when nothing changed, so an open request stays open
    // and the page does not flicker on every poll.
    const key = hookListKey(list);
    if (key === lastHookKey && $("hook-list").innerHTML) return;
    lastHookKey = key;
    renderHookList(list);
  } finally {
    hookPollBusy = false;
  }
}

// The query string was always stored, in the query column, but the row
// never showed it. It gets its own table now.
function hookQueryHtml(x) {
  if (!x.query) return "";
  let params = [];
  try { params = Array.from(new URLSearchParams(x.query).entries()); } catch (e) { params = []; }
  if (!params.length) return `<p class="muted">Query string</p><pre class="tab-body">${esc(x.query)}</pre>`;
  return `<p class="muted">Query string</p><table class="hook-query"><thead><tr><th>Name</th><th>Value</th></tr></thead><tbody>` +
    params.map(([k, v]) => `<tr><td>${esc(k)}</td><td>${esc(v)}</td></tr>`).join("") + `</tbody></table>`;
}

function renderHookList(list) {
  lastHookList = list;
  const total = list.length;
  const shown = hookMethodFilter === "all" ? list : list.filter((x) => (x.method || "") === hookMethodFilter);
  const countEl = $("hook-count");
  if (countEl) {
    countEl.textContent = hookMethodFilter === "all"
      ? `${total} request${total === 1 ? "" : "s"}`
      : `${shown.length} of ${total} requests`;
  }
  // Requests that arrived since the last render. On the first render of
  // an inbox they are all new, so nothing is announced yet.
  const fresh = list.filter((x) => !hookSeenIds.has(x.id));
  if (hookListRendered && fresh.length) {
    const newest = fresh[0];
    const label = newest.source === "simulate" ? "Test (from this page)" : "Real request";
    const announce = $("hook-announce");
    if (announce) announce.textContent = `New request received: ${newest.method}, ${label}.`;
  }
  const openIds = new Set(Array.from(document.querySelectorAll(".hook-item[data-id]")).filter((el) => el.open).map((el) => el.dataset.id));
  $("hook-list").innerHTML = shown.length ? `<div style="margin:10px 0"><button type="button" class="btn btn-secondary" id="hook-expand-all">Expand all</button> <button type="button" class="btn btn-secondary" id="hook-collapse-all">Collapse all</button></div>` + shown.map((x, i) => {
    let headers = [];
    try { headers = JSON.parse(x.headers_json || "[]"); } catch (e) { headers = []; }
    // The path is the same on every row, so the summary shows what
    // differs instead: sender IP, content type, and size. The row header
    // shows only the time, so the content type and size appear once.
    const label = x.source === "simulate" ? "Test (from this page)" : "Real request";
    // The newest request auto-expands the first time it is seen, whether
    // that is on opening the inbox or when it arrives while watching.
    // The New badge is only for requests that arrived while watching,
    // so reopening an inbox does not mark every old request as new.
    const unseen = !hookSeenIds.has(x.id);
    const isNew = !hookListRendered ? false : unseen;
    const isNewest = i === 0;
    const open = openIds.has(x.id) || (isNewest && unseen);
    const methodClass = "method-" + String(x.method || "").toLowerCase();
    const contentType = headerValue(headers, "content-type") || "no content type";
    const size = fmtBytes(bodyBytes(x.body_text || ""));
    const ip = senderIp(headers);
    const summaryLine = `From ${ip || "unknown sender"} · ${contentType} · ${size}`;
    const sender = headers.filter((h) => !isInfraHeader(h.name));
    const infra = headers.filter((h) => isInfraHeader(h.name));
    const headerLines = (rows) => rows.map((h) => `${h.name}: ${displayHeaderValue(h.name, h.value)}`).join("\n") || "No headers received.";
    const bodyText = x.body_text || "";
    return `<details class="hook-item" data-id="${esc(x.id)}"${open ? " open" : ""}><summary><span class="method-badge ${esc(methodClass)}">${esc(x.method)}</span> <span class="hook-label">${esc(label)}</span>${isNew ? ` <span class="new-badge">New</span>` : ""} <span class="hook-meta">${new Date(x.received_at).toLocaleString()}</span></summary><p class="hook-summary">${esc(summaryLine)}</p>${hookQueryHtml(x)}<p class="muted">Sender headers</p><pre class="tab-body">${esc(headerLines(sender))}</pre>${infra.length ? `<details><summary>Infrastructure headers (${infra.length})</summary><pre class="tab-body">${esc(headerLines(infra))}</pre></details>` : ""}<p class="muted">Body</p><div class="body-tabs" role="group" aria-label="Body view"><button type="button" class="body-tab active" data-action="body-tab" data-body-tab="pretty">Pretty</button><button type="button" class="body-tab" data-action="body-tab" data-body-tab="raw">Raw</button></div><pre class="tab-body body-pretty">${esc(prettyBodyText(bodyText))}</pre><pre class="tab-body body-raw hidden">${esc(bodyText)}</pre><div class="hook-actions"><button type="button" data-action="copy-body">Copy body</button><button type="button" data-action="copy-curl">Copy as cURL</button><button type="button" data-action="delete-request">Delete request</button></div></details>`;
  }).join("") : (total ? "<p class='muted'>No requests with this method yet.</p>" : "<p class='muted'>No requests yet. Send one to the endpoint above.</p>");
  for (const x of list) hookSeenIds.add(x.id);
  hookListRendered = true;
  const expandAll = $("hook-expand-all");
  if (expandAll) {
    expandAll.addEventListener("click", () => document.querySelectorAll(".hook-item").forEach((d) => { d.open = true; }));
    $("hook-collapse-all").addEventListener("click", () => document.querySelectorAll(".hook-item").forEach((d) => { d.open = false; }));
  }
}

// Per-request actions live on the list container, not on each row, so they
// survive the poll re-rendering the rows underneath them.
$("hook-list").addEventListener("click", async (e) => {
  const btn = e.target.closest("[data-action]");
  if (!btn) return;
  const item = btn.closest(".hook-item");
  if (btn.dataset.action === "body-tab") {
    if (!item) return;
    const tab = btn.dataset.bodyTab;
    item.querySelectorAll(".body-tab").forEach((b) => b.classList.toggle("active", b === btn));
    item.querySelector(".body-pretty").classList.toggle("hidden", tab !== "pretty");
    item.querySelector(".body-raw").classList.toggle("hidden", tab !== "raw");
    return;
  }
  const id = item ? item.dataset.id : null;
  const req = lastHookList.find((x) => x.id === id);
  if (!req || !inboxId) return;
  if (btn.dataset.action === "copy-body") {
    try { await navigator.clipboard.writeText(req.body_text || ""); btn.textContent = "Copied."; } catch (err) { btn.textContent = "Copy failed."; }
  } else if (btn.dataset.action === "copy-curl") {
    try { await navigator.clipboard.writeText(hookCurl(req, $("inbox-url").textContent.trim())); btn.textContent = "Copied."; } catch (err) { btn.textContent = "Copy failed."; }
  } else if (btn.dataset.action === "delete-request") {
    await fetch(`/api/webhooks/${inboxId}/requests/${encodeURIComponent(id)}`, { method: "DELETE", headers: inboxHeaders() });
    refreshHooks();
  }
});

$("hook-method-filter").addEventListener("change", () => {
  hookMethodFilter = $("hook-method-filter").value;
  renderHookList(lastHookList);
});

$("hook-clear-all").addEventListener("click", async () => {
  if (!inboxId) return;
  if (!window.confirm || !window.confirm(`Delete all ${hookRequestCount} requests in this inbox?`)) return;
  await fetch(`/api/webhooks/${inboxId}/requests`, { method: "DELETE", headers: inboxHeaders() });
  refreshHooks();
});
$("create-inbox").addEventListener("click", async () => {
  const r = await fetch("/api/webhooks", { method: "POST" });
  const d = await r.json();
  inboxId = d.id;
  inboxToken = d.readToken || null;
  inboxExpiresAt = d.expiresAt;
  hookSeenIds = new Set();
  hookListRendered = false;
  lastHookKey = "";
  $("inbox").classList.remove("hidden");
  $("inbox-url").textContent = d.endpoint;
  $("inbox-meta").textContent = `Created ${new Date().toLocaleString()}, expires ${fmtRelative(d.expiresAt)}.`;
  renderTryIt();
  saveInbox({ id: d.id, readToken: inboxToken, createdAt: Date.now(), expiresAt: d.expiresAt });
  loadInboxList();
  refreshHooks();
  startHookLive();
  // The endpoint used to appear below the fold, under My inboxes, so people
  // thought nothing happened. Bring it into view and highlight it.
  const row = $("endpoint-row");
  if (row) {
    if (row.scrollIntoView) row.scrollIntoView({ behavior: "smooth", block: "center" });
    row.classList.add("endpoint-highlight");
    setTimeout(() => row.classList.remove("endpoint-highlight"), 3000);
  }
});
$("copy-inbox").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText($("inbox-url").textContent);
    $("copy-inbox-msg").textContent = "Copied.";
  } catch (e) {
    $("copy-inbox-msg").textContent = "Copy failed, select the endpoint text.";
  }
});
document.querySelectorAll(".try-tab").forEach((t) => t.addEventListener("click", () => {
  document.querySelectorAll(".try-tab").forEach((x) => x.classList.remove("active"));
  t.classList.add("active");
  trySnippetLang = t.dataset.snippet;
  renderTryIt();
}));
$("copy-snippet").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText($("try-snippet").textContent);
    $("copy-snippet-msg").textContent = "Copied.";
  } catch (e) {
    $("copy-snippet-msg").textContent = "Copy failed, select the snippet text.";
  }
});
$("copy-inbox-link").addEventListener("click", async () => {
  if (!inboxId) return;
  // The id goes in the fragment, not the query string: the fragment is
  // never sent to the server, so it never lands in server logs, and it is
  // stripped from the Referer.
  try { await navigator.clipboard.writeText(`${location.origin}/#inbox=${inboxId}${inboxToken ? "&token=" + inboxToken : ""}`); } catch (e) {}
});
$("simulate-hook").addEventListener("click", async () => {
  if (!inboxId) return;
  await fetch(`/api/webhooks/${inboxId}/simulate`, { method: "POST", headers: inboxHeaders() });
  refreshHooks();
});
$("refresh-hook").addEventListener("click", refreshHooks);

initTheme();
loadHistory();
loadInboxList();
// The reopen id is read from the fragment first, and from the query string
// as a fallback for links shared before the fragment form existed. A query
// link is rewritten to the fragment form on load, so the id does not linger
// in the query string or in history.
const inboxParam = new URLSearchParams(location.hash.slice(1)).get("inbox") || new URLSearchParams(location.search).get("inbox");
if (inboxParam) {
  const inboxTokenParam = new URLSearchParams(location.hash.slice(1)).get("token");
  openInbox(inboxTokenParam ? `#inbox=${inboxParam}&token=${inboxTokenParam}` : inboxParam);
  if (new URLSearchParams(location.search).get("inbox")) {
    try { history.replaceState(null, "", `/#inbox=${encodeURIComponent(inboxIdFromInput(inboxParam))}`); } catch (e) {}
  }
}
// A shared inspection link (?url=...&method=...) fills the form, and runs
// it on open only for GET and HEAD. A link that could make a visitor's
// browser fire a DELETE or POST at a third party just by being opened is
// a cross-site request forgery with extra steps, so write methods wait
// for a real click on Inspect. It is skipped when an inbox link is also
// present, so the inbox tab wins.
const shareParams = new URLSearchParams(location.search);
const sharedUrl = shareParams.get("url");
if (sharedUrl && !inboxParam) {
  const sharedMethod = (shareParams.get("method") || "GET").toUpperCase();
  const methodSelect = $("method");
  if (Array.from(methodSelect.options).some((o) => o.value === sharedMethod)) methodSelect.value = sharedMethod;
  $("url").value = sharedUrl;
  if (sharedMethod === "GET" || sharedMethod === "HEAD") {
    $("inspect-form").requestSubmit();
  } else {
    const err = $("inspect-error");
    err.textContent = `This shared link asks for a ${sharedMethod} request, which can change something on the target. Review the URL, then press Inspect yourself if you want to send it.`;
    err.classList.remove("hidden");
  }
}

