export interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
  BASE_URL: string;
  WEBHOOK_QUEUE: Queue<WebhookQueueMessage>;
  INBOX_DO: DurableObjectNamespace;
}

// Claim check: the queue carries only the ids, never the body. The full
// webhook message stays in D1 and the consumer reads it from there.
interface WebhookQueueMessage {
  webhookId: string;
  requestId: string;
}

const MAX_BODY = 200 * 1024;
const MAX_REDIRECTS = 5;
// The outgoing fetcher identifies itself, so abuse can be traced.
const USER_AGENT = "HTTP-Inspector/1.0 (+https://http.avenash-kumar.com)";

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

// Subdomains come from Certificate Transparency logs, the public record of
// every TLS certificate issued, so any subdomain with a certificate shows up
// there. crt.sh exposes them as JSON with no key. This is best effort, not a
// census: a subdomain with no certificate never appears, and a wildcard
// certificate (*.example.com) reveals no names.
const SUBDOMAIN_LOOKUP_TIMEOUT_MS = 15000;
const SUBDOMAIN_MAX_RETURN = 100;
const SUBDOMAIN_MAX_RESPONSE_BYTES = 8 * 1024 * 1024;

/**
 * Direct children of `host` from a list of certificate names: exactly one
 * label deeper than the host, lowercased, deduped, sorted. Wildcards, email
 * addresses, and the host itself are dropped.
 */
export function directSubdomains(host: string, names: string[]): string[] {
  const h = host.toLowerCase();
  const hostLabels = h.split(".").length;
  const out = new Set<string>();
  for (const raw of names) {
    const name = raw.trim().toLowerCase();
    if (!name || name.includes("@") || name.includes("*")) continue;
    if (name === h) continue;
    if (!name.endsWith("." + h)) continue;
    if (name.split(".").length !== hostLabels + 1) continue;
    out.add(name);
  }
  return [...out].sort();
}

// Subdomain results are cached in D1, one row per host, so a repeat lookup
// is a single row read instead of another call to the certificate logs.
// The cache lives for a day; when both live sources fail, a stale row is
// still served rather than an error.
const SUBDOMAIN_CACHE_TTL_MS = 24 * 60 * 60 * 1000;
const SUBDOMAIN_NOTE = "From Certificate Transparency logs: only subdomains with a TLS certificate appear here, so this is not a complete list.";

export interface SubdomainCacheRow {
  subdomains: string[];
  source: string;
  fetchedAt: number;
}

export async function readSubdomainCache(db: D1Database, host: string): Promise<SubdomainCacheRow | null> {
  const row = await db.prepare("SELECT subdomains_json, source, fetched_at FROM subdomain_cache WHERE host = ?").bind(host).first<{ subdomains_json: string; source: string; fetched_at: number }>();
  if (!row) return null;
  let subdomains: string[] = [];
  try {
    subdomains = JSON.parse(row.subdomains_json);
  } catch {
    return null;
  }
  if (!Array.isArray(subdomains)) return null;
  return { subdomains, source: row.source, fetchedAt: row.fetched_at };
}

export async function writeSubdomainCache(db: D1Database, host: string, subdomains: string[], source: string): Promise<void> {
  await db.prepare("INSERT OR REPLACE INTO subdomain_cache (host, subdomains_json, source, fetched_at) VALUES (?, ?, ?, ?)").bind(host, JSON.stringify(subdomains), source, Date.now()).run();
}

// Certificate Transparency has more than one public frontend. crt.sh is
// tried first, with a couple of retries on server errors; Cert Spotter is
// the fallback when crt.sh still fails. Both need no key.
export async function fetchCrtShNames(host: string): Promise<string[]> {
  let lastError: any = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    if (attempt > 0) await new Promise((r) => setTimeout(r, 500 * attempt));
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), SUBDOMAIN_LOOKUP_TIMEOUT_MS);
    try {
      const res = await fetch(`https://crt.sh/?q=%25.${encodeURIComponent(host)}&output=json`, {
        signal: controller.signal,
        headers: { "user-agent": USER_AGENT },
      });
      if (res.ok) {
        const text = await readCappedText(res, SUBDOMAIN_MAX_RESPONSE_BYTES);
        const certs = JSON.parse(text) as { name_value?: string }[];
        const names: string[] = [];
        for (const cert of Array.isArray(certs) ? certs : []) {
          if (typeof cert?.name_value === "string") names.push(...cert.name_value.split("\n"));
        }
        return names;
      }
      lastError = new Error(`crt.sh failed with status ${res.status}`);
      await res.text().catch(() => {});
      if (res.status < 500 || res.status >= 600) break;
    } catch (e: any) {
      lastError = e;
      break;
    } finally {
      clearTimeout(timer);
    }
  }
  throw lastError || new Error("crt.sh lookup failed");
}

export async function fetchCertSpotterNames(host: string): Promise<string[]> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), SUBDOMAIN_LOOKUP_TIMEOUT_MS);
  try {
    const res = await fetch(`https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(host)}&include_subdomains=true&expand=dns_names`, {
      signal: controller.signal,
      headers: { "user-agent": USER_AGENT },
    });
    if (!res.ok) throw new Error(`Cert Spotter failed with status ${res.status}`);
    const text = await readCappedText(res, SUBDOMAIN_MAX_RESPONSE_BYTES);
    const issuances = JSON.parse(text) as { dns_names?: string[] }[];
    const names: string[] = [];
    for (const item of Array.isArray(issuances) ? issuances : []) {
      if (Array.isArray(item?.dns_names)) names.push(...item.dns_names);
    }
    return names;
  } finally {
    clearTimeout(timer);
  }
}

// The latest certificate issued for one host, from the same Certificate
// Transparency data as the subdomain lookup. Workers fetch does not expose
// the TLS version or cipher of the outgoing connection, so this is what the
// TLS tab shows instead: the issuer, validity dates, and expiry of the
// newest certificate that covers the host. A cert covers the host when one
// of its names is the host itself, or a wildcard for exactly one label
// deeper. Honest limit: CT
// logs record issued certificates, so the live server may serve a different
// certificate than the latest one issued.
export interface LatestCert {
  issuer: string;
  commonName: string;
  notBefore: string;
  notAfter: string;
  serialNumber: string;
}

// One crt.sh query with retries on server errors, like the subdomain
// lookup. A fresh timer is started for every attempt: the timer used to
// span all three attempts, so a slow first attempt could eat the whole
// 15 second budget and abort a retry mid-flight, which surfaced live as
// "Certificate lookup failed: The operation was aborted". Returns the
// parsed certificate rows.
async function queryCrtSh(q: string, fetchFn: typeof fetch = fetch): Promise<{ issuer_name?: string; common_name?: string; not_before?: string; not_after?: string; serial_number?: string; name_value?: string }[]> {
  let lastError: any = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    if (attempt > 0) await new Promise((r) => setTimeout(r, 500 * attempt));
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), SUBDOMAIN_LOOKUP_TIMEOUT_MS);
    try {
      const res = await fetchFn(`https://crt.sh/?q=${encodeURIComponent(q)}&output=json`, {
        signal: controller.signal,
        headers: { "user-agent": USER_AGENT },
      });
      if (res.ok) {
        const text = await readCappedText(res, SUBDOMAIN_MAX_RESPONSE_BYTES);
        const certs = JSON.parse(text) as { issuer_name?: string; common_name?: string; not_before?: string; not_after?: string; serial_number?: string; name_value?: string }[];
        return Array.isArray(certs) ? certs : [];
      }
      lastError = new Error(`crt.sh failed with status ${res.status}`);
      await res.text().catch(() => {});
      if (res.status < 500 || res.status >= 600) break;
    } catch (e: any) {
      lastError = e;
      break;
    } finally {
      clearTimeout(timer);
    }
  }
  throw lastError || new Error("crt.sh lookup failed");
}

// Cert Spotter issuances API: the same Certificate Transparency data as
// crt.sh, used when crt.sh fails. Each issuance carries the DNS names,
// issuer, validity dates, and serial. No key is needed. The rows are
// normalized into the same shape as crt.sh rows, so pickLatestCert works
// unchanged on them.
async function queryCertSpotter(domain: string, fetchFn: typeof fetch = fetch): Promise<{ issuer_name?: string; common_name?: string; not_before?: string; not_after?: string; serial_number?: string; name_value?: string }[]> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), SUBDOMAIN_LOOKUP_TIMEOUT_MS);
  try {
    const res = await fetchFn(`https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names&expand=issuer`, {
      signal: controller.signal,
      headers: { "user-agent": USER_AGENT },
    });
    if (!res.ok) throw new Error(`Cert Spotter failed with status ${res.status}`);
    const text = await readCappedText(res, SUBDOMAIN_MAX_RESPONSE_BYTES);
    const issuances = JSON.parse(text) as any[];
    const rows: { issuer_name?: string; common_name?: string; not_before?: string; not_after?: string; serial_number?: string; name_value?: string }[] = [];
    for (const item of Array.isArray(issuances) ? issuances : []) {
      const dnsNames = Array.isArray(item?.dns_names) ? item.dns_names.filter((n: unknown) => typeof n === "string") : [];
      const issuer = item?.issuer;
      const issuerName = typeof issuer === "string" ? issuer : (issuer?.cname || issuer?.name || "");
      const notBefore = typeof item?.not_before === "string" ? item.not_before : "";
      const notAfter = typeof item?.not_after === "string" ? item.not_after : "";
      if (!notBefore || !notAfter) continue;
      rows.push({
        issuer_name: issuerName,
        common_name: dnsNames[0] || "",
        not_before: notBefore,
        not_after: notAfter,
        serial_number: typeof item?.serial === "string" ? item.serial : "",
        name_value: dnsNames.join("\n"),
      });
    }
    return rows;
  } finally {
    clearTimeout(timer);
  }
}

// The newest certificate in the rows that covers the host: one of its names
// is the host itself, or a wildcard for exactly one label deeper (so
// *.example.com covers www.example.com, but not example.com itself).
function pickLatestCert(
  certs: { issuer_name?: string; common_name?: string; not_before?: string; not_after?: string; serial_number?: string; name_value?: string }[],
  host: string,
): { issuer_name?: string; common_name?: string; not_before?: string; not_after?: string; serial_number?: string } | null {
  const h = host.toLowerCase();
  let best: { issuer_name?: string; common_name?: string; not_before?: string; not_after?: string; serial_number?: string } | null = null;
  for (const c of certs) {
    if (typeof c?.not_after !== "string" || typeof c?.not_before !== "string") continue;
    const names = (c.name_value || "").split("\n").map((n) => n.trim().toLowerCase());
    const covers = names.some((n) => {
      if (n === h) return true;
      if (!n.startsWith("*.")) return false;
      const base = n.slice(2);
      return h.endsWith("." + base) && h.split(".").length === base.split(".").length + 1;
    });
    if (!covers) continue;
    if (!best || Date.parse(c.not_after) > Date.parse(best.not_after || "")) best = c;
  }
  if (!best || typeof best.not_before !== "string" || typeof best.not_after !== "string") return null;
  return best;
}

function toLatestCert(best: { issuer_name?: string; common_name?: string; not_before?: string; not_after?: string; serial_number?: string } | null): LatestCert | null {
  if (!best) return null;
  return {
    issuer: best.issuer_name || "",
    commonName: best.common_name || "",
    notBefore: best.not_before as string,
    notAfter: best.not_after as string,
    serialNumber: best.serial_number || "",
  };
}

// The newest certificate for one host from crt.sh: an exact query first,
// then the parent domain's certificates for a host covered only by a
// wildcard (*.example.com). A two-label host has no parent worth asking:
// %.com would be the whole internet.
async function fetchLatestCertFromCrtSh(host: string, fetchFn: typeof fetch = fetch): Promise<LatestCert | null> {
  let best = pickLatestCert(await queryCrtSh(host, fetchFn), host);
  if (!best) {
    const parent = host.split(".").slice(1).join(".");
    if (parent.includes(".")) {
      best = pickLatestCert(await queryCrtSh(`%.${parent}`, fetchFn), host);
    }
  }
  return toLatestCert(best);
}

// The newest certificate for one host from Cert Spotter, the fallback when
// crt.sh fails or finds nothing. Same parent-domain fallback for wildcard
// only hosts: a query for the host itself does not return its parent's
// wildcard certificates.
async function fetchCertSpotterCert(host: string, fetchFn: typeof fetch = fetch): Promise<LatestCert | null> {
  let best = pickLatestCert(await queryCertSpotter(host, fetchFn), host);
  if (!best) {
    const parent = host.split(".").slice(1).join(".");
    if (parent.includes(".")) {
      best = pickLatestCert(await queryCertSpotter(parent, fetchFn), host);
    }
  }
  return toLatestCert(best);
}

// The latest certificate issued for one host, from Certificate Transparency.
// crt.sh is tried first; Cert Spotter is the fallback when crt.sh fails or
// finds nothing. Returns the certificate and which source it came from, or
// null when neither source has a certificate for the host. Throws only when
// both live sources fail, so the caller can serve a stale cached
// certificate instead of an error.
export async function fetchLatestCert(host: string, fetchFn: typeof fetch = fetch): Promise<{ cert: LatestCert | null; source: string }> {
  let lastError: any = null;
  try {
    const fromCrtSh = await fetchLatestCertFromCrtSh(host, fetchFn);
    if (fromCrtSh) return { cert: fromCrtSh, source: "crt.sh" };
  } catch (e: any) {
    lastError = e;
  }
  try {
    const fromSpotter = await fetchCertSpotterCert(host, fetchFn);
    if (fromSpotter) return { cert: fromSpotter, source: "Cert Spotter" };
  } catch (e: any) {
    lastError = e;
  }
  if (lastError) throw lastError;
  return { cert: null, source: "" };
}

// Certificate results are cached in D1, one row per host, like the
// subdomain cache, so a repeat lookup is a single row read instead of
// another call to the certificate logs. The cache lives for a day; when
// both live sources fail, a stale row is still served rather than an error.
const CERT_CACHE_TTL_MS = 24 * 60 * 60 * 1000;

export interface CertCacheRow {
  cert: LatestCert;
  source: string;
  fetchedAt: number;
}

export async function readCertCache(db: D1Database, host: string): Promise<CertCacheRow | null> {
  const row = await db.prepare("SELECT cert_json, source, fetched_at FROM cert_cache WHERE host = ?").bind(host).first<{ cert_json: string; source: string; fetched_at: number }>();
  if (!row) return null;
  let cert: LatestCert;
  try {
    cert = JSON.parse(row.cert_json);
  } catch {
    return null;
  }
  if (!cert || typeof cert.notBefore !== "string" || typeof cert.notAfter !== "string") return null;
  return { cert, source: row.source, fetchedAt: row.fetched_at };
}

export async function writeCertCache(db: D1Database, host: string, cert: LatestCert, source: string): Promise<void> {
  await db.prepare("INSERT OR REPLACE INTO cert_cache (host, cert_json, source, fetched_at) VALUES (?, ?, ?, ?)").bind(host, JSON.stringify(cert), source, Date.now()).run();
}

// One response shape for the certificate endpoint, shared by the live,
// cached, and stale paths, so the TLS tab reads the same fields either way.
function certResponse(host: string, cert: LatestCert, source: string, cached: boolean, stale: boolean): Response {
  const notAfterMs = Date.parse(cert.notAfter);
  const expired = Number.isFinite(notAfterMs) && notAfterMs <= Date.now();
  const daysLeft = Number.isFinite(notAfterMs) ? Math.floor((notAfterMs - Date.now()) / (24 * 60 * 60 * 1000)) : null;
  const note = stale
    ? "From Certificate Transparency logs: the latest certificate issued for this host. Showing the last saved certificate because the live lookup failed. The live server may serve a different certificate."
    : cached
      ? "From Certificate Transparency logs: the latest certificate issued for this host. Served from the saved certificate, refreshed at most once a day. The live server may serve a different certificate."
      : "From Certificate Transparency logs: the latest certificate issued for this host. The live server may serve a different certificate.";
  return json({
    host, source, cached, stale, ...cert, expired, daysLeft, note,
  });
}

function mediaTypeFor(contentType: string | null): "image" | "audio" | "video" | "pdf" | "binary" | "text" {
  const ct = (contentType || "").toLowerCase();
  if (ct.startsWith("image/")) return "image";
  if (ct.startsWith("audio/")) return "audio";
  if (ct.startsWith("video/")) return "video";
  if (ct.includes("application/pdf")) return "pdf";
  if (ct.startsWith("text/") || ct.includes("json") || ct.includes("xml") || ct.includes("javascript") || ct.includes("application/x-www-form-urlencoded")) return "text";
  if (!ct) return "text";
  return "binary";
}

function headersToArray(h: Headers): { name: string; value: string }[] {
  const out: { name: string; value: string }[] = [];
  h.forEach((value, name) => out.push({ name, value }));
  return out;
}

// Security headers on every HTTP response. The CSP is strict for scripts:
// the one inline theme script is allowed by its SHA-256 hash, and there is
// no unsafe-inline for scripts. Styles keep unsafe-inline because the
// waterfall bars and media previews set widths through inline style
// attributes. Images, media, and embedded previews may come from any https
// origin because the tool previews the inspected site's own media. HSTS is
// NOT set here: Cloudflare's edge already sends it (confirmed live:
// max-age=15552000, includeSubDomains, preload), and a second copy would
// duplicate the header.
const CSP = [
  "default-src 'self'",
  "script-src 'self' 'sha256-Bx91BCSPVG4lXxxNb9r5UlxxTJy2jfGvUtK9GcHcvd8='",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data: https:",
  "media-src 'self' https:",
  "object-src 'self' https:",
  "connect-src 'self'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
  "form-action 'self'",
].join("; ");
const SECURITY_HEADERS: Record<string, string> = {
  "content-security-policy": CSP,
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "permissions-policy": "camera=(), microphone=(), geolocation=()",
  "x-content-type-options": "nosniff",
};
function withSecurityHeaders(response: Response): Response {
  // A WebSocket upgrade (101) carries its socket on the Response; building
  // a new Response would drop it, so it passes through unchanged.
  if ((response as unknown as { webSocket?: WebSocket }).webSocket) return response;
  // Asset responses have immutable headers, so merge into a fresh Headers
  // object and build a new Response around the same body.
  const headers = new Headers(response.headers);
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
    if (!headers.has(name)) headers.set(name, value);
  }
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

async function routeFetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === "/health") return json({ ok: true });

    if (path.startsWith("/ws/inbox/")) {
      const id = path.slice("/ws/inbox/".length).split("/")[0];
      if (!id) return json({ error: "Inbox id is required" }, 400);
      if (request.headers.get("Upgrade") !== "websocket") {
        return json({ error: "Expected a WebSocket upgrade." }, 426);
      }
      if (!sameOriginRequest(request)) return json({ error: "Cross-site WebSocket requests are not allowed" }, 403);
      const readLimited = limited(inboxReadLimiter, clientIp(request));
      if (readLimited) return readLimited;
      // A browser cannot set headers on a WebSocket, so the private read
      // token rides in the query string here and nowhere else.
      const hook = await getAuthorizedInbox(env.DB, id, url.searchParams.get("token"));
      if (!hook) return json({ error: "Webhook inbox not found" }, 404);
      const stub = env.INBOX_DO.get(env.INBOX_DO.idFromName(id));
      return stub.fetch(new Request("http://do/ws", request));
    }

    if (path.startsWith("/demo/")) {
      const demoLimited = limited(demoLimiter, clientIp(request));
      if (demoLimited) return demoLimited;
      return handleDemo(request, url);
    }

    if (path.startsWith("/hook/")) {
      const id = path.slice(6).split("/")[0];
      return handleHook(request, env, id);
    }

    if (path.startsWith("/api/")) return handleApi(request, env, url);

    if (path === "/" || path === "/index.html") return env.ASSETS.fetch(request);
    return env.ASSETS.fetch(request);
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    return withSecurityHeaders(await routeFetch(request, env));
  },

  async queue(batch: MessageBatch<WebhookQueueMessage>, env: Env): Promise<void> {
    await handleQueue(batch, env);
  },

  async scheduled(_event: ScheduledEvent, env: Env): Promise<void> {
    await cleanupExpired(env.DB);
  },
};

// One room per inbox. It holds the browsers watching that inbox and pushes
// a note to them whenever a new webhook arrives. It stores nothing itself;
// the messages live in D1.
export class InboxRoom {
  private state: DurableObjectState;

  constructor(state: DurableObjectState, _env: Env) {
    this.state = state;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/ws") {
      if (request.headers.get("Upgrade") !== "websocket") {
        return new Response("Expected a WebSocket upgrade.", { status: 426 });
      }
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      this.state.acceptWebSocket(server);
      return new Response(null, { status: 101, webSocket: client });
    }
    if (url.pathname === "/push" && request.method === "POST") {
      const body = await request.text();
      let sent = 0;
      for (const ws of this.state.getWebSockets()) {
        try {
          ws.send(body);
          sent++;
        } catch {
          // The socket is gone; skip it.
        }
      }
      return json({ ok: true, sent });
    }
    return new Response("Not found", { status: 404 });
  }

  async webSocketMessage(_ws: WebSocket, _message: string | ArrayBuffer): Promise<void> {}
  async webSocketClose(_ws: WebSocket, _code: number, _reason: string, _wasClean: boolean): Promise<void> {}
  async webSocketError(_ws: WebSocket, _error: unknown): Promise<void> {}
};

async function handleQueue(batch: MessageBatch<WebhookQueueMessage>, env: Env): Promise<void> {
  for (const msg of batch.messages) {
    try {
      const { webhookId, requestId } = msg.body;
      const row = await env.DB.prepare("SELECT * FROM webhook_requests WHERE id = ?").bind(requestId).first();
      if (!row) {
        msg.ack();
        continue;
      }
      const stub = env.INBOX_DO.get(env.INBOX_DO.idFromName(webhookId));
      const res = await stub.fetch(
        new Request("http://do/push", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ type: "webhook", webhookId, requestId }),
        }),
      );
      if (!res.ok) throw new Error(`inbox push failed with status ${res.status}`);
      msg.ack();
    } catch (e) {
      console.error("webhook queue message failed, retrying", e);
      msg.retry();
    }
  }
}

async function handleDemo(request: Request, url: URL): Promise<Response> {
  const parts = url.pathname.split("/").filter(Boolean);
  const name = parts[1] || "";

  if (name === "200") {
    return json({ demo: "ok", status: 200, message: "This is a demo 200 response from the HTTP Inspector itself." });
  }
  if (name === "404") {
    return json({ demo: "not-found", status: 404, message: "This is a demo 404 response from the HTTP Inspector itself." }, 404);
  }
  if (name === "cookies") {
    // One well-flagged cookie and one with no flags at all, so the Cookies
    // tab has both a pass and a warning to show.
    const headers = new Headers({ "content-type": "application/json" });
    headers.append("set-cookie", "demo=ok; Path=/; HttpOnly; Secure; SameSite=Lax");
    headers.append("set-cookie", "tracking=abc; Path=/");
    return new Response(JSON.stringify({ demo: "cookies", message: "This demo sets two cookies, one with all flags and one with none." }), { headers });
  }
  if (name === "headers") {
    return json({ demo: "headers", method: request.method, url: url.toString(), headers: headersToArray(request.headers) });
  }
  if (name === "slow") {
    const ms = Math.min(5000, Math.max(100, Number(url.searchParams.get("ms") || "2000")));
    await new Promise((r) => setTimeout(r, ms));
    return json({ demo: "slow", waitedMs: ms, message: `Waited ${ms} ms before responding.` });
  }
  if (name === "image") {
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="600" height="300"><rect width="600" height="300" fill="#0B1526"/><rect x="40" y="40" width="520" height="220" rx="16" fill="#4F46E5"/><text x="300" y="165" font-family="sans-serif" font-size="42" font-weight="bold" fill="#ffffff" text-anchor="middle">HTTP Inspector demo</text></svg>`;
    return new Response(svg, { headers: { "content-type": "image/svg+xml" } });
  }
  if (name === "big") {
    // A response over the 200 KB body cap, so the Body tab shows the
    // truncated marker. The filler is plain text, so the size is exact.
    const chunk = "x".repeat(1024);
    const body = JSON.stringify({ demo: "big", message: "A response over the 200 KB body cap, so the Body tab shows the truncated marker.", filler: Array.from({ length: 205 }, () => chunk) });
    return new Response(body, { headers: { "content-type": "application/json" } });
  }
  if (name === "redirect") {
    const n = Math.min(5, Math.max(0, Number(parts[2] || "0")));
    if (n <= 0) return json({ demo: "redirect", status: 200, message: "End of the demo redirect chain." });
    return new Response(null, { status: 302, headers: { location: `/demo/redirect/${n - 1}` } });
  }
  return json({ error: "Unknown demo. Try /demo/200, /demo/redirect/3, /demo/404, /demo/cookies, /demo/headers, /demo/slow, /demo/big, or /demo/image." }, 404);
}

async function fetchTarget(target: URL, env: Env, init: RequestInit): Promise<Response> {
  let ownHost = "";
  try { ownHost = new URL(env.BASE_URL).hostname; } catch { ownHost = ""; }
  if (ownHost && target.hostname === ownHost && target.pathname.startsWith("/demo/")) {
    return handleDemo(new Request(target.toString(), { method: init.method || "GET", headers: init.headers }), target);
  }
  return fetch(target.toString(), init);
}

// --- Shared rate limiting ---
// One approach, reused by every limited endpoint: an in-memory sliding
// window per key. It costs no D1 rows at all. It resets when the isolate
// restarts and each isolate keeps its own counters, so it is a best-effort
// brake on abuse, not a hard global quota.
export function createRateLimiter(limit: number, windowMs: number) {
  const hits = new Map<string, number[]>();
  return {
    check(key: string, now = Date.now()): { allowed: boolean; retryAfterMs: number } {
      // The map itself is bounded. Keys include caller-chosen values such
      // as inbox ids, so without pruning a stream of distinct keys would
      // grow the isolate's memory for as long as it lives.
      if (hits.size > 10000) {
        for (const [k, v] of hits) {
          if (!v.some((t) => now - t < windowMs)) hits.delete(k);
        }
        while (hits.size > 10000) {
          const oldest = hits.keys().next().value;
          if (oldest === undefined) break;
          hits.delete(oldest);
        }
      }
      const recent = (hits.get(key) || []).filter((t) => now - t < windowMs);
      if (recent.length >= limit) {
        return { allowed: false, retryAfterMs: windowMs - (now - recent[0]) };
      }
      recent.push(now);
      hits.set(key, recent);
      return { allowed: true, retryAfterMs: 0 };
    },
  };
}

export function clientIp(request: Request): string {
  // Only the header Cloudflare itself sets. X-Forwarded-For is
  // caller-supplied wherever cf-connecting-ip is missing, so trusting it
  // as a fallback would let a caller pick a fresh rate limit bucket per
  // request in any environment that does not strip it.
  const cf = request.headers.get("cf-connecting-ip");
  return cf ? cf.trim() : "unknown";
}

// CSRF brake for browser callers. A request with no Origin at all is not a
// browser form or fetch (curl and the e2e API client send none), so it
// passes; a browser always sends Origin on a cross-site POST and on a
// WebSocket upgrade, and that Origin must be this site. Sec-Fetch-Site is
// checked too, for the browsers that send it.
export function sameOriginRequest(request: Request): boolean {
  const site = request.headers.get("sec-fetch-site");
  if (site === "cross-site") return false;
  const origin = request.headers.get("origin");
  if (!origin) return true;
  try {
    return new URL(origin).origin === new URL(request.url).origin;
  } catch {
    return false;
  }
}

function limited(limiter: ReturnType<typeof createRateLimiter>, key: string): Response | null {
  const rl = limiter.check(key);
  if (rl.allowed) return null;
  return new Response(JSON.stringify({ error: "Too many requests. Try again shortly." }), {
    status: 429,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "retry-after": String(Math.max(1, Math.ceil(rl.retryAfterMs / 1000))),
    },
  });
}

// Per-endpoint limits. Creating inboxes is rare (10 a minute per IP);
// posting to an inbox is keyed per IP and inbox (120 a minute); reading an
// inbox is 60 a minute per IP, which covers the 3 second poll with room.
const createInboxLimiter = createRateLimiter(10, 60_000);
const hookPostLimiter = createRateLimiter(120, 60_000);
const inboxReadLimiter = createRateLimiter(60, 60_000);
const inspectRateLimiter = createRateLimiter(60, 60_000);
// Writes (POST, PUT, PATCH, DELETE with a body) get a stricter limit than
// plain GETs, since they can change state on the target.
const inspectWriteLimiter = createRateLimiter(20, 60_000);
// Every hook post also counts against a plain per-IP limit. The per-inbox
// limit alone could be sidestepped by posting to a fresh random inbox id
// each time, and each of those posts still costs a D1 read.
const hookIpLimiter = createRateLimiter(240, 60_000);
const demoLimiter = createRateLimiter(120, 60_000);

// --- SSRF protection ---
// The inspector fetches whatever URL the visitor asks for, so it must never
// fetch an internal target. Three layers:
//   1. The hostname itself is checked against private ranges (isPrivateHost).
//   2. The hostname is resolved via DNS-over-HTTPS and every returned IP is
//      checked (checkTargetPublic), so a public-looking name that resolves
//      to a private address is blocked too.
//   3. Every redirect hop is checked the same way before it is followed.
// Plus a per-IP rate limit on the fetch endpoints, held in memory (no D1
// cost). Honest limit: the DNS check and the Worker's own fetch use
// different resolvers, so if a hostname's DNS changes between the check and
// the fetch, a private address could still be reached. The check closes the
// stable cases (a name that already resolves privately, a redirect to a
// private address); it cannot close a record that flips in between.

function parseIPv4(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null;
    const v = Number(p);
    if (v < 0 || v > 255) return null;
    n = n * 256 + v;
  }
  return n;
}

function isPrivateIPv4(n: number): boolean {
  const top = n >>> 24;
  if (top === 0 || top === 10 || top === 127) return true; // 0/8, 10/8, 127/8
  // Bitwise & yields a signed 32-bit value, so compare unsigned (>>> 0);
  // without it, 192.168.0.1 and friends never match their own masks.
  if (((n & 0xfff00000) >>> 0) === 0xac100000) return true; // 172.16/12
  if (((n & 0xffff0000) >>> 0) === 0xc0a80000) return true; // 192.168/16
  if (((n & 0xffff0000) >>> 0) === 0xa9fe0000) return true; // 169.254/16 link local, incl. 169.254.169.254
  if (((n & 0xffc00000) >>> 0) === 0x64400000) return true; // 100.64/10 CGNAT
  if (((n & 0xffffff00) >>> 0) === 0xc0000000) return true; // 192.0.0/24 protocol assignments
  if (((n & 0xffffff00) >>> 0) === 0xc0000200) return true; // 192.0.2/24 TEST-NET-1
  if (((n & 0xffffff00) >>> 0) === 0xc0586300) return true; // 192.88.99/24 deprecated 6to4 relay
  if (((n & 0xfffe0000) >>> 0) === 0xc6120000) return true; // 198.18/15 benchmarking
  if (((n & 0xffffff00) >>> 0) === 0xc6336400) return true; // 198.51.100/24 TEST-NET-2
  if (((n & 0xffffff00) >>> 0) === 0xcb007100) return true; // 203.0.113/24 TEST-NET-3
  if (top >= 224) return true; // 224/4 multicast and 240/4 reserved, incl. 255.255.255.255
  return false;
}

// Parses an IPv6 address (no brackets) to a 128-bit bigint, handling ::
// compression and an embedded IPv4 tail in dotted or hex form. Returns null
// for anything that is not a valid IPv6 address.
function parseIPv6(ip: string): bigint | null {
  let addr = ip.toLowerCase();
  let tail: number | null = null;
  if (addr.includes(".")) {
    const lastColon = addr.lastIndexOf(":");
    const n = parseIPv4(addr.slice(lastColon + 1));
    if (n === null) return null;
    tail = n;
    addr = addr.slice(0, lastColon);
  }
  const halves = addr.split("::");
  if (halves.length > 2) return null;
  const parseGroups = (s: string): number[] | null => {
    if (s === "") return [];
    const out: number[] = [];
    for (const g of s.split(":")) {
      if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
      out.push(parseInt(g, 16));
    }
    return out;
  };
  const left = parseGroups(halves[0]);
  const right = halves.length === 2 ? parseGroups(halves[1]) : [];
  if (left === null || right === null) return null;
  const want = tail === null ? 8 : 6;
  let groups: number[];
  if (halves.length === 2) {
    const missing = want - left.length - right.length;
    if (missing < 0) return null;
    groups = [...left, ...Array(missing).fill(0), ...right];
  } else {
    if (left.length !== want) return null;
    groups = left;
  }
  let value = 0n;
  for (const g of groups) value = (value << 16n) | BigInt(g);
  if (tail !== null) value = (value << 32n) | BigInt(tail);
  return value;
}

// True when the IP is private, loopback, or link-local. An unparseable value
// is refused rather than guessed.
export function isPrivateIP(ip: string): boolean {
  const v = ip.trim().toLowerCase();
  if (v.includes(":")) {
    const n = parseIPv6(v);
    if (n === null) return true;
    if (n === 0n) return true; // :: (unspecified)
    if (n === 1n) return true; // ::1 loopback
    if ((n >> 121n) === 126n) return true; // fc00::/7 unique local
    if ((n >> 118n) === 1018n) return true; // fe80::/10 link local
    if ((n >> 118n) === 1019n) return true; // fec0::/10 site local (deprecated, still routed by some stacks)
    if ((n >> 120n) === 0xffn) return true; // ff00::/8 multicast
    if ((n >> 64n) === (0x0100n << 48n)) return true; // 100::/64 discard only
    if ((n >> 96n) === 0x20010db8n) return true; // 2001:db8::/32 documentation
    if ((n >> 96n) === 0x20010000n) return true; // 2001::/32 Teredo, embeds an obfuscated IPv4
    if ((n >> 112n) === 0x5f00n) return true; // 5f00::/16 SRv6 SIDs
    if ((n >> 32n) === 0xffffn) return isPrivateIPv4(Number(n & 0xffffffffn)); // ::ffff:a.b.c.d
    // NAT64 carries a plain IPv4 in the low 32 bits, so 64:ff9b::a9fe:a9fe
    // is the cloud metadata address wearing an IPv6 coat. The well-known
    // prefix is judged by what it embeds; the local-use prefix is refused
    // outright, since what it reaches is by definition local.
    if ((n >> 32n) === (0x0064ff9bn << 64n)) return isPrivateIPv4(Number(n & 0xffffffffn)); // 64:ff9b::/96
    if ((n >> 80n) === 0x0064ff9b0001n) return true; // 64:ff9b:1::/48 local-use NAT64
    if ((n >> 112n) === 0x2002n) return isPrivateIPv4(Number((n >> 80n) & 0xffffffffn)); // 2002::/16 6to4 embeds its relay IPv4
    return false;
  }
  const n = parseIPv4(v);
  if (n === null) return true;
  return isPrivateIPv4(n);
}

export function isPrivateHost(host: string): boolean {
  const h = host.toLowerCase().replace(/\.$/, "");
  if (h === "localhost") return true;
  if (h.endsWith(".local") || h.endsWith(".internal")) return true;
  let ip = h;
  if (ip.startsWith("[") && ip.endsWith("]")) ip = ip.slice(1, -1);
  if (ip.includes(":") || /^\d+\.\d+\.\d+\.\d+$/.test(ip)) return isPrivateIP(ip);
  return false;
}

// DNS-over-HTTPS (Cloudflare), JSON form. A and AAAA are asked in parallel.
// Results are cached for 60 seconds in memory, so a redirect chain or a
// repeat inspection of one host does not re-ask for every hop.
const DOH_URL = "https://cloudflare-dns.com/dns-query";
const DOH_TIMEOUT_MS = 5000;
const DNS_CACHE_TTL_MS = 60_000;
const dnsCache = new Map<string, { ips: string[]; at: number }>();
export function clearDnsCache(): void { dnsCache.clear(); }

// One DNS-over-HTTPS question, JSON form. A missing answer, a failed
// lookup, or a timeout all come back as an empty list, never a throw, so
// callers decide what an empty answer means.
async function dohQuery(host: string, type: string, answerType: number, fetchFn: typeof fetch = fetch): Promise<string[]> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), DOH_TIMEOUT_MS);
  try {
    const res = await fetchFn(`${DOH_URL}?name=${encodeURIComponent(host)}&type=${type}`, {
      headers: { accept: "application/dns-json" },
      signal: controller.signal,
    });
    if (!res.ok) return [];
    const data = (await res.json()) as any;
    const answers = Array.isArray(data?.Answer) ? data.Answer : [];
    return answers
      .filter((a: any) => a?.type === answerType && typeof a?.data === "string")
      .map((a: any) => a.data as string);
  } catch {
    return [];
  } finally {
    clearTimeout(timer);
  }
}

export async function resolveHostIPs(host: string, fetchFn: typeof fetch = fetch): Promise<string[]> {
  const cached = dnsCache.get(host);
  if (cached && Date.now() - cached.at < DNS_CACHE_TTL_MS) return cached.ips;
  const [a, aaaa] = await Promise.all([dohQuery(host, "A", 1, fetchFn), dohQuery(host, "AAAA", 28, fetchFn)]);
  const ips = [...a, ...aaaa];
  if (dnsCache.size > 5000) dnsCache.clear();
  dnsCache.set(host, { ips, at: Date.now() });
  return ips;
}

// The full record set for the DNS tab: A, AAAA, CNAME, MX, and TXT, asked
// in parallel from the same DNS-over-HTTPS endpoint as resolveHostIPs.
// MX answers come back as "preference exchange" (for example "10
// mail.example.com.") and TXT answers keep their quotes, exactly as the
// DNS server returns them. Cached for 60 seconds, like the IP lookup.
export interface DnsRecords {
  a: string[];
  aaaa: string[];
  cname: string[];
  mx: string[];
  txt: string[];
}
const dnsRecordsCache = new Map<string, { records: DnsRecords; at: number }>();
export function clearDnsRecordsCache(): void { dnsRecordsCache.clear(); }

export async function resolveDnsRecords(host: string, fetchFn: typeof fetch = fetch): Promise<DnsRecords> {
  const cached = dnsRecordsCache.get(host);
  if (cached && Date.now() - cached.at < DNS_CACHE_TTL_MS) return cached.records;
  const [a, aaaa, cname, mx, txt] = await Promise.all([
    dohQuery(host, "A", 1, fetchFn),
    dohQuery(host, "AAAA", 28, fetchFn),
    dohQuery(host, "CNAME", 5, fetchFn),
    dohQuery(host, "MX", 15, fetchFn),
    dohQuery(host, "TXT", 16, fetchFn),
  ]);
  const records = { a, aaaa, cname, mx, txt };
  if (dnsRecordsCache.size > 5000) dnsRecordsCache.clear();
  dnsRecordsCache.set(host, { records, at: Date.now() });
  return records;
}

// Returns an error message when the URL must not be fetched, or null when
// it is safe to fetch. A hostname that cannot be resolved is refused: the
// check cannot verify it, so it does not guess.
export async function checkTargetPublic(url: URL, fetchFn: typeof fetch = fetch): Promise<string | null> {
  if (!["http:", "https:"].includes(url.protocol)) return "Only http and https URLs are allowed";
  // Credentials in the URL would be echoed back in the result, saved in
  // the visitor's localStorage history, and written into the shareable
  // link in the address bar. An Authorization header does the same job
  // without any of that, and it is redacted everywhere it could be saved.
  if (url.username || url.password) return "URLs with embedded credentials are not allowed. Send an Authorization header instead";
  // Only the web ports, so the fetcher cannot be used to probe other services.
  const port = url.port === "" ? (url.protocol === "https:" ? 443 : 80) : Number(url.port);
  if (![80, 443, 8080, 8443].includes(port)) return "Only ports 80, 443, 8080, and 8443 are allowed";
  if (isPrivateHost(url.hostname)) return "Private and local addresses are blocked";
  const h = url.hostname.toLowerCase();
  const isLiteral = h.startsWith("[") || /^\d+\.\d+\.\d+\.\d+$/.test(h);
  if (isLiteral) return null;
  let ips: string[];
  try {
    ips = await resolveHostIPs(h, fetchFn);
  } catch {
    return "Could not verify the target is a public address";
  }
  if (ips.length === 0) return "Could not verify the target is a public address";
  for (const ip of ips) {
    if (isPrivateIP(ip)) return "The target resolves to a private or local address";
  }
  return null;
}


// --- Webhook inbox hardening ---
// Secret-bearing headers are redacted at storage time, so D1 never holds
// them. The UI redacts them again on display, which covers rows stored
// before this change.
const SECRET_HEADERS = new Set(["authorization", "proxy-authorization", "x-api-key", "x-auth-token", "cookie", "set-cookie"]);
// The exact set missed the long tail senders actually use, such as
// x-amz-security-token, private-token, x-gitlab-token, and apikey, so a
// word pattern backs it up. Over-redacting a header that merely has
// "token" in its name is the cheap direction to be wrong in.
const SECRET_HEADER_PATTERN = /(^|[-_])(authorization|cookie|token|secret|password|passwd|credential|api[-_]?key|apikey|private[-_]?key|session|signature)([-_]|$)/i;
export function isSecretHeaderName(name: string): boolean {
  const n = String(name || "").toLowerCase();
  return SECRET_HEADERS.has(n) || SECRET_HEADER_PATTERN.test(n);
}
export function redactSecretHeaders(headers: { name: string; value: string }[]): { name: string; value: string }[] {
  return headers.map((h) => (isSecretHeaderName(h.name) ? { name: h.name, value: "[redacted]" } : h));
}

// --- Outgoing request hygiene ---
// Headers the fetcher never forwards, whatever the visitor typed. Routing
// and framing headers (host, content-length, transfer-encoding and
// friends) could make the request the target sees disagree with the URL
// that passed the SSRF check, and the cf- and x-forwarded- families would
// let a visitor spoof Cloudflare's own view of who is calling. They are
// dropped rather than rejected, because a pasted curl command often
// carries a Host line and should still work.
const FORBIDDEN_HEADERS = new Set(["host", "content-length", "connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade", "x-real-ip", "forwarded", "user-agent"]);
const MAX_CUSTOM_HEADERS = 50;
const MAX_HEADER_VALUE = 8192;
export function sanitizeCustomHeaders(input: unknown): { headers: Record<string, string>; error: string | null } {
  const headers: Record<string, string> = {};
  if (!Array.isArray(input)) return { headers, error: null };
  if (input.length > MAX_CUSTOM_HEADERS) return { headers, error: `Too many custom headers (max ${MAX_CUSTOM_HEADERS})` };
  for (const h of input) {
    if (!h || typeof h.name !== "string" || typeof h.value !== "string") continue;
    const name = h.name.trim().toLowerCase();
    if (!/^[!#$%&'*+\-.^_`|~0-9a-z]+$/.test(name)) return { headers, error: "A custom header name is not valid" };
    if (/[\r\n\0]/.test(h.value)) return { headers, error: "A custom header value is not valid" };
    if (h.value.length > MAX_HEADER_VALUE) return { headers, error: "A custom header value is too long (max 8 KB)" };
    if (FORBIDDEN_HEADERS.has(name) || name.startsWith("cf-") || name.startsWith("x-forwarded-") || name.startsWith("proxy-")) continue;
    headers[name] = h.value;
  }
  return { headers, error: null };
}

// What the next hop of a redirect chain may carry. Two rules, both from
// how browsers behave and both missing before: secret-bearing headers
// never cross to a different origin, and a 303 (or a 301/302 after a
// POST) turns the follow-up into a GET with no body. Without them, a
// visitor testing an API with an Authorization header and a JSON body
// would hand both to whatever origin the first target redirected to.
export function planRedirect(
  status: number,
  method: string,
  from: URL,
  to: URL,
  headers: Record<string, string>,
  body: string | undefined,
): { method: string; headers: Record<string, string>; body: string | undefined } {
  let nextHeaders = { ...headers };
  if (from.origin !== to.origin) {
    nextHeaders = Object.fromEntries(Object.entries(nextHeaders).filter(([name]) => !isSecretHeaderName(name)));
  }
  const toGet = (status === 303 && method !== "GET" && method !== "HEAD") || ((status === 301 || status === 302) && method === "POST");
  if (!toGet) return { method, headers: nextHeaders, body };
  delete nextHeaders["content-type"];
  return { method: "GET", headers: nextHeaders, body: undefined };
}

function randomHex(bytes: number): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
}
function newInboxId(): string {
  return randomHex(16);
}

export async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

// Returns the inbox only when it exists and has not expired. Unknown and
// expired IDs are indistinguishable to callers: both come back null, so
// every handler answers both the same way (404).
async function getLiveInbox(db: D1Database, id: string) {
  const row = await db.prepare("SELECT * FROM webhooks WHERE id = ?").bind(id).first();
  if (!row) return null;
  if (typeof row.expires_at === "number" && row.expires_at <= Date.now()) return null;
  return row;
}

// The inbox id is the sender's address, and it used to be the owner's key
// as well: anyone handed a /hook/<id> endpoint to point a service at could
// read every captured request, delete them, simulate new ones, and watch
// the live socket. Reading now needs a separate private token that only
// the creator's browser holds; D1 stores its SHA-256, never the token.
// A missing or wrong token returns the same null as an unknown id, so the
// 404 still reveals nothing. Inboxes created before the token existed
// have no hash and keep working by id alone until they expire, which is at
// most 24 hours after they were created.
export async function getAuthorizedInbox(db: D1Database, id: string, token: string | null | undefined) {
  const row = await getLiveInbox(db, id);
  if (!row) return null;
  const hash = row.read_token_hash;
  if (typeof hash !== "string" || !hash) return row;
  if (!token) return null;
  return timingSafeEqual(await sha256Hex(token), hash) ? row : null;
}

function inboxToken(request: Request): string | null {
  return request.headers.get("x-inbox-token");
}

// Hourly cleanup. Expiry was only ever checked on read, so expired
// inboxes, their captured bodies, and old certificate cache rows stayed
// in D1 forever. That is both a retention promise the UI makes ("kept for
// 24 hours") and an easy way to grow the database on the free plan.
export async function cleanupExpired(db: D1Database): Promise<void> {
  const now = Date.now();
  const cacheCutoff = now - 30 * 24 * 60 * 60 * 1000;
  const statements = [
    db.prepare("DELETE FROM webhook_requests WHERE webhook_id IN (SELECT id FROM webhooks WHERE expires_at IS NOT NULL AND expires_at <= ?)").bind(now),
    db.prepare("DELETE FROM webhooks WHERE expires_at IS NOT NULL AND expires_at <= ?").bind(now),
    db.prepare("DELETE FROM subdomain_cache WHERE fetched_at < ?").bind(cacheCutoff),
    db.prepare("DELETE FROM cert_cache WHERE fetched_at < ?").bind(cacheCutoff),
  ];
  for (const statement of statements) {
    try {
      await statement.run();
    } catch (e) {
      console.error("cleanup statement failed", e);
    }
  }
}

// Bodies over the cap are rejected with 413, not stored and not truncated.
const HOOK_MAX_BODY = 256 * 1024;
// At most 100 requests are kept per inbox; older ones are dropped.
const HOOK_MAX_REQUESTS = 100;
async function enforceInboxCap(db: D1Database, webhookId: string): Promise<void> {
  await db.prepare(
    "DELETE FROM webhook_requests WHERE webhook_id = ? AND id NOT IN (SELECT id FROM webhook_requests WHERE webhook_id = ? ORDER BY received_at DESC, id DESC LIMIT ?)"
  ).bind(webhookId, webhookId, HOOK_MAX_REQUESTS).run();
}

// Reads at most cap bytes of a response body, then cancels the stream, so
// a huge response cannot blow the Worker's memory. The content-length
// header is not trusted for this: the stream itself is capped either way.
const MAX_RESPONSE_BYTES = 5 * 1024 * 1024;
export async function readCappedBody(response: Response | Request, cap: number = MAX_RESPONSE_BYTES): Promise<{ buf: ArrayBuffer; capped: boolean }> {
  const reader = response.body?.getReader();
  if (!reader) return { buf: new ArrayBuffer(0), capped: false };
  const chunks: Uint8Array[] = [];
  let total = 0;
  let capped = false;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > cap) {
        capped = true;
        const keep = value.slice(0, Math.max(0, value.byteLength - (total - cap)));
        if (keep.byteLength) chunks.push(keep);
        break;
      }
      chunks.push(value);
    }
  } finally {
    try { await reader.cancel(); } catch { /* the stream may already be closed */ }
  }
  const out = new Uint8Array(chunks.reduce((n, c) => n + c.byteLength, 0));
  let off = 0;
  for (const c of chunks) { out.set(c, off); off += c.byteLength; }
  return { buf: out.buffer, capped };
}

// The certificate logs get the same streaming cap as inspected targets.
// Checking the length after res.text() was not a cap at all: the whole
// response was already in memory by then.
async function readCappedText(response: Response, cap: number): Promise<string> {
  const { buf, capped } = await readCappedBody(response, cap);
  if (capped) throw new Error("Too many certificates to list for this domain");
  return new TextDecoder().decode(buf);
}

async function handleApi(request: Request, env: Env, url: URL): Promise<Response> {
  const parts = url.pathname.split("/").filter(Boolean);
  // No CORS headers are sent anywhere, which stops other sites reading
  // responses, but it never stopped them sending requests: a cross-site
  // form with a text/plain body could drive /api/inspect from a visitor's
  // browser. Browser mutations must come from this origin.
  if (request.method !== "GET" && !sameOriginRequest(request)) {
    return json({ error: "Cross-site requests are not allowed" }, 403);
  }

  if (parts[1] === "cert" && request.method === "GET") {
    const readLimited = limited(inspectRateLimiter, clientIp(request));
    if (readLimited) return readLimited;
    const host = (url.searchParams.get("host") || "").trim().toLowerCase();
    if (!host || !/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(host) || isPrivateHost(host)) {
      return json({ error: "Enter a valid public domain name" }, 400);
    }
    const now = Date.now();
    // 1. Fresh cache first: one D1 row read, no call to the certificate logs.
    // Only rows saved from crt.sh count as fresh: the fallback source may
    // return an older certificate, and treating it as fresh would hide a
    // newer certificate crt.sh knows about until the cache expires.
    try {
      const cached = await readCertCache(env.DB, host);
      if (cached && cached.source === "crt.sh" && now - cached.fetchedAt < CERT_CACHE_TTL_MS) {
        return certResponse(host, cached.cert, cached.source, true, false);
      }
    } catch {
      // The cache table may not exist yet (migration not applied): fall
      // through to the live sources instead of failing the request.
    }
    // 2. Live: crt.sh with retries on server errors, then Cert Spotter.
    let cert: LatestCert | null = null;
    let source = "";
    let lastError: any = null;
    try {
      const r = await fetchLatestCert(host);
      cert = r.cert;
      source = r.source;
    } catch (e: any) {
      lastError = e;
    }
    if (!cert) {
      // 3. Both live sources failed: serve a stale saved certificate if one
      // exists, rather than an error.
      try {
        const stale = await readCertCache(env.DB, host);
        if (stale) {
          return certResponse(host, stale.cert, stale.source, true, true);
        }
      } catch {}
      // No live certificate and no stale cache. A live failure is reported
      // as an error; a clean "no certificate found" is a 404.
      if (lastError) {
        return json({ host, error: `Certificate lookup failed: ${lastError?.message || "unknown error"}` });
      }
      return json({ host, error: "No certificate found in Certificate Transparency logs for this host" }, 404);
    }
    // 4. Save it for next time, but only when it came from crt.sh: the
    // fallback source may return an older certificate, and caching that
    // would hide a newer one crt.sh knows about until the cache expires. A
    // failure to write never fails the request.
    if (source === "crt.sh") {
      try {
        await writeCertCache(env.DB, host, cert, source);
      } catch {}
    }
    return certResponse(host, cert, source, false, false);
  }

  if (parts[1] === "dns" && request.method === "GET") {
    const readLimited = limited(inspectRateLimiter, clientIp(request));
    if (readLimited) return readLimited;
    const host = (url.searchParams.get("host") || "").trim().toLowerCase();
    if (!host || !/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(host) || isPrivateHost(host)) {
      return json({ error: "Enter a valid public domain name" }, 400);
    }
    let records: DnsRecords;
    try {
      records = await resolveDnsRecords(host);
    } catch (e: any) {
      return json({ host, error: `DNS lookup failed: ${e?.message || "unknown error"}` });
    }
    const totalFound = records.a.length + records.aaaa.length + records.cname.length + records.mx.length + records.txt.length;
    if (totalFound === 0) {
      return json({ host, records, totalFound: 0, error: "No DNS records found for this host. Check the spelling, or the domain may not exist." }, 404);
    }
    return json({
      host, records, totalFound,
      note: "From Cloudflare DNS-over-HTTPS (cloudflare-dns.com): A, AAAA, CNAME, MX, and TXT records for this host.",
    });
  }

  if (parts[1] === "subdomains" && request.method === "GET") {
    const readLimited = limited(inspectRateLimiter, clientIp(request));
    if (readLimited) return readLimited;
    const host = (url.searchParams.get("host") || "").trim().toLowerCase();
    if (!host || !/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(host) || isPrivateHost(host)) {
      return json({ error: "Enter a valid public domain name" }, 400);
    }
    const now = Date.now();
    // 1. Fresh cache first: one D1 row read, no call to the certificate logs.
    // Only rows saved from crt.sh count as fresh: the fallback source returns
    // a thinner list, and treating it as fresh would hide subdomains crt.sh
    // knows about until the cache expires.
    try {
      const cached = await readSubdomainCache(env.DB, host);
      if (cached && cached.source === "crt.sh" && now - cached.fetchedAt < SUBDOMAIN_CACHE_TTL_MS) {
        return json({
          host, source: cached.source, cached: true,
          subdomains: cached.subdomains.slice(0, SUBDOMAIN_MAX_RETURN),
          totalFound: cached.subdomains.length,
          truncated: cached.subdomains.length > SUBDOMAIN_MAX_RETURN,
          note: SUBDOMAIN_NOTE + " Served from the saved list, refreshed at most once a day.",
        });
      }
    } catch {
      // The cache table may not exist yet (migration not applied): fall
      // through to the live sources instead of failing the request.
    }
    // 2. Live: crt.sh with retries on server errors, then Cert Spotter.
    let names: string[] = [];
    let source = "";
    let lastError: any = null;
    try {
      names = await fetchCrtShNames(host);
      source = "crt.sh";
    } catch (e: any) {
      lastError = e;
      try {
        names = await fetchCertSpotterNames(host);
        source = "Cert Spotter";
      } catch (e2: any) {
        lastError = e2;
      }
    }
    if (!source) {
      // 3. Both live sources failed: serve a stale saved list if one exists.
      try {
        const stale = await readSubdomainCache(env.DB, host);
        if (stale) {
          return json({
            host, source: stale.source, cached: true, stale: true,
            subdomains: stale.subdomains.slice(0, SUBDOMAIN_MAX_RETURN),
            totalFound: stale.subdomains.length,
            truncated: stale.subdomains.length > SUBDOMAIN_MAX_RETURN,
            note: SUBDOMAIN_NOTE + " Showing the last saved list because the live lookup failed.",
          });
        }
      } catch {}
      return json({ host, subdomains: [], totalFound: 0, error: `Certificate lookup failed: ${lastError?.message || "unknown error"}` });
    }
    const found = directSubdomains(host, names);
    // 4. Save it for next time, but only when it came from crt.sh: the
    // fallback source returns a thinner list, and caching that would hide
    // subdomains crt.sh knows about until the cache expires. A failure to
    // write never fails the request.
    if (source === "crt.sh") {
      try {
        await writeSubdomainCache(env.DB, host, found, source);
      } catch {}
    }
    return json({
      host, source, cached: false,
      subdomains: found.slice(0, SUBDOMAIN_MAX_RETURN),
      totalFound: found.length,
      truncated: found.length > SUBDOMAIN_MAX_RETURN,
      note: SUBDOMAIN_NOTE,
    });
  }

  if (parts[1] === "inspect" && request.method === "POST") {
    const inspectLimited = limited(inspectRateLimiter, clientIp(request));
    if (inspectLimited) return inspectLimited;
    if (!(request.headers.get("content-type") || "").toLowerCase().includes("application/json")) {
      return json({ error: "Content-Type must be application/json" }, 415);
    }
    // The envelope is capped while it streams in, before any JSON parsing,
    // so the 200 KB forwarded-body limit cannot be bypassed by handing
    // the parser a far larger document first.
    const envelope = await readCappedBody(request, 512 * 1024);
    if (envelope.capped) return json({ error: "Request too large (max 512 KB)" }, 413);
    let body: any = null;
    try { body = JSON.parse(new TextDecoder().decode(envelope.buf)); } catch { body = null; }
    if (!body || typeof body.url !== "string") return json({ error: "url is required" }, 400);
    let target: URL;
    try {
      target = new URL(body.url);
      if (!["http:", "https:"].includes(target.protocol)) throw new Error("bad protocol");
    } catch {
      return json({ error: "Enter a valid http or https URL" }, 400);
    }
    const targetError = await checkTargetPublic(target);
    if (targetError) return json({ error: targetError }, 400);

    const method = typeof body.method === "string" ? body.method.toUpperCase() : "GET";
    if (!["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"].includes(method)) {
      return json({ error: "Unsupported method" }, 400);
    }
    if (method !== "GET" && method !== "HEAD") {
      const writeLimited = limited(inspectWriteLimiter, clientIp(request));
      if (writeLimited) return writeLimited;
    }
    // The body forwarded to the target is capped, like the response body.
    const requestBody = typeof body.body === "string" ? body.body : undefined;
    if (requestBody !== undefined && requestBody.length > MAX_BODY) {
      return json({ error: "Request body too large (max 200 KB)" }, 400);
    }
    const followRedirects = body.followRedirects !== false;
    const timeoutMs = Math.min(30000, Math.max(1000, Number(body.timeoutMs || 10000)));
    const sanitized = sanitizeCustomHeaders(body.headers);
    if (sanitized.error) return json({ error: sanitized.error }, 400);

    const id = crypto.randomUUID();
    const started = Date.now();
    const redirects: { status: number; location: string; ms: number }[] = [];
    let current = target;
    let response: Response | null = null;
    let error: string | null = null;
    let ttfbMs: number | null = null;
    let hopMethod = method;
    let hopHeaders = sanitized.headers;
    let hopBody = requestBody;
    // The final hop's timer stays armed while its body streams in. It used
    // to be cleared as soon as the headers arrived, so a target could hold
    // the Worker open indefinitely by trickling the body.
    let bodyTimer: ReturnType<typeof setTimeout> | null = null;

    for (let i = 0; i <= MAX_REDIRECTS; i++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      const t0 = Date.now();
      try {
        response = await fetchTarget(current, env, {
          method: hopMethod,
          headers: { ...hopHeaders, "user-agent": USER_AGENT },
          body: hopMethod === "GET" || hopMethod === "HEAD" ? undefined : hopBody,
          redirect: "manual",
          signal: controller.signal,
        });
        ttfbMs = Date.now() - t0;
      } catch (e: any) {
        error = e?.name === "AbortError" ? `Request timed out after ${timeoutMs} ms` : `Fetch failed: ${e?.message || "unknown error"}`;
        clearTimeout(timer);
        break;
      }
      bodyTimer = timer;
      if (!response) break;
      if (followRedirects && [301, 302, 303, 307, 308].includes(response.status)) {
        const loc = response.headers.get("location");
        if (!loc) break;
        redirects.push({ status: response.status, location: loc, ms: Date.now() - t0 });
        if (i === MAX_REDIRECTS) break;
        let next: URL;
        try {
          next = new URL(loc, current);
        } catch {
          break;
        }
        // Every hop is checked before it is followed, so a public URL
        // cannot redirect the fetcher to an internal one.
        const hopError = await checkTargetPublic(next);
        if (hopError) {
          if (bodyTimer) clearTimeout(bodyTimer);
          return json({ error: `Redirect blocked: ${hopError}`, redirects }, 400);
        }
        const planned = planRedirect(response.status, hopMethod, current, next, hopHeaders, hopBody);
        hopMethod = planned.method;
        hopHeaders = planned.headers;
        hopBody = planned.body;
        current = next;
        if (bodyTimer) clearTimeout(bodyTimer);
        try { await response.body?.cancel(); } catch { /* nothing to release */ }
        continue;
      }
      break;
    }

    const totalMs = Date.now() - started;
    if (!response) {
      const row = { id, method, url: target.toString(), finalUrl: current.toString(), status: null, statusText: null, createdAt: started, totalMs, ttfbMs, sizeBytes: 0, contentType: null, mediaType: "text" as const, previewUrl: target.toString(), headers: [], body: "", redirects, error };
      return json({ ...row, timing: { totalMs, ttfbMs, downloadMs: 0, dnsMs: null, tcpMs: null, tlsMs: null, note: "Workers fetch does not expose DNS, TCP, or TLS timing, so those are shown as not available, not simulated." }, tls: { available: false, note: "Workers fetch does not expose the TLS version or cipher for the outgoing connection." }, transport: { compression: null, httpVersion: null, httpVersionNote: "Workers fetch does not expose the HTTP version of the response." } });
    }

    let buf: ArrayBuffer;
    let capped = false;
    try {
      ({ buf, capped } = await readCappedBody(response));
    } catch {
      return json({ error: `The target did not finish sending its body within ${timeoutMs} ms` }, 504);
    } finally {
      if (bodyTimer) clearTimeout(bodyTimer);
    }
    const headers = headersToArray(response.headers);
    const contentType = response.headers.get("content-type");
    const mediaType = mediaTypeFor(contentType);
    // getSetCookie keeps each Set-Cookie separate. A plain header iteration
    // can combine them into one comma separated value, which would merge
    // two cookies into one row in the Cookies tab. The bundled
    // workers-types Headers has no getSetCookie, so it is read through a
    // cast and falls back to the header list when it is missing.
    const headersWithCookies = response.headers as Headers & { getSetCookie?: () => string[] };
    const cookies = typeof headersWithCookies.getSetCookie === "function"
      ? headersWithCookies.getSetCookie()
      : headers.filter((h) => h.name.toLowerCase() === "set-cookie").map((h) => h.value);
    const downloadMs = Math.max(0, totalMs - (ttfbMs || 0));
    // Binary bodies (images, audio, video, PDFs, archives) are never decoded
    // to text, so the UI never shows garbled bytes. The frontend renders a
    // preview from the original URL instead. History is stored in the
    // visitor's browser localStorage, not in D1, so nothing is inserted here.
    let bodyText = "";
    let truncated = capped;
    if (mediaType === "text") {
      const text = new TextDecoder().decode(buf);
      truncated = capped || text.length > MAX_BODY;
      bodyText = text.length > MAX_BODY ? text.slice(0, MAX_BODY) : text;
    }
    // Prefer the content-length header for the size, since the body read is
    // capped at 5 MB and a larger response would otherwise under-report.
    const contentLength = Number(response.headers.get("content-length") || "0");
    const sizeBytes = contentLength > 0 ? contentLength : buf.byteLength;

    // The compression the server reported, from the content-encoding
    // header. Workers fetch does not expose the HTTP version, so that is
    // always null, with a note saying so instead of a guessed value.
    const contentEncoding = response.headers.get("content-encoding");

    return json({
      id, method, url: target.toString(), finalUrl: current.toString(), status: response.status, statusText: response.statusText,
      createdAt: started, totalMs, ttfbMs, sizeBytes,
      // The preview loads in the visitor's own browser, so it points at
      // the final URL the SSRF check actually cleared, and a redirect
      // response gets no preview at all. Pointing an <img> or <embed> at
      // the original URL would let the browser follow a Location header
      // the Worker had refused, including one aimed at the visitor's LAN.
      contentType, mediaType, previewUrl: response.status >= 300 && response.status < 400 ? "" : current.toString(), headers, body: bodyText, truncated, redirects, cookies,
      timing: { totalMs, ttfbMs, downloadMs, dnsMs: null, tcpMs: null, tlsMs: null, note: "Workers fetch does not expose DNS, TCP, or TLS timing, so those are shown as not available, not simulated." },
      tls: { available: false, note: "Workers fetch does not expose the TLS version or cipher for the outgoing connection." },
      transport: { compression: contentEncoding, httpVersion: null, httpVersionNote: "Workers fetch does not expose the HTTP version of the response." },
      verdict: response.status >= 200 && response.status < 300 ? "OK. The URL responded successfully." : response.status >= 300 && response.status < 400 ? "Redirect. Follow the location header to reach the final URL." : response.status >= 400 && response.status < 500 ? "Client error. Check the URL, method, headers, and auth." : "Server error. The target server returned an error status.",
    });
  }

  // Inspection history is stored in the visitor's browser localStorage, not
  // in D1. D1 is only used for webhook inboxes, which must receive requests
  // from other servers while the visitor's browser is closed.

  if (parts[1] === "webhooks" && parts.length === 2 && request.method === "POST") {
    const createLimited = limited(createInboxLimiter, clientIp(request));
    if (createLimited) return createLimited;
    // 128-bit random id (32 hex chars). The old 8-char ids still resolve,
    // because the lookup is by id string, so existing inboxes keep working
    // until they expire.
    const id = newInboxId();
    // The private half of the inbox. The endpoint goes to whoever sends
    // the webhooks; this token stays in the creator's browser and is the
    // only thing that opens the captured requests.
    const readToken = randomHex(32);
    const now = Date.now();
    await env.DB.prepare("INSERT INTO webhooks (id, created_at, expires_at, read_token_hash) VALUES (?, ?, ?, ?)").bind(id, now, now + 24 * 60 * 60 * 1000, await sha256Hex(readToken)).run();
    const base = env.BASE_URL.replace(/\/$/, "");
    return json({ id, readToken, endpoint: `${base}/hook/${id}`, expiresAt: now + 24 * 60 * 60 * 1000 }, 201);
  }

  if (parts[1] === "webhooks" && parts.length === 3 && request.method === "GET") {
    const readLimited = limited(inboxReadLimiter, clientIp(request));
    if (readLimited) return readLimited;
    const hook = await getAuthorizedInbox(env.DB, parts[2], inboxToken(request));
    if (!hook) return json({ error: "Webhook inbox not found" }, 404);
    return json({ id: hook.id as string, createdAt: hook.created_at as number, expiresAt: hook.expires_at as number });
  }

  if (parts[1] === "webhooks" && parts.length === 4 && parts[3] === "requests" && request.method === "GET") {
    const readLimited = limited(inboxReadLimiter, clientIp(request));
    if (readLimited) return readLimited;
    const hook = await getAuthorizedInbox(env.DB, parts[2], inboxToken(request));
    if (!hook) return json({ error: "Webhook inbox not found" }, 404);
    const rows = await env.DB.prepare("SELECT * FROM webhook_requests WHERE webhook_id = ? ORDER BY received_at DESC LIMIT 100").bind(parts[2]).all();
    return json({ requests: rows.results || [] });
  }

  // Delete every request in an inbox, for the Clear all button. The inbox
  // itself stays, so the endpoint keeps working.
  if (parts[1] === "webhooks" && parts.length === 4 && parts[3] === "requests" && request.method === "DELETE") {
    const readLimited = limited(inboxReadLimiter, clientIp(request));
    if (readLimited) return readLimited;
    const hook = await getAuthorizedInbox(env.DB, parts[2], inboxToken(request));
    if (!hook) return json({ error: "Webhook inbox not found" }, 404);
    const result = await env.DB.prepare("DELETE FROM webhook_requests WHERE webhook_id = ?").bind(parts[2]).run();
    return json({ ok: true, deleted: result.meta.changes });
  }

  // Delete one request. The id must belong to this inbox, so a request id
  // from another inbox cannot delete anything here.
  if (parts[1] === "webhooks" && parts.length === 5 && parts[3] === "requests" && request.method === "DELETE") {
    const readLimited = limited(inboxReadLimiter, clientIp(request));
    if (readLimited) return readLimited;
    const hook = await getAuthorizedInbox(env.DB, parts[2], inboxToken(request));
    if (!hook) return json({ error: "Webhook inbox not found" }, 404);
    const row = await env.DB.prepare("SELECT id FROM webhook_requests WHERE id = ? AND webhook_id = ?").bind(parts[4], parts[2]).first();
    if (!row) return json({ error: "Webhook request not found" }, 404);
    await env.DB.prepare("DELETE FROM webhook_requests WHERE id = ?").bind(parts[4]).run();
    return json({ ok: true });
  }

  if (parts[1] === "webhooks" && parts.length === 4 && parts[3] === "simulate" && request.method === "POST") {
    const webhookId = parts[2];
    const readLimited = limited(inboxReadLimiter, clientIp(request));
    if (readLimited) return readLimited;
    const hook = await getAuthorizedInbox(env.DB, webhookId, inboxToken(request));
    if (!hook) return json({ error: "Webhook inbox not found" }, 404);
    const sample = JSON.stringify({ event: "test", message: "Hello from HTTP Inspector", at: new Date().toISOString() }, null, 2);
    const requestId = crypto.randomUUID();
    await env.DB.prepare(
      "INSERT INTO webhook_requests (id, webhook_id, method, path, query, headers_json, body_text, received_at, source) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
    ).bind(requestId, webhookId, "POST", `/hook/${webhookId}`, "", JSON.stringify([{ name: "content-type", value: "application/json" }]), sample, Date.now(), "simulate").run();
    await enforceInboxCap(env.DB, webhookId);
    try {
      await env.WEBHOOK_QUEUE.send({ webhookId, requestId });
    } catch (e) {
      console.error("webhook queue send failed", e);
    }
    return json({ ok: true, message: "Simulated webhook request recorded." });
  }

  return json({ error: "Not found" }, 404);
}

async function handleHook(request: Request, env: Env, id: string): Promise<Response> {
  const ipLimited = limited(hookIpLimiter, clientIp(request));
  if (ipLimited) return ipLimited;
  const postLimited = limited(hookPostLimiter, `${clientIp(request)}:${id}`);
  if (postLimited) return postLimited;
  const hook = await getLiveInbox(env.DB, id);
  if (!hook) return json({ error: "Webhook inbox not found" }, 404);
  const url = new URL(request.url);
  // Reject oversized bodies with 413 instead of storing a truncated copy.
  // The content-length check is a cheap early exit; the byte check after
  // reading is the enforcement, in case the header lies or is missing.
  const contentLength = Number(request.headers.get("content-length") || "0");
  if (contentLength > HOOK_MAX_BODY) {
    return json({ error: "Request body too large (max 256 KB)" }, 413);
  }
  // Read with the cap on the stream itself. arrayBuffer() buffered the
  // whole body first, so a chunked request with no content-length could
  // hand the Worker far more than 256 KB before the check ran.
  const read = await readCappedBody(request, HOOK_MAX_BODY).catch(() => null);
  if (!read) return json({ error: "Could not read request body" }, 400);
  if (read.capped) {
    return json({ error: "Request body too large (max 256 KB)" }, 413);
  }
  const buf = read.buf;
  const text = new TextDecoder().decode(buf);
  const requestId = crypto.randomUUID();
  await env.DB.prepare(
    "INSERT INTO webhook_requests (id, webhook_id, method, path, query, headers_json, body_text, received_at, source) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
  ).bind(requestId, id, request.method, url.pathname, url.search, JSON.stringify(redactSecretHeaders(headersToArray(request.headers))), text, Date.now(), "live").run();
  await enforceInboxCap(env.DB, id);
  // Claim check: the full message is already safe in D1, so the queue only
  // carries the ids. If the queue send fails, the webhook is still stored.
  try {
    await env.WEBHOOK_QUEUE.send({ webhookId: id, requestId });
  } catch (e) {
    console.error("webhook queue send failed", e);
  }
  return json({ ok: true, received: true, webhookId: id });
}
