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

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

function isPrivateHost(host: string): boolean {
  const h = host.toLowerCase();
  if (h === "localhost" || h === "[::1]" || h === "0.0.0.0") return true;
  if (/^127\./.test(h) || /^10\./.test(h) || /^192\.168\./.test(h)) return true;
  const m = h.match(/^172\.(\d+)\./);
  if (m && Number(m[1]) >= 16 && Number(m[1]) <= 31) return true;
  if (h.endsWith(".local") || h.endsWith(".internal")) return true;
  return false;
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
        headers: { "user-agent": "http-inspector/0.1 (+https://http.avenash-kumar.com)" },
      });
      if (res.ok) {
        const text = await res.text();
        if (text.length > SUBDOMAIN_MAX_RESPONSE_BYTES) throw new Error("Too many certificates to list for this domain");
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
      headers: { "user-agent": "http-inspector/0.1 (+https://http.avenash-kumar.com)" },
    });
    if (!res.ok) throw new Error(`Cert Spotter failed with status ${res.status}`);
    const text = await res.text();
    if (text.length > SUBDOMAIN_MAX_RESPONSE_BYTES) throw new Error("Too many certificates to list for this domain");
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

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === "/health") return json({ ok: true });

    if (path.startsWith("/ws/inbox/")) {
      const id = path.slice("/ws/inbox/".length).split("/")[0];
      if (!id) return json({ error: "Inbox id is required" }, 400);
      if (request.headers.get("Upgrade") !== "websocket") {
        return json({ error: "Expected a WebSocket upgrade." }, 426);
      }
      const hook = await env.DB.prepare("SELECT id FROM webhooks WHERE id = ?").bind(id).first();
      if (!hook) return json({ error: "Webhook inbox not found" }, 404);
      const stub = env.INBOX_DO.get(env.INBOX_DO.idFromName(id));
      return stub.fetch(new Request("http://do/ws", request));
    }

    if (path.startsWith("/demo/")) return handleDemo(request, url);

    if (path.startsWith("/hook/")) {
      const id = path.slice(6).split("/")[0];
      return handleHook(request, env, id);
    }

    if (path.startsWith("/api/")) return handleApi(request, env, url);

    if (path === "/" || path === "/index.html") return env.ASSETS.fetch(request);
    return env.ASSETS.fetch(request);
  },

  async queue(batch: MessageBatch<WebhookQueueMessage>, env: Env): Promise<void> {
    await handleQueue(batch, env);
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
  if (name === "redirect") {
    const n = Math.min(5, Math.max(0, Number(parts[2] || "0")));
    if (n <= 0) return json({ demo: "redirect", status: 200, message: "End of the demo redirect chain." });
    return new Response(null, { status: 302, headers: { location: `/demo/redirect/${n - 1}` } });
  }
  return json({ error: "Unknown demo. Try /demo/200, /demo/redirect/3, /demo/404, /demo/headers, /demo/slow, or /demo/image." }, 404);
}

async function fetchTarget(target: URL, env: Env, init: RequestInit): Promise<Response> {
  let ownHost = "";
  try { ownHost = new URL(env.BASE_URL).hostname; } catch { ownHost = ""; }
  if (ownHost && target.hostname === ownHost && target.pathname.startsWith("/demo/")) {
    return handleDemo(new Request(target.toString(), { method: init.method || "GET", headers: init.headers }), target);
  }
  return fetch(target.toString(), init);
}

async function handleApi(request: Request, env: Env, url: URL): Promise<Response> {
  const parts = url.pathname.split("/").filter(Boolean);

  if (parts[1] === "subdomains" && request.method === "GET") {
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
    const body = await request.json().catch(() => null) as any;
    if (!body || typeof body.url !== "string") return json({ error: "url is required" }, 400);
    let target: URL;
    try {
      target = new URL(body.url);
      if (!["http:", "https:"].includes(target.protocol)) throw new Error("bad protocol");
    } catch {
      return json({ error: "Enter a valid http or https URL" }, 400);
    }
    if (isPrivateHost(target.hostname)) return json({ error: "Private and local addresses are blocked" }, 400);

    const method = typeof body.method === "string" ? body.method.toUpperCase() : "GET";
    if (!["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"].includes(method)) {
      return json({ error: "Unsupported method" }, 400);
    }
    const followRedirects = body.followRedirects !== false;
    const timeoutMs = Math.min(30000, Math.max(1000, Number(body.timeoutMs || 10000)));
    const customHeaders: Record<string, string> = {};
    if (Array.isArray(body.headers)) {
      for (const h of body.headers) {
        if (h && typeof h.name === "string" && typeof h.value === "string") customHeaders[h.name] = h.value;
      }
    }

    const id = crypto.randomUUID();
    const started = Date.now();
    const redirects: { status: number; location: string; ms: number }[] = [];
    let current = target;
    let response: Response | null = null;
    let error: string | null = null;
    let ttfbMs: number | null = null;

    for (let i = 0; i <= MAX_REDIRECTS; i++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      const t0 = Date.now();
      try {
        response = await fetchTarget(current, env, {
          method,
          headers: { ...customHeaders, "user-agent": "http-inspector/0.1 (+https://http.avenash-kumar.com)" },
          body: method === "GET" || method === "HEAD" ? undefined : (typeof body.body === "string" ? body.body : undefined),
          redirect: "manual",
          signal: controller.signal,
        });
        ttfbMs = Date.now() - t0;
      } catch (e: any) {
        error = e?.name === "AbortError" ? `Request timed out after ${timeoutMs} ms` : `Fetch failed: ${e?.message || "unknown error"}`;
        clearTimeout(timer);
        break;
      }
      clearTimeout(timer);
      if (!response) break;
      if (followRedirects && [301, 302, 303, 307, 308].includes(response.status)) {
        const loc = response.headers.get("location");
        if (!loc) break;
        redirects.push({ status: response.status, location: loc, ms: Date.now() - t0 });
        if (i === MAX_REDIRECTS) break;
        try {
          current = new URL(loc, current);
        } catch {
          break;
        }
        if (response.status === 303) {
          // Per HTTP, a 303 turns the follow up into a GET. Keep it simple and continue with GET.
        }
        continue;
      }
      break;
    }

    const totalMs = Date.now() - started;
    if (!response) {
      const row = { id, method, url: target.toString(), status: null, statusText: null, createdAt: started, totalMs, ttfbMs, sizeBytes: 0, contentType: null, mediaType: "text" as const, previewUrl: target.toString(), headers: [], body: "", redirects, error };
      return json({ ...row, timing: { totalMs, ttfbMs, downloadMs: 0, dnsMs: null, tcpMs: null, tlsMs: null, note: "Workers fetch does not expose DNS, TCP, or TLS timing, so those are shown as not available, not simulated." }, tls: { available: false, note: "Workers fetch does not expose the TLS version or cipher for the outgoing connection." } });
    }

    const buf = await response.arrayBuffer();
    const headers = headersToArray(response.headers);
    const contentType = response.headers.get("content-type");
    const mediaType = mediaTypeFor(contentType);
    const cookies = headers.filter((h) => h.name.toLowerCase() === "set-cookie").map((h) => h.value);
    const downloadMs = Math.max(0, totalMs - (ttfbMs || 0));
    // Binary bodies (images, audio, video, PDFs, archives) are never decoded
    // to text, so the UI never shows garbled bytes. The frontend renders a
    // preview from the original URL instead. History is stored in the
    // visitor's browser localStorage, not in D1, so nothing is inserted here.
    let bodyText = "";
    let truncated = false;
    if (mediaType === "text") {
      const text = new TextDecoder().decode(buf);
      truncated = text.length > MAX_BODY;
      bodyText = truncated ? text.slice(0, MAX_BODY) : text;
    }

    return json({
      id, method, url: target.toString(), status: response.status, statusText: response.statusText,
      createdAt: started, totalMs, ttfbMs, sizeBytes: buf.byteLength,
      contentType, mediaType, previewUrl: target.toString(), headers, body: bodyText, truncated, redirects, cookies,
      timing: { totalMs, ttfbMs, downloadMs, dnsMs: null, tcpMs: null, tlsMs: null, note: "Workers fetch does not expose DNS, TCP, or TLS timing, so those are shown as not available, not simulated." },
      tls: { available: false, note: "Workers fetch does not expose the TLS version or cipher for the outgoing connection." },
      verdict: response.status >= 200 && response.status < 300 ? "OK. The URL responded successfully." : response.status >= 300 && response.status < 400 ? "Redirect. Follow the location header to reach the final URL." : response.status >= 400 && response.status < 500 ? "Client error. Check the URL, method, headers, and auth." : "Server error. The target server returned an error status.",
    });
  }

  // Inspection history is stored in the visitor's browser localStorage, not
  // in D1. D1 is only used for webhook inboxes, which must receive requests
  // from other servers while the visitor's browser is closed.

  if (parts[1] === "webhooks" && parts.length === 2 && request.method === "POST") {
    const id = crypto.randomUUID().slice(0, 8);
    const now = Date.now();
    await env.DB.prepare("INSERT INTO webhooks (id, created_at, expires_at) VALUES (?, ?, ?)").bind(id, now, now + 24 * 60 * 60 * 1000).run();
    const base = env.BASE_URL.replace(/\/$/, "");
    return json({ id, endpoint: `${base}/hook/${id}`, expiresAt: now + 24 * 60 * 60 * 1000 }, 201);
  }

  if (parts[1] === "webhooks" && parts.length === 3 && request.method === "GET") {
    const hook = await env.DB.prepare("SELECT * FROM webhooks WHERE id = ?").bind(parts[2]).first();
    if (!hook) return json({ error: "Webhook inbox not found" }, 404);
    return json({ id: hook.id as string, createdAt: hook.created_at as number, expiresAt: hook.expires_at as number });
  }

  if (parts[1] === "webhooks" && parts.length === 4 && parts[3] === "requests" && request.method === "GET") {
    const rows = await env.DB.prepare("SELECT * FROM webhook_requests WHERE webhook_id = ? ORDER BY received_at DESC LIMIT 100").bind(parts[2]).all();
    return json({ requests: rows.results || [] });
  }

  // Delete every request in an inbox, for the Clear all button. The inbox
  // itself stays, so the endpoint keeps working.
  if (parts[1] === "webhooks" && parts.length === 4 && parts[3] === "requests" && request.method === "DELETE") {
    const hook = await env.DB.prepare("SELECT id FROM webhooks WHERE id = ?").bind(parts[2]).first();
    if (!hook) return json({ error: "Webhook inbox not found" }, 404);
    const result = await env.DB.prepare("DELETE FROM webhook_requests WHERE webhook_id = ?").bind(parts[2]).run();
    return json({ ok: true, deleted: result.meta.changes });
  }

  // Delete one request. The id must belong to this inbox, so a request id
  // from another inbox cannot delete anything here.
  if (parts[1] === "webhooks" && parts.length === 5 && parts[3] === "requests" && request.method === "DELETE") {
    const row = await env.DB.prepare("SELECT id FROM webhook_requests WHERE id = ? AND webhook_id = ?").bind(parts[4], parts[2]).first();
    if (!row) return json({ error: "Webhook request not found" }, 404);
    await env.DB.prepare("DELETE FROM webhook_requests WHERE id = ?").bind(parts[4]).run();
    return json({ ok: true });
  }

  if (parts[1] === "webhooks" && parts.length === 4 && parts[3] === "simulate" && request.method === "POST") {
    const webhookId = parts[2];
    const hook = await env.DB.prepare("SELECT * FROM webhooks WHERE id = ?").bind(webhookId).first();
    if (!hook) return json({ error: "Webhook inbox not found" }, 404);
    const sample = JSON.stringify({ event: "test", message: "Hello from HTTP Inspector", at: new Date().toISOString() }, null, 2);
    const requestId = crypto.randomUUID();
    await env.DB.prepare(
      "INSERT INTO webhook_requests (id, webhook_id, method, path, query, headers_json, body_text, received_at, source) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
    ).bind(requestId, webhookId, "POST", `/hook/${webhookId}`, "", JSON.stringify([{ name: "content-type", value: "application/json" }]), sample, Date.now(), "simulate").run();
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
  const hook = await env.DB.prepare("SELECT * FROM webhooks WHERE id = ?").bind(id).first();
  if (!hook) return json({ error: "Webhook inbox not found" }, 404);
  const url = new URL(request.url);
  const text = await request.text().catch(() => "");
  const requestId = crypto.randomUUID();
  await env.DB.prepare(
    "INSERT INTO webhook_requests (id, webhook_id, method, path, query, headers_json, body_text, received_at, source) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
  ).bind(requestId, id, request.method, url.pathname, url.search, JSON.stringify(headersToArray(request.headers)), text.slice(0, MAX_BODY), Date.now(), "live").run();
  // Claim check: the full message is already safe in D1, so the queue only
  // carries the ids. If the queue send fails, the webhook is still stored.
  try {
    await env.WEBHOOK_QUEUE.send({ webhookId: id, requestId });
  } catch (e) {
    console.error("webhook queue send failed", e);
  }
  return json({ ok: true, received: true, webhookId: id });
}
