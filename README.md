# HTTP Inspector

Check status, headers, timing, and redirects for any URL, from the server side, so CORS does not block you. Includes a temporary webhook inbox. Runs on Cloudflare Workers and D1. Live at https://http.avenash-kumar.com

## Features

- Inspect any http or https URL with GET, HEAD, POST, PUT, PATCH, DELETE, or OPTIONS
- Real status, headers, body, size, total time, and time to first byte, measured by the Worker
- Plain-language status explanations for 3xx, 4xx, and 5xx, saying what the status means and what to check next (401 vs 403, 502 means the upstream failed)
- Redirect chain, up to 5 redirects, with status and location for each hop; a banner above the result shows the redirect count and the final URL
- Headers grouped into Security, Caching, Cookies, CORS, and Other, with a search box, a pass/fail check for the six main security headers, Content-Security-Policy split into one directive per line, and very long values collapsed
- TLS tab shows the certificate issuer, validity dates, and expiry from Certificate Transparency logs (`GET /api/cert?host=...`)
- Shareable inspection links: the address bar updates to `?url=...&method=...` after an inspection, and opening such a link runs it again
- Cookies tab parses each set-cookie into a table with HttpOnly, Secure, and SameSite checks, and warns when a flag is missing
- Subdomains tab has a filter box, a count, Copy all, and Export, with the note that only names with certificates appear
- Recent inspection history, stored only in the visitor's browser localStorage (last 50)
- Webhook inbox with a temporary endpoint, live capture, and a simulate button
- Built-in demo pages for the try-examples, hosted by the Worker itself so they never depend on a third party site: /demo/200, /demo/redirect/3, /demo/404, /demo/cookies, /demo/headers, /demo/slow?ms=2000, /demo/image. A Worker cannot fetch its own custom domain, so when an inspection targets one of these demo pages the Worker answers it in process instead of fetching it over the network; the response is the same one the demo route would return.
- Share and reproduce panel: copy as cURL, copy as fetch, copy as Python, and Export JSON downloads the full inspection result. All three copy formats leave secret-bearing headers out
- Import from cURL: paste a curl command and it fills the method, headers, and body. The pasted command is not saved anywhere
- Light and dark mode, with a toggle that remembers your choice
- A dedicated [security headers checker](https://http.avenash-kumar.com/security-headers-checker) at `/security-headers-checker`, described below

## Security headers checker

`/security-headers-checker` grades a URL from A to F on six checks: Content-Security-Policy, Strict-Transport-Security, frame protection (X-Frame-Options or a CSP frame-ancestors directive), X-Content-Type-Options, Referrer-Policy, and Permissions-Policy. It has no endpoint of its own. The page posts to the existing `POST /api/inspect`, so a check inherits that handler's SSRF protection, rate limits, and body caps, and the grading runs in the visitor's browser in `public/headers-grade.js`. Nothing about a check is stored, on the server or in localStorage.

The score is weighted out of 100 (CSP 25, HSTS 20, frame protection 15, X-Content-Type-Options 15, Permissions-Policy 15, Referrer-Policy 10), and a header that is present but weak earns half points with an explanation. Present is not the same as working: a report-only CSP blocks nothing, a CSP that still allows inline scripts gives up much of its value, a short HSTS max-age leaves most visits unprotected, and a misspelled X-Frame-Options value is ignored by browsers. The page then offers one copy-paste snippet covering only the headers that need work, for Cloudflare Workers, nginx, Apache, or Express, with a plain warning to trial the CSP in report-only mode first.

Cookie flags are deliberately not scored there, because they depend on which cookies a given response sets; the inspector's Cookies tab covers them. The grade is also for one response, the final one after redirects, and the page says so when the status was not a normal page or the body was not HTML.

`public/sitemap.xml` lists both pages, and `public/robots.txt` points at it while keeping `/api/`, `/hook/`, `/ws/`, and `/demo/` out of crawlers. An inbox URL is the only thing protecting the requests inside it, so it should never be crawled.

## Honest limits

Workers fetch does not expose DNS, TCP, or TLS timing, or the TLS version and cipher for the outgoing connection. This app reports total time, time to first byte, and download time only; DNS, TCP, and TLS get no bars at all, and the reason sits behind an info toggle. The TLS tab shows the certificate issuer, validity dates, and expiry from Certificate Transparency logs instead, with the note that the live server may serve a different certificate than the latest one issued. It does not invent those numbers. The prototype used simulated timings. The real app uses real timings only.

Private and local addresses are blocked, to avoid server side request forgery. The check runs on the hostname itself (localhost, 127/8, 10/8, 172.16/12, 192.168/16, 169.254/16, ::1, fc00::/7, fe80::/10, *.local, *.internal), on every IP the hostname resolves to via Cloudflare DNS-over-HTTPS, and again on every redirect hop before it is followed. Only http and https, and only ports 80, 443, 8080, and 8443. Honest limit: the DNS check and the Worker's own fetch use different resolvers, so if a hostname's DNS changes between the check and the fetch, a private address could still be reached. The check closes the stable cases (a name that already resolves privately, a redirect to a private address); it cannot close a record that flips in between. The rate limit is per isolate in memory, so it is a brake, not a hard global quota.

Outgoing fetches identify themselves as HTTP-Inspector/1.0 (+https://http.avenash-kumar.com), time out after at most 30 seconds per hop, and read at most 5 MB of a response body. Write methods (POST, PUT, PATCH, DELETE) are rate limited more strictly than GETs, and the body forwarded to the target is capped at 200 KB.

## Security

- Every response carries a strict Content-Security-Policy (scripts from self plus a hash for the one inline theme script, no unsafe-inline for scripts), X-Frame-Options DENY, Referrer-Policy no-referrer, Permissions-Policy with camera, microphone, and geolocation disabled, and X-Content-Type-Options nosniff. Strict-Transport-Security comes from Cloudflare's edge (confirmed live: max-age 15552000, includeSubDomains, preload), so the Worker does not set it twice.
- Webhook inbox ids are 128-bit random (32 hex chars), and the id alone only lets a sender post. Reading, deleting, simulating, and the live socket need a separate private read token that stays in the creator's browser; D1 stores only its SHA-256. Unknown ids, expired ids, and a missing or wrong token all return the same 404, so a guessed id reveals nothing. Inboxes created before the token existed keep working by id alone until they expire, at most 24 hours.
- Secret-bearing headers (authorization, cookie, and anything with token, secret, api key, session, or signature in its name) are redacted at storage time, so D1 never holds them, and redacted again on display. The UI states the retention: headers and sender IP are kept for 24 hours.
- Webhook bodies over 256 KB are rejected with 413 and not stored. At most 100 requests are kept per inbox; older ones are dropped.
- Rate limiting is in-memory and per IP (no D1 cost): 10 inbox creates a minute, 240 hook posts a minute per IP plus 120 per IP and inbox, 60 inbox reads a minute, 60 inspections a minute, 20 write inspections a minute. It resets when the isolate restarts and each isolate keeps its own counters, so it is a brake on abuse, not a hard global quota.
- Inspection history stores a sanitized copy in the visitor's browser: secret response headers are redacted and cookies are dropped, and auth headers are left out of Copy as cURL. Fetched content is rendered as text or inside a preview element, never injected as HTML; the escaper covers quotes as well as angle brackets, so a crafted URL cannot break out of an attribute.
- The webhook inbox reopen link uses the fragment (#inbox=<id>&token=<token>), not the query string, so neither value is sent to the server on page load. Treat that link like a password; the bare endpoint is the one to hand to a service. External links that open a new tab carry rel="noopener noreferrer".

- The inspector refuses private, reserved, and embedded addresses (including NAT64 and 6to4 forms that carry a private IPv4 inside), resolves every hostname and every redirect hop before fetching, and allows only ports 80, 443, 8080, and 8443. Credentials in a URL are refused in favour of an Authorization header, routing and spoofing headers such as Host and CF-Connecting-IP are never forwarded, and secret headers never follow a redirect to a different origin, and a 303 (or a 301/302 after a POST) drops the request body and continues as a GET, the way browsers behave. A 307/308 keeps the method and body, also the way browsers behave, so a body can still reach the origin the first target redirects to.
- Browser mutations must come from this origin, /api/inspect requires a JSON content type, and a shared inspection link only runs itself for GET and HEAD. Bodies are capped while they stream in, not after they are buffered.
- An hourly cron deletes expired inboxes, their captures, and stale certificate cache rows, so the 24 hour retention the UI promises is what actually happens.
- Honest limit: the DNS check and the Worker's own fetch use different resolvers, so a record that flips between the check and the fetch cannot be caught from inside a Worker. Media previews load from the final checked URL in the visitor's browser, never from a redirect response, which does reveal the visitor's address to that target.

## Tech

- Cloudflare Workers, TypeScript, and D1
- Static frontend in `public/`, no build step for the UI
- GitHub Actions plus Wrangler for deploy on merge to main

## Local setup

```bash
npm install
npx wrangler d1 create http-inspector
# Copy the database_id from the output into wrangler.toml
npx wrangler d1 migrations apply http-inspector --local
npm run dev
```

Open http://localhost:8787

## Deploy

1. Create the D1 database once, in production:
```bash
npx wrangler d1 migrations apply http-inspector --remote
```
2. In Cloudflare, add the custom domain `http.avenash-kumar.com` to the Worker, or use the route in `wrangler.toml`.
3. In GitHub, add these repo secrets:
   - `CLOUDFLARE_API_TOKEN`, a token with Edit Cloudflare Workers permission for this account
   - `CLOUDFLARE_ACCOUNT_ID`, from the Cloudflare dashboard
4. Push to `main`. The workflow in `.github/workflows/deploy.yml` runs migrations, then `wrangler deploy`.

Do not paste tokens or account IDs in chat. Add them only in GitHub Secrets.

## API

- `POST /api/inspect` with `{ method, url, headers, body, followRedirects, timeoutMs }`. The response includes `mediaType` (`text`, `image`, `audio`, `video`, `pdf`, or `binary`), `previewUrl`, and `finalUrl` (the URL after redirects). Binary bodies are never returned as text, so image, audio, video, and PDF results render as a preview in the UI instead of garbled bytes.
- `GET /api/cert?host=...`, returns the latest certificate issued for the host from Certificate Transparency logs (issuer, common name, validity dates, expired flag, days left); a host covered only by a wildcard is found through its parent domain. crt.sh is tried first, with a fresh timeout per retry, and Cert Spotter is the fallback when crt.sh fails. Results are cached in D1 for a day, and a stale cached certificate is served when both live sources fail. Bad hosts return 400, hosts with no certificate return 404.
- `GET /api/subdomains?host=...`, returns direct subdomains from Certificate Transparency logs
- Inspection history is stored in the visitor's browser localStorage (last 50), not in D1. D1 is only used for webhook inboxes, which must receive requests from other servers while the visitor's browser is closed.
- `POST /api/webhooks`, creates an inbox and returns its endpoint
- `GET /api/webhooks/:id`, returns the inbox with its created and expiry times; unknown and expired ids both return 404
- `GET /api/webhooks/:id/requests`
- `POST /api/webhooks/:id/simulate`
- `POST /hook/:id`, any method, records the request and returns 200; bodies over 256 KB return 413 and are not stored
- Webhook inboxes are reopenable: every inbox created in the browser is saved in localStorage under `http-inspector-inboxes` (last 20) and shown in a My inboxes list, and an inbox saved in this browser can be reopened by ID, and any inbox can be reopened from its full reopen link, which carries the private read token in the fragment. Messages live on the server for 24 hours.

## Design

The UI uses an improvised palette inspired by a clean premium style, not a copy of any other brand. Hero: deep midnight #0B1526 to indigo #3730A3. Primary: electric indigo #4F46E5. Accent: teal #2DD4BF. Headings: ink #0F172A. Font: Manrope. Light and dark mode are both included.

## Tests

The grading rules are pure functions, so they are tested without a browser or a network, using the built-in Node test runner:

```bash
npm run test:unit
```

## E2E tests

Playwright tests in `e2e/` run against the live site by default (`https://http.avenash-kumar.com`, override with `E2E_BASE_URL`):

```bash
npm ci
npx playwright install chromium
npm run test:e2e
```

They cover health, homepage and theme toggle, a real inspect of example.com, a 404 inspect, rejected and private URLs, the UI result and history, expandable history rows, an image preview instead of binary text, and the webhook inbox with expandable headers. The `E2E tests` workflow in `.github/workflows/e2e.yml` runs them on every push to main and on pull requests.

`e2e/security-headers.spec.ts` covers what only a browser can prove about the checker: the page is served at its clean URL with its own metadata and FAQ schema, the demo page grades F with a fix for every platform, a shared check link re-runs, a private address is refused, the theme toggle is remembered, checks are not stored, and the sitemap and robots files cover the site without exposing inboxes.
