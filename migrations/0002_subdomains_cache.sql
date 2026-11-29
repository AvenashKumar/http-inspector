-- Cache for subdomain lookups: one row per host, so a repeat lookup is a
-- single D1 row read instead of another call to the certificate logs.
-- The row holds the full direct-subdomain list as JSON; the Worker refreshes
-- it at most once a day and serves a stale row if both live sources fail.
CREATE TABLE IF NOT EXISTS subdomain_cache (
  host TEXT PRIMARY KEY,
  subdomains_json TEXT NOT NULL,
  source TEXT NOT NULL,
  fetched_at INTEGER NOT NULL
);
