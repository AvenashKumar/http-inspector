-- The inbox id is the sender's address, so it cannot also be the owner's
-- key. New inboxes store the SHA-256 of a private read token that only the
-- creator's browser holds. Rows created before this column existed have a
-- NULL hash and keep working by id alone until they expire (24 hours).
ALTER TABLE webhooks ADD COLUMN read_token_hash TEXT;
CREATE INDEX IF NOT EXISTS idx_webhooks_expires ON webhooks(expires_at);
