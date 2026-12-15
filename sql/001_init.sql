-- ShareBox / FilePad PostgreSQL schema for Supabase
-- Run this in the Supabase Dashboard SQL Editor before deploying (also auto-ensured by app startup).

CREATE TABLE IF NOT EXISTS pages (
  id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  lookup_hash TEXT,
  password_hash TEXT NOT NULL,
  salt TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS files (
  id TEXT PRIMARY KEY,
  page_id BIGINT NOT NULL REFERENCES pages(id) ON DELETE CASCADE,
  original_name TEXT NOT NULL,
  storage_key TEXT NOT NULL,
  size BIGINT NOT NULL,
  mime_type TEXT,
  sender_name TEXT NOT NULL,
  uploaded_at BIGINT NOT NULL,
  ready INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_files_page_id ON files(page_id);
CREATE INDEX IF NOT EXISTS idx_pages_lookup_hash ON pages(lookup_hash);
CREATE INDEX IF NOT EXISTS idx_pages_lower_name ON pages(LOWER(name));
CREATE INDEX IF NOT EXISTS idx_pages_expires_at ON pages(expires_at);
