import 'dotenv/config';
import { createRequire } from 'module';
import crypto from 'crypto';
import path from 'path';
import { fileURLToPath } from 'url';
import express from 'express';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { createClient } from '@supabase/supabase-js';

const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';
const JWT_SECRET = process.env.JWT_SECRET;
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN?.trim() || '';
const DB_PATH = process.env.DB_PATH || './sharebox.db';

const SUPABASE_URL = process.env.SUPABASE_URL?.trim() || '';
const SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY?.trim() || '';
const SUPABASE_BUCKET = process.env.SUPABASE_BUCKET?.trim() || 'filepad';

if (!JWT_SECRET) {
  throw new Error('JWT_SECRET environment variable is required');
}
if (IS_PROD && JWT_SECRET === 'change-me-to-a-long-random-string') {
  throw new Error('JWT_SECRET must be changed from the default placeholder in production');
}

const MAX_FILE_SIZE = 25 * 1024 * 1024; // 25 MB
const MAX_FILES_PER_PAGE = 50;
const DAY_MS = 24 * 60 * 60 * 1000;
const EXPIRY_DAYS = Math.max(1, Number(process.env.EXPIRY_DAYS) || 7);
const EXPIRY_MS = EXPIRY_DAYS * DAY_MS;
const PENDING_UPLOAD_TTL_MS = 10 * 60 * 1000; // 10 minutes
const AUTH_WINDOW_MS = 15 * 60 * 1000; // 15 minutes
const AUTH_MAX_REQUESTS = 60;
const CLEANUP_INTERVAL_MS = 60 * 60 * 1000; // 1 hour
const INLINE_URL_EXPIRY_SEC = 120;
const DOWNLOAD_URL_EXPIRY_SEC = 300;

const BLOCKED_EXT_RE = /\.(exe|bat|cmd|com|msi|sh|js|mjs|html?|svg|php|jar|scr|ps1)$/i;
const SAFE_INLINE_IMAGE_RE = /^image\/(png|jpeg|gif|webp)$/i;
const RESERVED_NAMES = new Set(['api', 'health']);

// SQLite setup (uses better-sqlite3 when native bindings exist, falls back to built-in node:sqlite)
const require = createRequire(import.meta.url);

async function openDatabase(dbPath) {
  try {
    const BetterSqlite3 = require('better-sqlite3');
    return new BetterSqlite3(dbPath);
  } catch {
    const { DatabaseSync } = await import('node:sqlite');
    const sqlite = new DatabaseSync(dbPath);
    sqlite.transaction = (fn) => (...args) => {
      sqlite.exec('BEGIN IMMEDIATE');
      try {
        const result = fn(...args);
        sqlite.exec('COMMIT');
        return result;
      } catch (txErr) {
        try {
          sqlite.exec('ROLLBACK');
        } catch {}
        throw txErr;
      }
    };
    return sqlite;
  }
}

const db = await openDatabase(DB_PATH);
db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;
  CREATE TABLE IF NOT EXISTS pages (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    lookup_hash TEXT,
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS files (
    id TEXT PRIMARY KEY,
    page_id INTEGER NOT NULL,
    original_name TEXT NOT NULL,
    storage_key TEXT NOT NULL,
    size INTEGER NOT NULL,
    mime_type TEXT,
    sender_name TEXT NOT NULL,
    uploaded_at INTEGER NOT NULL,
    ready INTEGER DEFAULT 0
  );
`);

// Safe one-time migration if an existing DB has UNIQUE(name) or lacks lookup_hash
const migrateSchemaTx = db.transaction(() => {
  const tableInfo = db
    .prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'pages'")
    .get();
  const ddl = tableInfo?.sql || '';

  if (/\bUNIQUE\b/i.test(ddl)) {
    const hasLookup = /\blookup_hash\b/i.test(ddl);
    db.exec(`
      CREATE TABLE pages_migrated (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        lookup_hash TEXT,
        password_hash TEXT NOT NULL,
        salt TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );
      INSERT INTO pages_migrated (id, name, lookup_hash, password_hash, salt, created_at, expires_at)
      SELECT id, name, ${hasLookup ? 'lookup_hash' : 'NULL'}, password_hash, salt, created_at, expires_at FROM pages;
      DROP TABLE pages;
      ALTER TABLE pages_migrated RENAME TO pages;
    `);
  } else if (!/\blookup_hash\b/i.test(ddl)) {
    db.exec('ALTER TABLE pages ADD COLUMN lookup_hash TEXT;');
  }
});
migrateSchemaTx();

db.exec(`
  CREATE INDEX IF NOT EXISTS idx_files_page_id ON files(page_id);
  CREATE INDEX IF NOT EXISTS idx_pages_lookup_hash ON pages(lookup_hash);
  CREATE INDEX IF NOT EXISTS idx_pages_name ON pages(name);
  CREATE INDEX IF NOT EXISTS idx_pages_expires_at ON pages(expires_at);
`);

// Supabase Storage client (service role stays strictly on the backend)
function isSupabaseConfigured() {
  return (
    /^https?:\/\//i.test(SUPABASE_URL) &&
    Boolean(SUPABASE_SERVICE_ROLE_KEY) &&
    Boolean(SUPABASE_BUCKET) &&
    !SUPABASE_URL.includes('your_supabase_project_url') &&
    !SUPABASE_SERVICE_ROLE_KEY.includes('your_supabase_service_role_key')
  );
}

const supabase = isSupabaseConfigured()
  ? createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
      auth: {
        persistSession: false,
        autoRefreshToken: false,
      },
    })
  : null;

let bucketReadyPromise = null;

async function ensureBucketReady() {
  if (!supabase) return false;
  if (!bucketReadyPromise) {
    bucketReadyPromise = (async () => {
      const { error: getErr } = await supabase.storage.getBucket(SUPABASE_BUCKET);
      if (!getErr) return true;

      const msg = String(getErr.message || '').toLowerCase();
      const notFound = getErr.statusCode === '404' || getErr.status === 404 || msg.includes('not found');
      if (!notFound) {
        throw new Error(`Supabase bucket check failed: ${getErr.message}`);
      }

      const { error: createErr } = await supabase.storage.createBucket(SUPABASE_BUCKET, {
        public: false,
        fileSizeLimit: MAX_FILE_SIZE,
      });
      if (createErr && !String(createErr.message || '').toLowerCase().includes('already exists')) {
        throw new Error(`Failed to create private bucket "${SUPABASE_BUCKET}": ${createErr.message}`);
      }
      return true;
    })().catch((err) => {
      bucketReadyPromise = null;
      throw err;
    });
  }
  return bucketReadyPromise;
}

// Utilities
function sanitize(value, maxLength) {
  return String(value ?? '')
    .replace(/[\u0000-\u001f<>"'`\\/]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLength);
}

function sanitizeFileName(rawName) {
  const base = sanitize(rawName, 120).replace(/\.\.+/g, '.').replace(/^\.+/, '');
  return base || 'file';
}

function sanitizeMimeType(rawType) {
  const cleaned = String(rawType ?? '')
    .split(';')[0]
    .trim()
    .slice(0, 100);
  return /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/i.test(cleaned)
    ? cleaned.toLowerCase()
    : 'application/octet-stream';
}

function toStorageSlug(fileName) {
  const cleaned = fileName
    .normalize('NFKD')
    .replace(/[^\w.-]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 60);
  return cleaned || 'file';
}

function computeLookupHash(normalizedName, password) {
  return crypto
    .createHmac('sha256', JWT_SECRET)
    .update(`${normalizedName}\0${password}`)
    .digest('hex');
}

function sendError(res, status, error) {
  return res.status(status).json({ error });
}

function isValidDisplayName(name) {
  return name.length >= 2 && name.length <= 40 && !RESERVED_NAMES.has(name.toLowerCase());
}

function asyncHandler(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}

function ensureStorageConfigured(res) {
  if (!supabase) {
    sendError(
      res,
      503,
      'Supabase Storage is not configured (set SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, and SUPABASE_BUCKET)'
    );
    return false;
  }
  return true;
}

// Per-IP auth rate limiter to protect against page-creation spam
const authRequests = new Map();

function checkAuthRateLimit(ip) {
  const now = Date.now();
  const entry = authRequests.get(ip);
  if (!entry || now - entry.firstAt >= AUTH_WINDOW_MS) {
    authRequests.set(ip, { count: 1, firstAt: now });
    return false;
  }
  entry.count += 1;
  return entry.count > AUTH_MAX_REQUESTS;
}

function pruneExpiredRateLimits() {
  const cutoff = Date.now() - AUTH_WINDOW_MS;
  for (const [ip, entry] of authRequests.entries()) {
    if (entry.firstAt < cutoff) {
      authRequests.delete(ip);
    }
  }
}

// Page & file DB helpers
const deletePageRecordsTx = db.transaction((pageId) => {
  const keys = db
    .prepare('SELECT storage_key FROM files WHERE page_id = ?')
    .all(pageId)
    .map((row) => row.storage_key);
  db.prepare('DELETE FROM files WHERE page_id = ?').run(pageId);
  db.prepare('DELETE FROM pages WHERE id = ?').run(pageId);
  return keys;
});

async function purgePage(page) {
  // Remove DB rows atomically first so recreating a page cannot race with storage cleanup
  const keys = deletePageRecordsTx(page.id);
  if (!supabase || keys.length === 0) return;

  const { error } = await supabase.storage.from(SUPABASE_BUCKET).remove(keys);
  if (error) {
    console.error(`Failed to remove expired storage objects for page "${page.name}":`, error.message);
  }
}

function getActivePageById(pageId) {
  if (!Number.isInteger(pageId)) return null;
  const page = db.prepare('SELECT * FROM pages WHERE id = ?').get(pageId);
  if (!page) return null;

  if (page.expires_at < Date.now()) {
    purgePage(page).catch((err) => {
      console.error(`Failed to purge expired page "${page.name}":`, err);
    });
    return null;
  }
  return page;
}

function requirePageAccess(req, res) {
  if (req.params.page) {
    let paramPage = '';
    try {
      paramPage = decodeURIComponent(req.params.page).trim().toLowerCase();
    } catch {
      return sendError(res, 400, 'Invalid page name'), null;
    }
    if (paramPage !== req.tokenPayload.page) {
      return sendError(res, 403, 'Forbidden'), null;
    }
  }

  const page = getActivePageById(req.tokenPayload.pageId);
  if (!page) {
    return sendError(res, 404, 'Page expired'), null;
  }
  return page;
}

function requireOwnedFile(req, res) {
  const file = db.prepare('SELECT * FROM files WHERE id = ?').get(req.params.id);
  if (!file || file.page_id !== req.tokenPayload.pageId) {
    sendError(res, 404, 'Not found');
    return null;
  }
  const page = getActivePageById(file.page_id);
  if (!page) {
    sendError(res, 404, 'Page expired');
    return null;
  }
  return file;
}

// Middleware
const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '10kb' }));

app.use((req, res, next) => {
  if (IS_PROD && req.headers['x-forwarded-proto'] !== 'https' && req.headers.host) {
    return res.redirect(301, `https://${req.headers.host}${req.url}`);
  }

  res.set({
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Strict-Transport-Security': 'max-age=31536000',
  });

  const origin = req.headers.origin;
  if (origin && ALLOWED_ORIGIN && origin !== ALLOWED_ORIGIN) {
    return sendError(res, 403, 'Origin not allowed');
  }
  return next();
});

function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) {
    return sendError(res, 401, 'Session expired');
  }
  try {
    const payload = jwt.verify(authHeader.slice(7), JWT_SECRET);
    if (!Number.isInteger(payload.pageId)) {
      return sendError(res, 401, 'Session expired');
    }
    req.tokenPayload = payload;
    return next();
  } catch {
    return sendError(res, 401, 'Session expired');
  }
}

// API routes
app.get('/api/health', (_req, res) => {
  res.json({
    ok: true,
    service: 'sharebox',
    storage: supabase ? 'supabase' : 'unconfigured',
  });
});

app.post('/api/pages/open', (req, res) => {
  const displayName = sanitize(req.body?.name ?? req.body?.page, 40);
  if (!isValidDisplayName(displayName)) {
    return sendError(res, 400, 'Name must be 2 to 40 characters');
  }
  const existing = db
    .prepare('SELECT id FROM pages WHERE LOWER(name) = ? AND expires_at >= ? LIMIT 1')
    .get(displayName.toLowerCase(), Date.now());
  return res.json({ exists: Boolean(existing) });
});

app.post(
  '/api/pages/auth',
  asyncHandler(async (req, res) => {
    const body = req.body ?? {};
    const displayName = sanitize(body.name ?? body.sender ?? body.page, 40);
    const password = String(body.password ?? '');

    if (!isValidDisplayName(displayName)) {
      return sendError(res, 400, 'Name must be 2 to 40 characters');
    }
    if (password.length < 4 || password.length > 200) {
      return sendError(res, 400, 'Password must be between 4 and 200 characters');
    }
    if (checkAuthRateLimit(req.ip)) {
      return sendError(res, 429, 'Too many requests. Please try again in a few minutes.');
    }

    const normalizedName = displayName.toLowerCase();
    const lookupHash = computeLookupHash(normalizedName, password);
    const now = Date.now();

    // 1. Check active pages matching this exact (name, password) pair
    const candidates = db
      .prepare('SELECT * FROM pages WHERE lookup_hash = ? AND expires_at >= ?')
      .all(lookupHash, now);

    let matchedPage = null;
    for (const candidate of candidates) {
      if (await bcrypt.compare(password, candidate.password_hash)) {
        matchedPage = candidate;
        break;
      }
    }

    // 2. Fallback check for legacy rows created before lookup_hash existed
    if (!matchedPage) {
      const legacyRows = db
        .prepare('SELECT * FROM pages WHERE LOWER(name) = ? AND lookup_hash IS NULL AND expires_at >= ?')
        .all(normalizedName, now);
      for (const row of legacyRows) {
        if (await bcrypt.compare(password, row.password_hash)) {
          db.prepare('UPDATE pages SET lookup_hash = ? WHERE id = ?').run(lookupHash, row.id);
          matchedPage = row;
          break;
        }
      }
    }

    // 3. Different password for the same name -> create a separate page instead of rejecting
    let isNew = false;
    if (!matchedPage) {
      const salt = await bcrypt.genSalt(10);
      const passwordHash = await bcrypt.hash(password, salt);
      const info = db
        .prepare(
          'INSERT INTO pages(name, lookup_hash, password_hash, salt, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)'
        )
        .run(displayName, lookupHash, passwordHash, salt, now, now + EXPIRY_MS);
      matchedPage = getActivePageById(Number(info.lastInsertRowid));
      isNew = true;
    }

    const token = jwt.sign(
      { pageId: matchedPage.id, page: normalizedName, sender: displayName },
      JWT_SECRET,
      { expiresIn: '12h' }
    );
    return res.json({ token, name: displayName, isNew });
  })
);

function handleListFiles(req, res) {
  const page = requirePageAccess(req, res);
  if (!page) return;

  const files = db
    .prepare(
      `SELECT id, original_name AS name, size, mime_type AS type, sender_name AS sender, uploaded_at AS uploadedAt
       FROM files
       WHERE page_id = ? AND ready = 1
       ORDER BY uploaded_at DESC`
    )
    .all(page.id);

  res.json({ files, expiresAt: page.expires_at });
}

const handleCreateUploadUrl = asyncHandler(async (req, res) => {
  const page = requirePageAccess(req, res);
  if (!page || !ensureStorageConfigured(res)) return;

  const body = req.body ?? {};
  const name = sanitizeFileName(body.name);
  const size = Number(body.size);
  const type = sanitizeMimeType(body.type);

  if (!Number.isInteger(size) || size < 1 || size > MAX_FILE_SIZE) {
    return sendError(res, 400, 'File must be 1 byte to 25 MB');
  }
  if (BLOCKED_EXT_RE.test(name)) {
    return sendError(res, 400, 'This file type is not allowed');
  }

  await ensureBucketReady();

  // Clear abandoned pending uploads before checking page capacity
  db.prepare('DELETE FROM files WHERE page_id = ? AND ready = 0 AND uploaded_at < ?').run(
    page.id,
    Date.now() - PENDING_UPLOAD_TTL_MS
  );

  const { count } = db
    .prepare('SELECT COUNT(*) AS count FROM files WHERE page_id = ?')
    .get(page.id);
  if (count >= MAX_FILES_PER_PAGE) {
    return sendError(res, 400, `Page is full (${MAX_FILES_PER_PAGE} files)`);
  }

  const id = crypto.randomUUID();
  const storageKey = `${page.id}/${id}-${toStorageSlug(name)}`;
  db.prepare(
    `INSERT INTO files(id, page_id, original_name, storage_key, size, mime_type, sender_name, uploaded_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(id, page.id, name, storageKey, size, type, req.tokenPayload.sender, Date.now());

  const { data, error } = await supabase.storage
    .from(SUPABASE_BUCKET)
    .createSignedUploadUrl(storageKey);

  if (error || !data?.signedUrl) {
    db.prepare('DELETE FROM files WHERE id = ?').run(id);
    return sendError(res, 502, `Failed to prepare upload: ${error?.message || 'Storage error'}`);
  }

  return res.json({
    id,
    url: data.signedUrl,
    path: data.path,
    headers: { 'Content-Type': type, 'x-upsert': 'false' },
  });
});

app.get('/api/files', requireAuth, handleListFiles);
app.get('/api/pages/:page/files', requireAuth, handleListFiles);

app.post('/api/upload-url', requireAuth, handleCreateUploadUrl);
app.post('/api/pages/:page/upload-url', requireAuth, handleCreateUploadUrl);

app.post(
  '/api/files/:id/complete',
  requireAuth,
  asyncHandler(async (req, res) => {
    const file = requireOwnedFile(req, res);
    if (!file || !ensureStorageConfigured(res)) return;

    const { data, error } = await supabase.storage
      .from(SUPABASE_BUCKET)
      .info(file.storage_key);

    if (error || !data) {
      db.prepare('DELETE FROM files WHERE id = ?').run(file.id);
      return sendError(res, 400, 'Uploaded file was not found in storage');
    }

    const actualSize = typeof data.size === 'number' ? data.size : file.size;
    if (actualSize < 1 || actualSize > MAX_FILE_SIZE) {
      await supabase.storage.from(SUPABASE_BUCKET).remove([file.storage_key]).catch(() => {});
      db.prepare('DELETE FROM files WHERE id = ?').run(file.id);
      return sendError(res, 400, 'Uploaded file must be between 1 byte and 25 MB');
    }

    db.prepare('UPDATE files SET ready = 1, size = ? WHERE id = ?').run(actualSize, file.id);
    return res.json({ ok: true });
  })
);

app.get(
  '/api/files/:id/download',
  requireAuth,
  asyncHandler(async (req, res) => {
    const file = requireOwnedFile(req, res);
    if (!file || !ensureStorageConfigured(res)) return;

    const isInlineImage =
      Boolean(req.query.inline) && SAFE_INLINE_IMAGE_RE.test(file.mime_type || '');
    const expiresIn = isInlineImage ? INLINE_URL_EXPIRY_SEC : DOWNLOAD_URL_EXPIRY_SEC;
    const options = isInlineImage ? undefined : { download: file.original_name };

    const { data, error } = await supabase.storage
      .from(SUPABASE_BUCKET)
      .createSignedUrl(file.storage_key, expiresIn, options);

    if (error || !data?.signedUrl) {
      return sendError(res, 502, `Failed to generate download link: ${error?.message || 'Storage error'}`);
    }

    return res.json({ url: data.signedUrl });
  })
);

app.delete(
  '/api/files/:id',
  requireAuth,
  asyncHandler(async (req, res) => {
    const file = requireOwnedFile(req, res);
    if (!file) return;

    if (supabase) {
      const { error } = await supabase.storage.from(SUPABASE_BUCKET).remove([file.storage_key]);
      if (error) {
        const msg = String(error.message || '').toLowerCase();
        const notFound = error.statusCode === '404' || error.status === 404 || msg.includes('not found');
        if (!notFound) {
          return sendError(res, 502, `Failed to delete file from storage: ${error.message}`);
        }
      }
    }

    db.prepare('DELETE FROM files WHERE id = ?').run(file.id);
    return res.json({ ok: true });
  })
);

// Scheduled cleanup (hourly)
async function runScheduledCleanup() {
  pruneExpiredRateLimits();
  const expiredPages = db
    .prepare('SELECT * FROM pages WHERE expires_at < ?')
    .all(Date.now());
  await Promise.allSettled(expiredPages.map(purgePage));
}

const cleanupTimer = setInterval(() => {
  runScheduledCleanup().catch((err) => {
    console.error('Scheduled cleanup error:', err);
  });
}, CLEANUP_INTERVAL_MS);
cleanupTimer.unref();

// Frontend static assets & SPA fallback
const publicDir = path.join(path.dirname(fileURLToPath(import.meta.url)), 'public');
app.use(express.static(publicDir));
app.get('*', (req, res) => {
  if (req.path === '/api' || req.path.startsWith('/api/')) {
    return sendError(res, 404, 'Not found');
  }
  return res.sendFile(path.join(publicDir, 'index.html'));
});

// Centralized error handler
app.use((err, req, res, _next) => {
  if (err?.type === 'entity.parse.failed') {
    return sendError(res, 400, 'Invalid JSON payload');
  }
  console.error('Unhandled request error:', err);
  if (req.path.startsWith('/api/') || req.path === '/api') {
    return sendError(res, 500, 'Internal server error');
  }
  return res.status(500).send('Internal server error');
});

const server = app.listen(PORT, () => {
  console.log(`ShareBox listening on http://localhost:${PORT}`);
});

function shutdown() {
  clearInterval(cleanupTimer);
  server.close(() => {
    db.close();
    process.exit(0);
  });
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
