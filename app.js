import 'dotenv/config';
import crypto from 'crypto';
import path from 'path';
import { fileURLToPath } from 'url';
import express from 'express';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import pg from 'pg';
import { createClient } from '@supabase/supabase-js';

const { Pool } = pg;

const MAX_FILE_SIZE = 25 * 1024 * 1024; // 25 MB
const MAX_FILES_PER_PAGE = 50;
const DAY_MS = 24 * 60 * 60 * 1000;
const PENDING_UPLOAD_TTL_MS = 10 * 60 * 1000; // 10 minutes
const AUTH_WINDOW_MS = 15 * 60 * 1000; // 15 minutes
const AUTH_MAX_REQUESTS = 60;
const INLINE_URL_EXPIRY_SEC = 120;
const DOWNLOAD_URL_EXPIRY_SEC = 300;

const BLOCKED_EXT_RE = /\.(exe|bat|cmd|com|msi|sh|js|mjs|html?|svg|php|jar|scr|ps1)$/i;
const SAFE_INLINE_IMAGE_RE = /^image\/(png|jpeg|gif|webp)$/i;
const RESERVED_NAMES = new Set(['api', 'health']);

const SCHEMA_SQL = `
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
`;

function createDefaultPool() {
  const databaseUrl = process.env.DATABASE_URL?.trim() || '';
  if (
    !databaseUrl ||
    databaseUrl.includes('<project-ref>') ||
    databaseUrl.includes('<db-password>')
  ) {
    return null;
  }

  const isLocalDb = /@(localhost|127\.0\.0\.1)(:|\/)/i.test(databaseUrl);
  const pool = new Pool({
    connectionString: databaseUrl,
    ssl: process.env.DATABASE_SSL === 'false' || isLocalDb ? false : { rejectUnauthorized: false },
    max: 5,
    idleTimeoutMillis: 10000,
  });
  pool.on('error', (err) => {
    console.error('Unexpected PostgreSQL pool error:', err);
  });
  return pool;
}

function createDefaultSupabase() {
  const url = process.env.SUPABASE_URL?.trim() || '';
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY?.trim() || '';
  if (
    !/^https?:\/\//i.test(url) ||
    !key ||
    url.includes('your_supabase_project_url') ||
    key.includes('your_supabase_service_role_key')
  ) {
    return null;
  }
  return createClient(url, key, {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
    },
  });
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

function sendError(res, status, error) {
  return res.status(status).json({ error });
}

function isValidDisplayName(name) {
  return name.length >= 2 && name.length <= 40 && !RESERVED_NAMES.has(name.toLowerCase());
}

function asyncHandler(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}

export function createApp(overrides = {}) {
  const IS_PROD = process.env.NODE_ENV === 'production';
  const JWT_SECRET = overrides.jwtSecret ?? process.env.JWT_SECRET;
  const ALLOWED_ORIGINS = new Set(
    String(overrides.allowedOrigin ?? process.env.ALLOWED_ORIGIN ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
  );
  const EXPIRY_DAYS = Math.max(1, Number(process.env.EXPIRY_DAYS) || 7);
  const EXPIRY_MS = EXPIRY_DAYS * DAY_MS;
  const SUPABASE_BUCKET = overrides.bucket ?? (process.env.SUPABASE_BUCKET?.trim() || 'filepad');
  const CRON_SECRET = overrides.cronSecret ?? (process.env.CRON_SECRET?.trim() || '');

  if (!JWT_SECRET) {
    throw new Error('JWT_SECRET environment variable is required');
  }
  if (IS_PROD && JWT_SECRET === 'change-me-to-a-long-random-string') {
    throw new Error('JWT_SECRET must be changed from the default placeholder in production');
  }

  const pool = overrides.pool !== undefined ? overrides.pool : createDefaultPool();
  const supabase = overrides.supabase !== undefined ? overrides.supabase : createDefaultSupabase();

  let schemaReadyPromise = null;
  async function ensureSchema() {
    if (!pool) return;
    if (!schemaReadyPromise) {
      schemaReadyPromise = pool.query(SCHEMA_SQL).catch((err) => {
        schemaReadyPromise = null;
        throw err;
      });
    }
    await schemaReadyPromise;
  }

  function ensureDbConfigured(res) {
    if (!pool) {
      sendError(res, 503, 'PostgreSQL database is not configured (set DATABASE_URL)');
      return false;
    }
    return true;
  }

  function ensureStorageConfigured(res) {
    if (!supabase || !SUPABASE_BUCKET) {
      sendError(
        res,
        503,
        'Supabase Storage is not configured (set SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, and SUPABASE_BUCKET)'
      );
      return false;
    }
    return true;
  }

  function computeLookupHash(normalizedName, password) {
    return crypto
      .createHmac('sha256', JWT_SECRET)
      .update(`${normalizedName}\0${password}`)
      .digest('hex');
  }

  // Per-IP auth rate limiter (in-memory per runtime instance)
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

  async function purgePage(page) {
    if (!pool) return;
    const client = await pool.connect();
    let keys = [];
    try {
      await client.query('BEGIN');
      const filesRes = await client.query(
        'SELECT storage_key FROM files WHERE page_id = $1',
        [page.id]
      );
      keys = filesRes.rows.map((row) => row.storage_key);
      await client.query('DELETE FROM files WHERE page_id = $1', [page.id]);
      await client.query('DELETE FROM pages WHERE id = $1', [page.id]);
      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }

    if (!supabase || keys.length === 0) return;
    const { error } = await supabase.storage.from(SUPABASE_BUCKET).remove(keys);
    if (error) {
      console.error(`Failed to remove expired storage objects for page "${page.name}":`, error.message);
    }
  }

  async function runScheduledCleanup() {
    pruneExpiredRateLimits();
    if (!pool) return 0;
    await ensureSchema();
    const { rows: expiredPages } = await pool.query(
      'SELECT id, name FROM pages WHERE expires_at < $1',
      [Date.now()]
    );
    await Promise.allSettled(expiredPages.map(purgePage));
    return expiredPages.length;
  }

  async function getActivePageById(pageId) {
    if (!Number.isInteger(pageId) || !pool) return null;
    await ensureSchema();
    const { rows } = await pool.query('SELECT * FROM pages WHERE id = $1', [pageId]);
    const page = rows[0];
    if (!page) return null;

    if (Number(page.expires_at) < Date.now()) {
      purgePage(page).catch((err) => {
        console.error(`Failed to purge expired page "${page.name}":`, err);
      });
      return null;
    }
    return page;
  }

  async function requirePageAccess(req, res) {
    if (!ensureDbConfigured(res)) return null;

    if (req.params.page) {
      let paramPage = '';
      try {
        paramPage = decodeURIComponent(req.params.page).trim().toLowerCase();
      } catch {
        sendError(res, 400, 'Invalid page name');
        return null;
      }
      if (paramPage !== req.tokenPayload.page) {
        sendError(res, 403, 'Forbidden');
        return null;
      }
    }

    const page = await getActivePageById(req.tokenPayload.pageId);
    if (!page) {
      sendError(res, 404, 'Page expired');
      return null;
    }
    return page;
  }

  async function requireOwnedFile(req, res) {
    if (!ensureDbConfigured(res)) return null;
    await ensureSchema();

    const { rows } = await pool.query('SELECT * FROM files WHERE id = $1', [req.params.id]);
    const file = rows[0];
    if (!file || Number(file.page_id) !== req.tokenPayload.pageId) {
      sendError(res, 404, 'Not found');
      return null;
    }

    const page = await getActivePageById(Number(file.page_id));
    if (!page) {
      sendError(res, 404, 'Page expired');
      return null;
    }
    return file;
  }

  // Express setup
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '10kb' }));

  app.use((req, res, next) => {
    if (
      IS_PROD &&
      !process.env.VERCEL &&
      req.headers['x-forwarded-proto'] &&
      req.headers['x-forwarded-proto'] !== 'https' &&
      req.headers.host
    ) {
      return res.redirect(301, `https://${req.headers.host}${req.url}`);
    }

    res.set({
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'Strict-Transport-Security': 'max-age=31536000',
    });

    const origin = req.headers.origin;
    if (origin) {
      const sameHostHttps = req.headers.host && origin === `https://${req.headers.host}`;
      const sameHostHttp = req.headers.host && origin === `http://${req.headers.host}`;
      const allowed =
        ALLOWED_ORIGINS.size === 0 ||
        ALLOWED_ORIGINS.has(origin) ||
        sameHostHttps ||
        sameHostHttp;

      if (!allowed) {
        return sendError(res, 403, 'Origin not allowed');
      }

      res.set({
        'Access-Control-Allow-Origin': origin,
        'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization',
        Vary: 'Origin',
      });
    }

    if (req.method === 'OPTIONS') {
      return res.status(204).end();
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
      database: pool ? 'postgresql' : 'unconfigured',
      storage: supabase ? 'supabase' : 'unconfigured',
    });
  });

  app.get(
    '/api/cron/cleanup',
    asyncHandler(async (req, res) => {
      if (CRON_SECRET) {
        if (req.headers.authorization !== `Bearer ${CRON_SECRET}`) {
          return sendError(res, 401, 'Unauthorized');
        }
      } else if (IS_PROD || process.env.VERCEL) {
        return sendError(res, 401, 'CRON_SECRET is required in production');
      }

      const purgedPages = await runScheduledCleanup();
      return res.json({ ok: true, purgedPages });
    })
  );

  app.post(
    '/api/pages/open',
    asyncHandler(async (req, res) => {
      if (!ensureDbConfigured(res)) return;
      const displayName = sanitize(req.body?.name ?? req.body?.page, 40);
      if (!isValidDisplayName(displayName)) {
        return sendError(res, 400, 'Name must be 2 to 40 characters');
      }
      await ensureSchema();
      const { rows } = await pool.query(
        'SELECT id FROM pages WHERE LOWER(name) = $1 AND expires_at >= $2 LIMIT 1',
        [displayName.toLowerCase(), Date.now()]
      );
      return res.json({ exists: rows.length > 0 });
    })
  );

  app.post(
    '/api/pages/auth',
    asyncHandler(async (req, res) => {
      if (!ensureDbConfigured(res)) return;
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

      await ensureSchema();

      const normalizedName = displayName.toLowerCase();
      const lookupHash = computeLookupHash(normalizedName, password);
      const now = Date.now();

      // 1. Check active pages matching this exact (name, password) pair
      const { rows: candidates } = await pool.query(
        'SELECT * FROM pages WHERE lookup_hash = $1 AND expires_at >= $2',
        [lookupHash, now]
      );

      let matchedPage = null;
      for (const candidate of candidates) {
        if (await bcrypt.compare(password, candidate.password_hash)) {
          matchedPage = candidate;
          break;
        }
      }

      // 2. Fallback check for migrated rows without lookup_hash
      if (!matchedPage) {
        const { rows: legacyRows } = await pool.query(
          'SELECT * FROM pages WHERE LOWER(name) = $1 AND lookup_hash IS NULL AND expires_at >= $2',
          [normalizedName, now]
        );
        for (const row of legacyRows) {
          if (await bcrypt.compare(password, row.password_hash)) {
            await pool.query('UPDATE pages SET lookup_hash = $1 WHERE id = $2', [
              lookupHash,
              row.id,
            ]);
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
        const { rows: inserted } = await pool.query(
          `INSERT INTO pages (name, lookup_hash, password_hash, salt, created_at, expires_at)
           VALUES ($1, $2, $3, $4, $5, $6)
           RETURNING *`,
          [displayName, lookupHash, passwordHash, salt, now, now + EXPIRY_MS]
        );
        matchedPage = inserted[0];
        isNew = true;
      }

      const token = jwt.sign(
        { pageId: Number(matchedPage.id), page: normalizedName, sender: displayName },
        JWT_SECRET,
        { expiresIn: '12h' }
      );
      return res.json({ token, name: displayName, isNew });
    })
  );

  const handleListFiles = asyncHandler(async (req, res) => {
    const page = await requirePageAccess(req, res);
    if (!page) return;

    const { rows } = await pool.query(
      `SELECT id, original_name AS name, size, mime_type AS type, sender_name AS sender, uploaded_at AS "uploadedAt"
       FROM files
       WHERE page_id = $1 AND ready = 1
       ORDER BY uploaded_at DESC`,
      [page.id]
    );

    const files = rows.map((file) => ({
      ...file,
      size: Number(file.size),
      uploadedAt: Number(file.uploadedAt),
    }));

    return res.json({ files, expiresAt: Number(page.expires_at) });
  });

  const handleCreateUploadUrl = asyncHandler(async (req, res) => {
    const page = await requirePageAccess(req, res);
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

    // Clear abandoned pending uploads before checking page capacity
    await pool.query(
      'DELETE FROM files WHERE page_id = $1 AND ready = 0 AND uploaded_at < $2',
      [page.id, Date.now() - PENDING_UPLOAD_TTL_MS]
    );

    const { rows: countRows } = await pool.query(
      'SELECT COUNT(*)::int AS count FROM files WHERE page_id = $1',
      [page.id]
    );
    if (countRows[0].count >= MAX_FILES_PER_PAGE) {
      return sendError(res, 400, `Page is full (${MAX_FILES_PER_PAGE} files)`);
    }

    const id = crypto.randomUUID();
    const storageKey = `${page.id}/${id}-${toStorageSlug(name)}`;
    await pool.query(
      `INSERT INTO files (id, page_id, original_name, storage_key, size, mime_type, sender_name, uploaded_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
      [id, page.id, name, storageKey, size, type, req.tokenPayload.sender, Date.now()]
    );

    const { data, error } = await supabase.storage
      .from(SUPABASE_BUCKET)
      .createSignedUploadUrl(storageKey);

    if (error || !data?.signedUrl) {
      await pool.query('DELETE FROM files WHERE id = $1', [id]).catch(() => {});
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
      const file = await requireOwnedFile(req, res);
      if (!file || !ensureStorageConfigured(res)) return;

      const { data, error } = await supabase.storage
        .from(SUPABASE_BUCKET)
        .info(file.storage_key);

      if (error || !data) {
        await pool.query('DELETE FROM files WHERE id = $1', [file.id]).catch(() => {});
        return sendError(res, 400, 'Uploaded file was not found in storage');
      }

      const actualSize = typeof data.size === 'number' ? data.size : Number(file.size);
      if (actualSize < 1 || actualSize > MAX_FILE_SIZE) {
        await supabase.storage.from(SUPABASE_BUCKET).remove([file.storage_key]).catch(() => {});
        await pool.query('DELETE FROM files WHERE id = $1', [file.id]).catch(() => {});
        return sendError(res, 400, 'Uploaded file must be between 1 byte and 25 MB');
      }

      await pool.query('UPDATE files SET ready = 1, size = $1 WHERE id = $2', [
        actualSize,
        file.id,
      ]);
      return res.json({ ok: true });
    })
  );

  app.get(
    '/api/files/:id/download',
    requireAuth,
    asyncHandler(async (req, res) => {
      const file = await requireOwnedFile(req, res);
      if (!file || !ensureStorageConfigured(res)) return;

      const isInlineImage =
        Boolean(req.query.inline) && SAFE_INLINE_IMAGE_RE.test(file.mime_type || '');
      const expiresIn = isInlineImage ? INLINE_URL_EXPIRY_SEC : DOWNLOAD_URL_EXPIRY_SEC;
      const options = isInlineImage ? undefined : { download: file.original_name };

      const { data, error } = await supabase.storage
        .from(SUPABASE_BUCKET)
        .createSignedUrl(file.storage_key, expiresIn, options);

      if (error || !data?.signedUrl) {
        return sendError(
          res,
          502,
          `Failed to generate download link: ${error?.message || 'Storage error'}`
        );
      }

      return res.json({ url: data.signedUrl });
    })
  );

  app.delete(
    '/api/files/:id',
    requireAuth,
    asyncHandler(async (req, res) => {
      const file = await requireOwnedFile(req, res);
      if (!file) return;

      if (supabase) {
        const { error } = await supabase.storage.from(SUPABASE_BUCKET).remove([file.storage_key]);
        if (error) {
          const msg = String(error.message || '').toLowerCase();
          const notFound =
            error.statusCode === '404' || error.status === 404 || msg.includes('not found');
          if (!notFound) {
            return sendError(res, 502, `Failed to delete file from storage: ${error.message}`);
          }
        }
      }

      await pool.query('DELETE FROM files WHERE id = $1', [file.id]);
      return res.json({ ok: true });
    })
  );

  // Frontend static assets & SPA fallback (used locally; Vercel serves public/ via CDN + rewrites)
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
    if (req.path === '/api' || req.path.startsWith('/api/')) {
      return sendError(res, 500, 'Internal server error');
    }
    return res.status(500).send('Internal server error');
  });

  return { app, pool, runScheduledCleanup };
}

const defaultRuntime = createApp();
export const app = defaultRuntime.app;
export const pool = defaultRuntime.pool;
export const runScheduledCleanup = defaultRuntime.runScheduledCleanup;
export default app;
