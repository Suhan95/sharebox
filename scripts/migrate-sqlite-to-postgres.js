import 'dotenv/config';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { DatabaseSync } from 'node:sqlite';
import pg from 'pg';

const { Pool } = pg;

function resolveSqlitePath() {
  if (process.env.DB_PATH && fs.existsSync(process.env.DB_PATH)) {
    return process.env.DB_PATH;
  }
  for (const candidate of ['./sharebox.db', './filepad.db']) {
    if (fs.existsSync(candidate)) return candidate;
  }
  return null;
}

const sqlitePath = resolveSqlitePath();
if (!sqlitePath) {
  console.error('No SQLite database file found (checked DB_PATH, ./sharebox.db, ./filepad.db).');
  process.exit(1);
}

const databaseUrl = process.env.DATABASE_URL?.trim();
if (
  !databaseUrl ||
  databaseUrl.includes('<project-ref>') ||
  databaseUrl.includes('<db-password>')
) {
  console.error('Set a real DATABASE_URL in .env before running the PostgreSQL migration.');
  process.exit(1);
}

const isLocalDb = /@(localhost|127\.0\.0\.1)(:|\/)/i.test(databaseUrl);
const pool = new Pool({
  connectionString: databaseUrl,
  ssl: isLocalDb ? false : { rejectUnauthorized: false },
});

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const schemaSql = fs.readFileSync(path.join(rootDir, 'sql', '001_init.sql'), 'utf8');

const sqlite = new DatabaseSync(sqlitePath, { readOnly: true });
const pages = sqlite.prepare('SELECT * FROM pages ORDER BY id ASC').all();
const files = sqlite.prepare('SELECT * FROM files ORDER BY uploaded_at ASC').all();
sqlite.close();

const client = await pool.connect();
try {
  await client.query('BEGIN');
  await client.query(schemaSql);

  let migratedPages = 0;
  for (const page of pages) {
    const res = await client.query(
      `INSERT INTO pages (id, name, lookup_hash, password_hash, salt, created_at, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       ON CONFLICT (id) DO NOTHING`,
      [
        page.id,
        page.name,
        page.lookup_hash ?? null,
        page.password_hash,
        page.salt,
        page.created_at,
        page.expires_at,
      ]
    );
    migratedPages += res.rowCount;
  }

  await client.query(
    `SELECT setval(
       pg_get_serial_sequence('pages', 'id'),
       COALESCE((SELECT MAX(id) FROM pages), 1),
       EXISTS (SELECT 1 FROM pages)
     )`
  );

  let migratedFiles = 0;
  for (const file of files) {
    const res = await client.query(
      `INSERT INTO files (id, page_id, original_name, storage_key, size, mime_type, sender_name, uploaded_at, ready)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
       ON CONFLICT (id) DO NOTHING`,
      [
        file.id,
        file.page_id,
        file.original_name,
        file.storage_key,
        file.size,
        file.mime_type ?? null,
        file.sender_name,
        file.uploaded_at,
        file.ready ?? 0,
      ]
    );
    migratedFiles += res.rowCount;
  }

  await client.query('COMMIT');
  console.log(
    `Migration complete from ${sqlitePath}: ${migratedPages}/${pages.length} pages and ${migratedFiles}/${files.length} files inserted.`
  );
} catch (err) {
  await client.query('ROLLBACK');
  console.error('Migration failed:', err);
  process.exitCode = 1;
} finally {
  client.release();
  await pool.end();
}
