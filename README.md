# ShareBox

Instant, password-protected temporary file sharing. Enter your name and a password to open your page and share files—no accounts or signup required.

## Features

- **Single-name rooms** — Enter one name (used as both your page name and sender name) plus a password. Entering the same name and password reopens that page; entering the same name with a different password opens a separate page.
- **Direct-to-Supabase transfers** — Files upload and download directly between the browser and a private Supabase Storage bucket (`filepad`) using short-lived signed URLs.
- **Password-protected access** — Page passwords are `bcrypt`-hashed, with 12-hour JWT sessions scoped to the active page.
- **Drag, drop & paste** — Multi-file uploads with progress bars, upload confirmation messages, clipboard image pasting, and automatic inline previews for `png`, `jpeg`, `gif`, and `webp` images.
- **Auto-expiring pages** — Pages and their stored objects automatically expire after `EXPIRY_DAYS` (default `7` days) and are cleaned up lazily on access, hourly locally, and daily via Vercel Cron.
- **Vercel & local ready** — Runs as a Vercel serverless Express app (`api/index.js`) or locally via `npm start`.

## Tech Stack

- **Backend:** Node.js (ES modules), Express, PostgreSQL (`pg`), `bcryptjs`, `jsonwebtoken`
- **Database & Storage:** Supabase PostgreSQL + Supabase Storage (`@supabase/supabase-js`)
- **Frontend:** Vanilla HTML, CSS, and JavaScript (no build step required)

## Project Structure

```text
.
├── api/
│   └── index.js                       # Vercel serverless entry point
├── public/
│   └── index.html                     # Single-page UI
├── scripts/
│   └── migrate-sqlite-to-postgres.js  # One-time SQLite -> PostgreSQL data migrator
├── sql/
│   └── 001_init.sql                   # PostgreSQL schema & indexes
├── app.js                             # Shared Express app, Postgres & Supabase Storage logic
├── server.js                          # Local Node HTTP server & hourly cleanup
├── vercel.json                        # Vercel routing, security headers & daily cleanup cron
├── .env.example                       # Sample environment variables
├── .gitignore                         # Ignored local files
└── package.json                       # Dependencies and scripts
```

## Supabase Setup

1. Open your project in the [Supabase Dashboard](https://supabase.com/dashboard).
2. **Database schema:** Open **SQL Editor** and run [`sql/001_init.sql`](sql/001_init.sql) to create the `pages` and `files` tables and indexes.
3. **Storage bucket:** Ensure your private bucket named `filepad` exists under **Storage** (keep **Public bucket** unchecked).
4. **Credentials:**
   - Under **Project Settings → API**, copy `SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY`.
   - Under **Project Settings → Database → Connect** (Transaction or Session pooler), copy `DATABASE_URL` (`postgresql://postgres.<ref>:<password>@aws-0-<region>.pooler.supabase.com:6543/postgres`).

### Migrating Existing SQLite Data (`sharebox.db` / `filepad.db`)

If you already have data in a local SQLite database (`sharebox.db` or `filepad.db`), set `DATABASE_URL` in `.env` and run:

```bash
npm run migrate:db
```

This copies all `pages` (preserving IDs so existing Supabase Storage paths remain valid) and `files` into Supabase PostgreSQL without overwriting or deleting your local `.db` file.

## Local Development

1. Copy `.env.example` to `.env` and fill in your values:

```bash
cp .env.example .env
```

2. Install dependencies and start the server:

```bash
npm install
npm start
```

For auto-reload during development:

```bash
npm run dev
```

Open [http://localhost:3000](http://localhost:3000).

## Environment Variables

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `PORT` | Local only | `3000` | Local HTTP port (`server.js`) |
| `NODE_ENV` | Yes (prod) | `development` | Set to `production` on Vercel |
| `JWT_SECRET` | Yes | — | Long random secret used to sign 12-hour session JWTs |
| `ALLOWED_ORIGIN` | Recommended | — | Comma-separated allowed origins (same-host Vercel origins are also allowed automatically) |
| `EXPIRY_DAYS` | No | `7` | Days before pages and files expire |
| `SUPABASE_URL` | Yes | — | Supabase project URL |
| `SUPABASE_SERVICE_ROLE_KEY` | Yes | — | Supabase `service_role` key (backend only) |
| `SUPABASE_BUCKET` | Yes | `filepad` | Existing private Supabase Storage bucket name |
| `DATABASE_URL` | Yes | — | Supabase PostgreSQL connection string (pooler URI recommended for Vercel) |
| `CRON_SECRET` | Yes (Vercel) | — | Secret protecting `/api/cron/cleanup` (automatically sent by Vercel Cron) |
| `DB_PATH` | Migration only | `./sharebox.db` | Local SQLite file path used by `npm run migrate:db` |

## API Overview

| Method & Path | Auth | Description |
| --- | --- | --- |
| `GET /api/health` | Public | Health check (`database` & `storage` status) |
| `POST /api/pages/open` | Public | Check whether a page exists for a given name |
| `POST /api/pages/auth` | Public | Open or create a page for `(name, password)` and issue a 12h JWT |
| `GET /api/files` | Bearer JWT | List ready files and page expiration timestamp (also `/api/pages/:page/files`) |
| `POST /api/upload-url` | Bearer JWT | Create pending file record and return a Supabase signed upload URL (also `/api/pages/:page/upload-url`) |
| `POST /api/files/:id/complete` | Bearer JWT | Verify uploaded object in Supabase Storage and mark file ready |
| `GET /api/files/:id/download` | Bearer JWT | Return a signed download URL (`?inline=1` for safe images) |
| `DELETE /api/files/:id` | Bearer JWT | Delete a file from Supabase Storage and PostgreSQL |
| `GET /api/cron/cleanup` | `CRON_SECRET` | Purge expired pages from PostgreSQL and Supabase Storage |

## Deploying to Vercel

1. Push your changes to GitHub (`Suhan95/sharebox`).
2. In the [Vercel Dashboard](https://vercel.com/new), import `Suhan95/sharebox` (Framework Preset: **Other**, no build command needed).
3. Add the required Environment Variables in **Project Settings → Environment Variables** (`JWT_SECRET`, `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `SUPABASE_BUCKET`, `DATABASE_URL`, `EXPIRY_DAYS`, `CRON_SECRET`, and optionally `ALLOWED_ORIGIN`).
4. Deploy. `vercel.json` routes `/api/*` to `api/index.js`, serves `public/index.html` for all frontend routes, and schedules `/api/cron/cleanup` daily at `00:00 UTC`.
