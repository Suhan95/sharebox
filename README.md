# ShareBox

Instant, password-protected temporary file sharing. Enter your name and a password to open your page and share files—no accounts or signup required.

## Features

- **Single-name rooms** — Enter one name (used as both your page name and sender name) plus a password. Entering the same name and password reopens that page; entering the same name with a different password opens a separate page.
- **Direct-to-Supabase transfers** — Files upload and download directly between the browser and a private Supabase Storage bucket using short-lived signed URLs.
- **Password-protected access** — Page passwords are `bcrypt`-hashed, with 12-hour JWT sessions scoped to the active page.
- **Drag, drop & paste** — Multi-file uploads with progress bars, upload confirmation messages, clipboard image pasting, and automatic inline previews for `png`, `jpeg`, `gif`, and `webp` images.
- **Auto-expiring pages** — Pages and their stored objects automatically expire and clean up after `EXPIRY_DAYS` (default `7` days).
- **Adaptive theme** — Clean single-page UI with automatic light and dark mode support.

## Tech Stack

- **Backend:** Node.js (ES modules), Express, SQLite (`better-sqlite3` with `node:sqlite` fallback), `bcryptjs`, `jsonwebtoken`
- **Storage:** Supabase Storage via `@supabase/supabase-js` (private bucket + signed upload/download URLs)
- **Frontend:** Vanilla HTML, CSS, and JavaScript (no build step required)

## Project Structure

```text
.
├── public/
│   └── index.html     # Single-page UI (routing, auth flow, uploads, previews)
├── server.js          # Express API, SQLite persistence, Supabase Storage signing & cleanup
├── .env.example       # Sample environment configuration
├── .gitignore         # Ignored runtime/local files
└── package.json       # Project metadata and scripts
```

## Local Setup

### 1. Configure Supabase Storage

1. Create a Supabase project (or open an existing one) in the [Supabase Dashboard](https://supabase.com/dashboard).
2. In **Storage**, create a **private** bucket named `filepad` (keep **Public bucket** unchecked). If omitted, the server also attempts to create it as private automatically using the service role key on first upload.
3. From **Project Settings → API** (or **Data API / API Keys**), copy:
   - **Project URL** (`SUPABASE_URL`)
   - **service_role** secret key (`SUPABASE_SERVICE_ROLE_KEY`) — **never** expose this in frontend code.

### 2. Configure Environment Variables

Copy `.env.example` to `.env` and fill in your values:

```bash
cp .env.example .env
```

Generate a strong `JWT_SECRET` (for example with `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`).

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `3000` | HTTP port for the Express server |
| `NODE_ENV` | `development` | Set to `production` behind HTTPS in deployment |
| `JWT_SECRET` | *(required)* | Secret key used to sign 12-hour page session JWTs |
| `ALLOWED_ORIGIN` | `http://localhost:3000` | Allowed `Origin` header for API requests |
| `EXPIRY_DAYS` | `7` | Days before newly created pages and files expire |
| `DB_PATH` | `./sharebox.db` | Path to the SQLite database file |
| `SUPABASE_URL` | *(required)* | Supabase project URL (`https://<project-ref>.supabase.co`) |
| `SUPABASE_SERVICE_ROLE_KEY` | *(required)* | Supabase `service_role` key (backend only) |
| `SUPABASE_BUCKET` | `filepad` | Private Supabase Storage bucket name |

### 3. Install & Run

Requires **Node.js 18+** (Node 22+ recommended).

```bash
npm install
npm start
```

For development with automatic restarts on file changes:

```bash
npm run dev
```

Open [http://localhost:3000/demo-room](http://localhost:3000/demo-room) in your browser to create a page and test uploading files.

## API Overview

| Method & Path | Auth | Description |
| --- | --- | --- |
| `GET /api/health` | Public | Health check (`{ ok: true, service: "sharebox", storage: "supabase" \| "unconfigured" }`) |
| `POST /api/pages/open` | Public | Check whether a page exists for a given name |
| `POST /api/pages/auth` | Public | Open or create a page for `(name, password)` and issue a 12h JWT |
| `GET /api/files` | Bearer JWT | List ready files and page expiration timestamp (also `/api/pages/:page/files`) |
| `POST /api/upload-url` | Bearer JWT | Create pending file record and return a Supabase signed upload URL (also `/api/pages/:page/upload-url`) |
| `POST /api/files/:id/complete` | Bearer JWT | Verify uploaded object in Supabase Storage and mark file ready |
| `GET /api/files/:id/download` | Bearer JWT | Return a signed download URL (`?inline=1` for safe images) |
| `DELETE /api/files/:id` | Bearer JWT | Delete a file from Supabase Storage and SQLite |

## Deployment

ShareBox uses an embedded SQLite database and an hourly in-process cleanup timer, so it fits long-running Node hosts with persistent disk storage—such as **Render**, **Fly.io**, **Railway**, or a **VPS**:

1. Mount a persistent volume and point `DB_PATH` to a file on that volume (e.g. `/data/sharebox.db`).
2. Set `NODE_ENV=production`, a strong `JWT_SECRET`, `ALLOWED_ORIGIN=https://your-domain.com`, and your Supabase environment variables.
3. Ensure your reverse proxy sets `X-Forwarded-Proto` and `X-Forwarded-For` (`trust proxy` is enabled).

> **Note:** Serverless platforms without persistent disk (such as Vercel Functions) are not suitable unless SQLite is replaced with a managed database (e.g., Postgres) and the `setInterval` cleanup is moved to a scheduled cron endpoint.

## Security & Limits

- **Private storage:** The Supabase bucket remains private; all uploads and downloads require backend-issued, short-lived signed URLs (`120s` for inline previews, `300s` for downloads). The `SUPABASE_SERVICE_ROLE_KEY` is used strictly on the server.
- **Limits:** 25 MB maximum file size (verified against stored object size on completion), up to 50 files per page, and automatic expiration after `EXPIRY_DAYS`.
- **Rate limiting:** Up to 60 auth requests per IP per 15 minutes (stored in memory; resets on server restart).
- **File safety:** Executable and active web file extensions (`.exe`, `.bat`, `.cmd`, `.com`, `.msi`, `.sh`, `.js`, `.mjs`, `.html`, `.htm`, `.svg`, `.php`, `.jar`, `.scr`, `.ps1`) are blocked, and file downloads trigger `download` attachment headers.
- **Trust model:** Anyone with the page name and shared password can view, upload, and delete files on that page. Sender names are per-browser-session display labels and are not independently authenticated. ShareBox is designed for convenient shared-secret transfers, not end-to-end encrypted private storage.
