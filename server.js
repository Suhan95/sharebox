import { app, pool, runScheduledCleanup } from './app.js';

const PORT = Number(process.env.PORT) || 3000;
const CLEANUP_INTERVAL_MS = 60 * 60 * 1000; // 1 hour

const cleanupTimer = setInterval(() => {
  runScheduledCleanup().catch((err) => {
    console.error('Scheduled cleanup error:', err);
  });
}, CLEANUP_INTERVAL_MS);
cleanupTimer.unref();

const server = app.listen(PORT, () => {
  console.log(`ShareBox listening on http://localhost:${PORT}`);
});

function shutdown() {
  clearInterval(cleanupTimer);
  server.close(async () => {
    if (pool) {
      await pool.end().catch(() => {});
    }
    process.exit(0);
  });
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
