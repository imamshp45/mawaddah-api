import { createApp } from './app.mjs';

const port = Number(process.env.PORT || 8791);
const host = process.env.HOST || '0.0.0.0';
// DATABASE_URL (Neon Postgres) when set; otherwise a local SQLite file.
const dbUrl = process.env.DATABASE_URL || process.env.DB_FILE || '/tmp/mawaddah.db';

const app = await createApp(dbUrl);
const storage = app.locals.db.kind;
const server = app.listen(port, host, () => {
  console.log(`mawaddah api listening on http://${host}:${port} storage=${storage}`);
});

async function shutdown() {
  server.close(async () => {
    try { await app.locals.db.close(); } catch (e) { console.error('db close failed', e.message); }
    process.exit(0);
  });
}
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, shutdown);
