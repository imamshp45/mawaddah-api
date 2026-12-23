import { createApp } from './app.mjs';

const port = Number(process.env.PORT || 8791);
const host = process.env.HOST || '0.0.0.0';
const dbFile = process.env.DB_FILE || '/tmp/mawaddah.db';

const app = createApp(dbFile);
const server = app.listen(port, host, () => {
  console.log(`mawaddah api listening on http://${host}:${port} db=${dbFile}`);
});

for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => server.close(() => process.exit(0)));
}
