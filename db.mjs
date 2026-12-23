// Persistence for the Mawaddah test build.
// Postgres when DATABASE_URL is set (Neon free tier); SQLite (node:sqlite) otherwise,
// so a local run still works with no account. Both go through one async adapter,
// so the app code is the same either way.
import { randomBytes, scryptSync, timingSafeEqual, createHash } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';

const SQLITE_SCHEMA = [
  `CREATE TABLE IF NOT EXISTS users (
     id TEXT PRIMARY KEY,
     email TEXT NOT NULL UNIQUE,
     name TEXT NOT NULL,
     password_hash TEXT NOT NULL,
     password_salt TEXT NOT NULL,
     is_verified INTEGER NOT NULL DEFAULT 0,
     created_at TEXT NOT NULL
   )`,
  `CREATE TABLE IF NOT EXISTS profiles (
     user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
     display_name TEXT NOT NULL,
     bio TEXT NOT NULL DEFAULT '',
     city TEXT NOT NULL DEFAULT '',
     gender TEXT NOT NULL DEFAULT '',
     updated_at TEXT NOT NULL
   )`,
  `CREATE TABLE IF NOT EXISTS sessions (
     token_hash TEXT PRIMARY KEY,
     user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     created_at TEXT NOT NULL,
     expires_at TEXT NOT NULL
   )`,
  `CREATE TABLE IF NOT EXISTS conversations (
     id TEXT PRIMARY KEY,
     created_at TEXT NOT NULL
   )`,
  `CREATE TABLE IF NOT EXISTS conversation_members (
     conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
     user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     PRIMARY KEY (conversation_id, user_id)
   )`,
  `CREATE TABLE IF NOT EXISTS messages (
     id TEXT PRIMARY KEY,
     conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
     sender_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     body TEXT NOT NULL,
     created_at TEXT NOT NULL
   )`,
  `CREATE INDEX IF NOT EXISTS idx_messages_conv ON messages(conversation_id, created_at)`,
];

const SQLITE_V2 = [
  `CREATE TABLE IF NOT EXISTS blocks (
     blocker_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     blocked_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     created_at TEXT NOT NULL,
     PRIMARY KEY (blocker_id, blocked_id)
   )`,
  `CREATE TABLE IF NOT EXISTS reports (
     id TEXT PRIMARY KEY,
     reporter_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     reported_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     reason TEXT NOT NULL,
     note TEXT NOT NULL DEFAULT '',
     created_at TEXT NOT NULL
   )`,
];

const SQLITE_V3 = [
  `CREATE TABLE IF NOT EXISTS tokens (
     id TEXT PRIMARY KEY,
     user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     kind TEXT NOT NULL,
     token_hash TEXT NOT NULL UNIQUE,
     expires_at TEXT NOT NULL,
     used_at TEXT,
     created_at TEXT NOT NULL
   )`,
  `ALTER TABLE users ADD COLUMN is_banned INTEGER NOT NULL DEFAULT 0`,
];

const SQLITE_V4 = [
  `ALTER TABLE reports ADD COLUMN reviewed_at TEXT`,
  `ALTER TABLE reports ADD COLUMN review_action TEXT`,
];

const SQLITE_V5 = [
  `ALTER TABLE messages ADD COLUMN kind TEXT NOT NULL DEFAULT 'text'`,
  `ALTER TABLE messages ADD COLUMN media_id TEXT`,
  `CREATE TABLE IF NOT EXISTS media (
     id TEXT PRIMARY KEY,
     owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     mime TEXT NOT NULL,
     bytes INTEGER NOT NULL,
     sha256 TEXT NOT NULL,
     created_at TEXT NOT NULL
   )`,
  `CREATE TABLE IF NOT EXISTS notifications (
     id TEXT PRIMARY KEY,
     user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     kind TEXT NOT NULL,
     body TEXT NOT NULL,
     conversation_id TEXT,
     created_at TEXT NOT NULL,
     read_at TEXT
   )`,
  `CREATE INDEX IF NOT EXISTS idx_notif_user ON notifications(user_id, created_at)`,
];

// One idempotent schema for Postgres; every statement is safe to re-run.
// Photo bytes live in media.data (BYTEA) so they survive a deploy too.
const PG_SCHEMA = [
  `CREATE TABLE IF NOT EXISTS users (
     id TEXT PRIMARY KEY,
     email TEXT NOT NULL UNIQUE,
     name TEXT NOT NULL,
     password_hash TEXT NOT NULL,
     password_salt TEXT NOT NULL,
     is_verified SMALLINT NOT NULL DEFAULT 0,
     is_banned SMALLINT NOT NULL DEFAULT 0,
     created_at TEXT NOT NULL
   )`,
  `CREATE TABLE IF NOT EXISTS profiles (
     user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
     display_name TEXT NOT NULL,
     bio TEXT NOT NULL DEFAULT '',
     city TEXT NOT NULL DEFAULT '',
     gender TEXT NOT NULL DEFAULT '',
     updated_at TEXT NOT NULL
   )`,
  `CREATE TABLE IF NOT EXISTS sessions (
     token_hash TEXT PRIMARY KEY,
     user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     created_at TEXT NOT NULL,
     expires_at TEXT NOT NULL
   )`,
  `CREATE TABLE IF NOT EXISTS conversations (
     id TEXT PRIMARY KEY,
     created_at TEXT NOT NULL
   )`,
  `CREATE TABLE IF NOT EXISTS conversation_members (
     conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
     user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     PRIMARY KEY (conversation_id, user_id)
   )`,
  `CREATE TABLE IF NOT EXISTS messages (
     id TEXT PRIMARY KEY,
     conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
     sender_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     body TEXT NOT NULL,
     created_at TEXT NOT NULL,
     kind TEXT NOT NULL DEFAULT 'text',
     media_id TEXT
   )`,
  `CREATE INDEX IF NOT EXISTS idx_messages_conv ON messages(conversation_id, created_at)`,
  `CREATE TABLE IF NOT EXISTS blocks (
     blocker_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     blocked_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     created_at TEXT NOT NULL,
     PRIMARY KEY (blocker_id, blocked_id)
   )`,
  `CREATE TABLE IF NOT EXISTS reports (
     id TEXT PRIMARY KEY,
     reporter_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     reported_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     reason TEXT NOT NULL,
     note TEXT NOT NULL DEFAULT '',
     created_at TEXT NOT NULL,
     reviewed_at TEXT,
     review_action TEXT
   )`,
  `CREATE TABLE IF NOT EXISTS tokens (
     id TEXT PRIMARY KEY,
     user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     kind TEXT NOT NULL,
     token_hash TEXT NOT NULL UNIQUE,
     expires_at TEXT NOT NULL,
     used_at TEXT,
     created_at TEXT NOT NULL
   )`,
  `CREATE TABLE IF NOT EXISTS media (
     id TEXT PRIMARY KEY,
     owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     mime TEXT NOT NULL,
     bytes INTEGER NOT NULL,
     sha256 TEXT NOT NULL,
     created_at TEXT NOT NULL,
     data BYTEA
   )`,
  `CREATE TABLE IF NOT EXISTS notifications (
     id TEXT PRIMARY KEY,
     user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     kind TEXT NOT NULL,
     body TEXT NOT NULL,
     conversation_id TEXT,
     created_at TEXT NOT NULL,
     read_at TEXT
   )`,
  `CREATE INDEX IF NOT EXISTS idx_notif_user ON notifications(user_id, created_at)`,
];

// "?" placeholders (SQLite style) -> $1..$n for Postgres, leaving quoted text alone.
export function toPgPlaceholders(sql) {
  let out = '';
  let n = 0;
  let i = 0;
  while (i < sql.length) {
    const ch = sql[i];
    if (ch === "'") {
      out += ch;
      i += 1;
      while (i < sql.length) {
        if (sql[i] === "'") {
          out += "'";
          i += 1;
          if (sql[i] === "'") { out += "'"; i += 1; continue; }
          break;
        }
        out += sql[i];
        i += 1;
      }
      continue;
    }
    if (ch === '?') { n += 1; out += `$${n}`; i += 1; continue; }
    out += ch;
    i += 1;
  }
  return out;
}

function pgStatement(pool, rawSql) {
  const ignore = /INSERT\s+OR\s+IGNORE\s+INTO/i.test(rawSql);
  let sql = toPgPlaceholders(rawSql.replace(/INSERT\s+OR\s+IGNORE\s+INTO/gi, 'INSERT INTO'));
  if (ignore) sql += ' ON CONFLICT DO NOTHING';
  return {
    get: async (...p) => (await pool.query(sql, p)).rows[0],
    all: async (...p) => (await pool.query(sql, p)).rows,
    run: async (...p) => ({ changes: (await pool.query(sql, p)).rowCount }),
  };
}

function sqliteStatement(db, sql) {
  const stmt = db.prepare(sql);
  return {
    get: async (...p) => stmt.get(...p),
    all: async (...p) => stmt.all(...p),
    run: async (...p) => stmt.run(...p),
  };
}

function openSqlite(DatabaseSync, file) {
  if (file !== ':memory:') mkdirSync(dirname(file), { recursive: true });
  const db = new DatabaseSync(file);
  db.exec('PRAGMA journal_mode = WAL');
  db.exec('PRAGMA foreign_keys = ON');
  const version = () => db.prepare('PRAGMA user_version').get().user_version;
  if (version() < 1) { for (const sql of SQLITE_SCHEMA) db.exec(sql); db.exec('PRAGMA user_version = 1'); }
  if (version() < 2) { for (const sql of SQLITE_V2) db.exec(sql); db.exec('PRAGMA user_version = 2'); }
  if (version() < 3) { for (const sql of SQLITE_V3) db.exec(sql); db.exec('PRAGMA user_version = 3'); }
  if (version() < 4) { for (const sql of SQLITE_V4) db.exec(sql); db.exec('PRAGMA user_version = 4'); }
  if (version() < 5) { for (const sql of SQLITE_V5) db.exec(sql); db.exec('PRAGMA user_version = 5'); }
  if (version() < 6) {
    const cols = db.prepare('PRAGMA table_info(media)').all().map((c) => c.name);
    if (!cols.includes('data')) db.exec('ALTER TABLE media ADD COLUMN data BLOB');
    db.exec('PRAGMA user_version = 6');
  }
  return {
    kind: 'sqlite',
    prepare: (sql) => sqliteStatement(db, sql),
    close: async () => db.close(),
  };
}

export async function openDb(url) {
  const target = String(url || '');
  if (/^postgres(ql)?:\/\//i.test(target)) {
    const { default: pg } = await import('pg');
    const pool = new pg.Pool({
      connectionString: target,
      max: Number(process.env.PG_POOL_MAX || 5),
      ssl: /sslmode=(require|verify)/i.test(target) ? { rejectUnauthorized: false } : undefined,
    });
    for (const sql of PG_SCHEMA) await pool.query(sql);
    return {
      kind: 'postgres',
      prepare: (sql) => pgStatement(pool, sql),
      close: async () => pool.end(),
    };
  }
  const { DatabaseSync } = await import('node:sqlite');
  return openSqlite(DatabaseSync, target || '/tmp/mawaddah.db');
}

export const now = () => new Date().toISOString();
export const newId = (prefix) => `${prefix}_${randomBytes(12).toString('hex')}`;

export function hashPassword(password, salt = randomBytes(16).toString('hex')) {
  const hash = scryptSync(password, salt, 64).toString('hex');
  return { hash, salt };
}

export function verifyPassword(password, salt, expectedHex) {
  const got = scryptSync(password, salt, 64);
  const want = Buffer.from(expectedHex, 'hex');
  return got.length === want.length && timingSafeEqual(got, want);
}

export const hashToken = (token) => createHash('sha256').update(token).digest('hex');
