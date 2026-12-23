// Minimal, real persistence layer for Mawaddah Global test build.
// SQLite (node:sqlite) + scrypt password hashing + opaque session tokens.
// No external services, no real user data: synthetic accounts only.
import { DatabaseSync } from 'node:sqlite';
import { randomBytes, scryptSync, timingSafeEqual, createHash } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';

const SCHEMA = [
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

const SCHEMA_V2 = [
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

const SCHEMA_V3 = [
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

const SCHEMA_V4 = [
  `ALTER TABLE reports ADD COLUMN reviewed_at TEXT`,
  `ALTER TABLE reports ADD COLUMN review_action TEXT`,
];

const SCHEMA_V5 = [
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

export function openDb(file) {
  if (file !== ':memory:') mkdirSync(dirname(file), { recursive: true });
  const db = new DatabaseSync(file);
  db.exec('PRAGMA journal_mode = WAL');
  db.exec('PRAGMA foreign_keys = ON');
  const version = db.prepare('PRAGMA user_version').get().user_version;
  if (version < 1) {
    for (const sql of SCHEMA) db.exec(sql);
    db.exec('PRAGMA user_version = 1');
  }
  if (db.prepare('PRAGMA user_version').get().user_version < 2) {
    for (const sql of SCHEMA_V2) db.exec(sql);
    db.exec('PRAGMA user_version = 2');
  }
  if (db.prepare('PRAGMA user_version').get().user_version < 3) {
    for (const sql of SCHEMA_V3) db.exec(sql);
    db.exec('PRAGMA user_version = 3');
  }
  if (db.prepare('PRAGMA user_version').get().user_version < 4) {
    for (const sql of SCHEMA_V4) db.exec(sql);
    db.exec('PRAGMA user_version = 4');
  }
  if (db.prepare('PRAGMA user_version').get().user_version < 5) {
    for (const sql of SCHEMA_V5) db.exec(sql);
    db.exec('PRAGMA user_version = 5');
  }
  return db;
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
