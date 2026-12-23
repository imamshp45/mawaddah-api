// One-time tokens and a local, file-based mailer.
// No external service: messages are written to a local outbox directory that only
// the operator can read. The token mechanics (single use, expiry, hashing) are real.
import { mkdirSync, appendFileSync } from 'node:fs';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { hashToken, now } from './db.mjs';

export function createMailer(dir) {
  mkdirSync(dir, { recursive: true });
  return function send({ to, kind, subject, body, token, link }) {
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const file = join(dir, `${stamp}-${kind}-${to.replace(/[^a-z0-9@._-]/gi, '_')}.txt`);
    appendFileSync(
      file,
      `To: ${to}\nKind: ${kind}\nCreated: ${now()}\nSubject: ${subject}\nToken: ${token}\nLink: ${link}\n\n${body}\n`,
      'utf8'
    );
    return file;
  };
}

export async function issueToken(db, userId, kind, ttlMinutes) {
  const token = randomBytes(24).toString('base64url');
  const expires = new Date(Date.now() + ttlMinutes * 60_000).toISOString();
  await db.prepare(
    'INSERT INTO tokens (id, user_id, kind, token_hash, expires_at, used_at, created_at) VALUES (?,?,?,?,?,NULL,?)'
  ).run(`tok_${randomBytes(8).toString('hex')}`, userId, kind, hashToken(token), expires, now());
  return { token, expires };
}

export async function consumeToken(db, token, kind) {
  const hash = hashToken(String(token || ''));
  const row = await db.prepare('SELECT * FROM tokens WHERE token_hash = ? AND kind = ?').get(hash, kind);
  if (!row) return { ok: false, reason: 'invalid' };
  if (row.used_at) return { ok: false, reason: 'used' };
  if (row.expires_at < now()) return { ok: false, reason: 'expired' };
  await db.prepare('UPDATE tokens SET used_at = ? WHERE token_hash = ?').run(now(), hash);
  return { ok: true, userId: row.user_id };
}
