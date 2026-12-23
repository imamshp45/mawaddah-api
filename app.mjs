import express from 'express';
import { randomBytes } from 'node:crypto';
import { openDb, now, newId, hashPassword, verifyPassword, hashToken } from './db.mjs';
import { createMailer, issueToken, consumeToken } from './security.mjs';
import { sniff, sanitize, store, MAX_BYTES } from './media.mjs';
import { readFileSync } from 'node:fs';

const SESSION_DAYS = 7;
const MAX_BODY = 2000;

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

const emailOk = (e) => typeof e === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e) && e.length <= 254;

export async function createApp(dbUrl) {
  const db = await openDb(dbUrl);
  const outbox = process.env.OUTBOX_DIR || new URL('../data/outbox', import.meta.url).pathname;
  const mailer = createMailer(outbox);
  const mediaDir = process.env.MEDIA_DIR || new URL('../data/media', import.meta.url).pathname;
  const modToken = process.env.MOD_TOKEN || 'local-dev-operator-token';
  const APP_ORIGIN = process.env.APP_ORIGIN || 'http://127.0.0.1:8791';
  const app = express();
  app.locals.db = db;
  app.disable('x-powered-by');
  app.use(express.json({ limit: '32kb' }));
  app.use('/api', (req, res, next) => {
    const origin = process.env.APP_CORS_ORIGIN || '*';
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE, OPTIONS');
    res.setHeader('Vary', 'Origin');
    if (req.method === 'OPTIONS') return res.sendStatus(204);
    next();
  });

  const q = {
    userByEmail: await db.prepare('SELECT * FROM users WHERE email = ?'),
    userById: await db.prepare('SELECT id, email, name, is_verified, created_at FROM users WHERE id = ?'),
    insertUser: await db.prepare(
      'INSERT INTO users (id, email, name, password_hash, password_salt, is_verified, created_at) VALUES (?,?,?,?,?,0,?)'
    ),
    insertProfile: await db.prepare(
      'INSERT INTO profiles (user_id, display_name, bio, city, gender, updated_at) VALUES (?,?,?,?,?,?)'
    ),
    profile: await db.prepare('SELECT * FROM profiles WHERE user_id = ?'),
    updateProfile: await db.prepare('UPDATE profiles SET display_name = ?, bio = ?, city = ?, gender = ?, updated_at = ? WHERE user_id = ?'),
    listProfiles: await db.prepare(
      `SELECT u.id, p.display_name, p.bio, p.city, p.gender, u.created_at
         FROM users u JOIN profiles p ON p.user_id = u.id
        WHERE u.id <> ? ORDER BY u.created_at LIMIT 100`
    ),
    insertSession: await db.prepare('INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?,?,?,?)'),
    sessionByHash: await db.prepare('SELECT * FROM sessions WHERE token_hash = ?'),
    deleteSession: await db.prepare('DELETE FROM sessions WHERE token_hash = ?'),
    purgeSessions: await db.prepare('DELETE FROM sessions WHERE expires_at < ?'),
    insertConversation: await db.prepare('INSERT INTO conversations (id, created_at) VALUES (?,?)'),
    addMember: await db.prepare('INSERT OR IGNORE INTO conversation_members (conversation_id, user_id) VALUES (?,?)'),
    isMember: await db.prepare('SELECT 1 AS ok FROM conversation_members WHERE conversation_id = ? AND user_id = ?'),
    findPair: await db.prepare(
      `SELECT c.id FROM conversations c
         JOIN conversation_members m1 ON m1.conversation_id = c.id AND m1.user_id = ?
         JOIN conversation_members m2 ON m2.conversation_id = c.id AND m2.user_id = ?
        WHERE (SELECT COUNT(*) FROM conversation_members m WHERE m.conversation_id = c.id) = 2
        LIMIT 1`
    ),
    listConversations: await db.prepare(
      `WITH base AS (
         SELECT c.id, c.created_at AS conv_created,
                (SELECT u.name FROM conversation_members m JOIN users u ON u.id = m.user_id
                  WHERE m.conversation_id = c.id AND m.user_id <> ? LIMIT 1) AS peer_name,
                (SELECT u.id FROM conversation_members m JOIN users u ON u.id = m.user_id
                  WHERE m.conversation_id = c.id AND m.user_id <> ? LIMIT 1) AS peer_id,
                (SELECT COALESCE(NULLIF(msg.body, ''), CASE WHEN msg.kind = 'photo' THEN '[foto]' ELSE '' END) FROM messages msg WHERE msg.conversation_id = c.id ORDER BY msg.created_at DESC LIMIT 1) AS last_body,
                (SELECT msg.created_at FROM messages msg WHERE msg.conversation_id = c.id ORDER BY msg.created_at DESC LIMIT 1) AS last_at
           FROM conversations c
           JOIN conversation_members m ON m.conversation_id = c.id AND m.user_id = ?
       )
       SELECT id, peer_name, peer_id, last_body, last_at FROM base
        ORDER BY COALESCE(last_at, conv_created) DESC`
    ),
    insertMessage: await db.prepare('INSERT INTO messages (id, conversation_id, sender_id, body, created_at) VALUES (?,?,?,?,?)'),
    insertMedia: await db.prepare('INSERT INTO media (id, owner_id, mime, bytes, sha256, created_at, data) VALUES (?,?,?,?,?,?,?)'),
    mediaById: await db.prepare('SELECT id, owner_id, mime, bytes, sha256, created_at FROM media WHERE id = ?'),
    mediaData: await db.prepare('SELECT data FROM media WHERE id = ?'),
    mediaInConversation: await db.prepare(
      `SELECT 1 AS ok FROM messages m JOIN conversation_members cm
         ON cm.conversation_id = m.conversation_id AND cm.user_id = ?
        WHERE m.media_id = ? LIMIT 1`
    ),
    insertNotification: await db.prepare(
      'INSERT INTO notifications (id, user_id, kind, body, conversation_id, created_at, read_at) VALUES (?,?,?,?,?,?,NULL)'
    ),
    listNotifications: await db.prepare(
      'SELECT id, kind, body, conversation_id, created_at, read_at FROM notifications WHERE user_id = ? ORDER BY created_at DESC LIMIT 50'
    ),
    unreadCount: await db.prepare('SELECT CAST(COUNT(*) AS INTEGER) AS n FROM notifications WHERE user_id = ? AND read_at IS NULL'),
    markRead: await db.prepare('UPDATE notifications SET read_at = ? WHERE user_id = ? AND read_at IS NULL'),
    listMessages: await db.prepare(
      `SELECT m.id, m.sender_id, u.name AS sender_name, m.body, m.kind, m.media_id, m.created_at
         FROM messages m JOIN users u ON u.id = m.sender_id
        WHERE m.conversation_id = ? ORDER BY m.created_at LIMIT 200`
    ),
    isBlocked: await db.prepare(
      `SELECT 1 AS ok FROM blocks
        WHERE (blocker_id = ? AND blocked_id = ?) OR (blocker_id = ? AND blocked_id = ?)`
    ),
    insertBlock: await db.prepare('INSERT OR IGNORE INTO blocks (blocker_id, blocked_id, created_at) VALUES (?,?,?)'),
    deleteBlock: await db.prepare('DELETE FROM blocks WHERE blocker_id = ? AND blocked_id = ?'),
    listBlocks: await db.prepare(
      `SELECT b.blocked_id, u.name, b.created_at FROM blocks b JOIN users u ON u.id = b.blocked_id
        WHERE b.blocker_id = ? ORDER BY b.created_at DESC`
    ),
    insertReport: await db.prepare(
      'INSERT INTO reports (id, reporter_id, reported_id, reason, note, created_at) VALUES (?,?,?,?,?,?)'
    ),
    countReports: await db.prepare('SELECT CAST(COUNT(*) AS INTEGER) AS n FROM reports WHERE reported_id = ?'),
  };

  async function startSession(res, userId) {
    const token = randomBytes(32).toString('base64url');
    res.locals.sessionToken = token;
    const expires = new Date(Date.now() + SESSION_DAYS * 864e5).toISOString();
    await q.insertSession.run(hashToken(token), userId, now(), expires);
    res.cookie('sid', token, {
      httpOnly: true,
      sameSite: 'lax',
      secure: false, // local test build over http; set true behind TLS
      path: '/',
      maxAge: SESSION_DAYS * 864e5,
    });
  }

  async function currentUser(req) {
    const auth = String(req.headers.authorization || '');
    const token = auth.toLowerCase().startsWith('bearer ')
      ? auth.slice(7).trim()
      : parseCookies(req.headers.cookie).sid;
    if (!token) return null;
    const row = await q.sessionByHash.get(hashToken(token));
    if (!row) return null;
    if (row.expires_at < now()) {
      await q.deleteSession.run(row.token_hash);
      return null;
    }
    const user = await q.userById.get(row.user_id) || null;
    if (user && user.is_banned) return null;
    return user;
  }

  async function requireAuth(req, res, next) {
    const user = await currentUser(req);
    if (!user) return res.status(401).json({ error: 'unauthenticated' });
    req.user = user;
    next();
  }

  const loginHits = new Map();
  function loginLimiter(req, res, next) {
    const key = req.ip + '|' + String(req.body?.email || '').toLowerCase();
    const nowMs = Date.now();
    const rec = loginHits.get(key) || { n: 0, t: nowMs };
    if (nowMs - rec.t > 15 * 60_000) { rec.n = 0; rec.t = nowMs; }
    rec.n += 1;
    loginHits.set(key, rec);
    if (rec.n > 10) return res.status(429).json({ error: 'too_many_attempts' });
    next();
  }

  app.get('/api/health', async (_req, res) => res.json({ ok: true, storage: db.kind, at: now() }));

  app.post('/api/auth/register', async (req, res) => {
    const { name, email, password, city = '', bio = '', gender = '' } = req.body || {};
    if (typeof name !== 'string' || name.trim().length < 2) return res.status(400).json({ error: 'invalid_name' });
    if (!emailOk(email)) return res.status(400).json({ error: 'invalid_email' });
    if (typeof password !== 'string' || password.length < 10) return res.status(400).json({ error: 'weak_password' });
    const mail = email.trim().toLowerCase();
    if (await q.userByEmail.get(mail)) return res.status(409).json({ error: 'email_taken' });
    const { hash, salt } = hashPassword(password);
    const id = newId('usr');
    await q.insertUser.run(id, mail, name.trim(), hash, salt, now());
    await q.insertProfile.run(id, name.trim(), String(bio).slice(0, 500), String(city).slice(0, 80), String(gender).slice(0, 20), now());
    await startSession(res, id);
    res.status(201).json({ user: { id, email: mail, name: name.trim(), is_verified: 0 }, token: res.locals.sessionToken });
  });

  app.post('/api/auth/login', loginLimiter, async (req, res) => {
    const { email, password } = req.body || {};
    if (!emailOk(email) || typeof password !== 'string') return res.status(400).json({ error: 'invalid_input' });
    const row = await q.userByEmail.get(email.trim().toLowerCase());
    if (!row || !verifyPassword(password, row.password_salt, row.password_hash)) {
      return res.status(401).json({ error: 'invalid_credentials' });
    }
    if (row.is_banned) return res.status(403).json({ error: 'banned' });
    await q.purgeSessions.run(now());
    await startSession(res, row.id);
    res.json({ user: { id: row.id, email: row.email, name: row.name, is_verified: row.is_verified }, token: res.locals.sessionToken });
  });

  app.post('/api/auth/logout', requireAuth, async (req, res) => {
    const token = parseCookies(req.headers.cookie).sid;
    if (token) await q.deleteSession.run(hashToken(token));
    res.clearCookie('sid', { path: '/' });
    res.json({ ok: true });
  });

  app.get('/api/me', requireAuth, async (req, res) => {
    const profile = await q.profile.get(req.user.id);
    res.json({ user: req.user, profile });
  });

  app.patch('/api/me/profile', requireAuth, async (req, res) => {
    const { display_name, bio = '', city = '', gender = '' } = req.body || {};
    const current = await q.profile.get(req.user.id);
    const dn = (typeof display_name === 'string' && display_name.trim()) || current.display_name;
    await q.updateProfile.run(dn.slice(0, 80), String(bio).slice(0, 500), String(city).slice(0, 80), String(gender).slice(0, 20), now(), req.user.id);
    res.json({ profile: await q.profile.get(req.user.id) });
  });

  // No directory and no search: the only way to find someone is the exact email
  // they gave you, and the answer is only whether an account exists.
  app.get('/api/peers/lookup', requireAuth, async (req, res) => {
    const email = String(req.query.email || '').trim().toLowerCase();
    if (!emailOk(email)) return res.status(400).json({ error: 'invalid_email' });
    if (email === String(req.user.email).toLowerCase()) return res.json({ exists: true, self: true });
    const found = await q.userByEmail.get(email);
    res.json({ exists: !!found });
  });

  function requireVerified(req, res, next) {
    if (!req.user.is_verified) return res.status(403).json({ error: 'verification_required' });
    next();
  }

  app.get('/api/conversations', requireAuth, async (req, res) => {
    const all = await q.listConversations.all(req.user.id, req.user.id, req.user.id);
    const visible = [];
    for (const c of all) {
      const hidden = c.peer_id && (await q.isBlocked.get(req.user.id, c.peer_id, c.peer_id, req.user.id));
      if (!hidden) visible.push(c);
    }
    res.json({ conversations: visible });
  });

  app.post('/api/conversations', requireAuth, requireVerified, async (req, res) => {
    const { peer_email } = req.body || {};
    if (!emailOk(peer_email)) return res.status(400).json({ error: 'invalid_email' });
    const peer = await q.userByEmail.get(peer_email.trim().toLowerCase());
    if (!peer) return res.status(404).json({ error: 'no_such_user' });
    if (peer.id === req.user.id) return res.status(400).json({ error: 'cannot_message_self' });
    if (await q.isBlocked.get(req.user.id, peer.id, peer.id, req.user.id)) return res.status(403).json({ error: 'blocked' });
    const existing = await q.findPair.get(req.user.id, peer.id);
    if (existing) return res.json({ conversation_id: existing.id, created: false });
    const id = newId('cnv');
    await q.insertConversation.run(id, now());
    await q.addMember.run(id, req.user.id);
    await q.addMember.run(id, peer.id);
    res.status(201).json({ conversation_id: id, created: true });
  });

  async function notify(userId, kind, body, conversationId) {
    if (!userId) return;
    await q.insertNotification.run(newId('ntf'), userId, kind, body, conversationId || null, now());
  }

  async function memberOnly(req, res, next) {
    const ok = await q.isMember.get(req.params.id, req.user.id);
    if (!ok) return res.status(404).json({ error: 'not_found' }); // do not leak existence
    next();
  }

  async function peerOf(conversationId, userId) {
    const row = await db
      .prepare('SELECT user_id FROM conversation_members WHERE conversation_id = ? AND user_id <> ? LIMIT 1')
      .get(conversationId, userId);
    return row ? row.user_id : null;
  }

  app.get('/api/conversations/:id/messages', requireAuth, memberOnly, async (req, res) => {
    const peer = await peerOf(req.params.id, req.user.id);
    if (peer && await q.isBlocked.get(req.user.id, peer, peer, req.user.id)) return res.status(404).json({ error: 'not_found' });
    res.json({ messages: await q.listMessages.all(req.params.id) });
  });

  app.post('/api/conversations/:id/messages', requireAuth, memberOnly, requireVerified, async (req, res) => {
    const peer = await peerOf(req.params.id, req.user.id);
    if (peer && await q.isBlocked.get(req.user.id, peer, peer, req.user.id)) return res.status(403).json({ error: 'blocked' });
    const body = req.body?.body;
    if (typeof body !== 'string' || !body.trim()) return res.status(400).json({ error: 'empty_message' });
    if (body.length > MAX_BODY) return res.status(400).json({ error: 'message_too_long' });
    const id = newId('msg');
    await q.insertMessage.run(id, req.params.id, req.user.id, body.trim(), now());
    await notify(peer, 'message', `${req.user.name}: ${body.trim().slice(0, 80)}`, req.params.id);
    res.status(201).json({ message: { id, sender_id: req.user.id, sender_name: req.user.name, body: body.trim(), created_at: now() } });
  });

  app.get('/api/blocks', requireAuth, async (req, res) => {
    res.json({ blocks: await q.listBlocks.all(req.user.id) });
  });

  async function targetUser(body) {
    if (body && typeof body.user_id === 'string' && body.user_id) {
      const byId = await q.userById.get(body.user_id);
      return byId ? await q.userByEmail.get(String(byId.email).toLowerCase()) : null;
    }
    const email = body && body.email;
    if (!emailOk(email)) return null;
    return await q.userByEmail.get(String(email).trim().toLowerCase());
  }

  app.post('/api/blocks', requireAuth, async (req, res) => {
    const target = await targetUser(req.body);
    if (!target) return res.status(404).json({ error: 'no_such_user' });
    if (target.id === req.user.id) return res.status(400).json({ error: 'cannot_block_self' });
    await q.insertBlock.run(req.user.id, target.id, now());
    res.status(201).json({ blocked: true, blocked_id: target.id });
  });

  app.delete('/api/blocks/:userId', requireAuth, async (req, res) => {
    await q.deleteBlock.run(req.user.id, req.params.userId);
    res.json({ blocked: false });
  });

  app.post('/api/reports', requireAuth, async (req, res) => {
    const { reason, note = '', also_block = false } = req.body || {};
    const target = await targetUser(req.body);
    if (!target) return res.status(404).json({ error: 'no_such_user' });
    if (target.id === req.user.id) return res.status(400).json({ error: 'cannot_report_self' });
    const allowed = ['spam', 'pelecehan', 'penipuan', 'akun_palsu', 'lainnya'];
    if (!allowed.includes(reason)) return res.status(400).json({ error: 'invalid_reason' });
    const id = newId('rpt');
    await q.insertReport.run(id, req.user.id, target.id, reason, String(note).slice(0, 1000), now());
    if (also_block) await q.insertBlock.run(req.user.id, target.id, now());
    res.status(201).json({ report_id: id, blocked: !!also_block });
  });

  // --- email verification (local outbox mailer; no external provider)
  app.post('/api/auth/verify/request', loginLimiter, async (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const user = emailOk(email) ? await q.userByEmail.get(email) : null;
    if (user && !user.is_verified) {
      const { token } = await issueToken(db, user.id, 'verify', 24 * 60);
      const link = `${APP_ORIGIN}/app/?verify=${token}`;
      mailer({
        to: user.email, kind: 'verify', token, link,
        subject: 'Verifikasi email akun Mawaddah',
        body: 'Buka tautan ini untuk memverifikasi email. Berlaku 24 jam dan hanya sekali pakai.',
      });
    }
    const show = process.env.SHOW_VERIFY_TOKEN === '1';
    const token = show && user && !user.is_verified
      ? (await issueToken(db, user.id, 'verify', 24 * 60)).token
      : undefined;
    res.status(202).json(show && token ? { accepted: true, token } : { accepted: true });
  });

  app.post('/api/auth/verify/confirm', async (req, res) => {
    const result = await consumeToken(db, req.body?.token, 'verify');
    if (!result.ok) return res.status(400).json({ error: 'invalid_token', reason: result.reason });
    await db.prepare('UPDATE users SET is_verified = 1 WHERE id = ?').run(result.userId);
    res.json({ verified: true });
  });

  // --- password reset
  app.post('/api/auth/password/request', loginLimiter, async (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const user = emailOk(email) ? await q.userByEmail.get(email) : null;
    if (user) {
      const { token } = await issueToken(db, user.id, 'reset', 30);
      const link = `${APP_ORIGIN}/app/?reset=${token}`;
      mailer({
        to: user.email, kind: 'reset', token, link,
        subject: 'Atur ulang kata sandi Mawaddah',
        body: 'Buka tautan ini untuk mengatur sandi baru. Berlaku 30 menit dan hanya sekali pakai.',
      });
    }
    res.status(202).json({ accepted: true });
  });

  app.post('/api/auth/password/confirm', async (req, res) => {
    const { token, password } = req.body || {};
    if (typeof password !== 'string' || password.length < 10) return res.status(400).json({ error: 'weak_password' });
    const result = await consumeToken(db, token, 'reset');
    if (!result.ok) return res.status(400).json({ error: 'invalid_token', reason: result.reason });
    const { hash, salt } = hashPassword(password);
    await db.prepare('UPDATE users SET password_hash = ?, password_salt = ? WHERE id = ?').run(hash, salt, result.userId);
    await db.prepare('DELETE FROM sessions WHERE user_id = ?').run(result.userId);
    res.json({ reset: true });
  });

  // --- account deletion (password confirmation required)
  app.delete('/api/account', requireAuth, async (req, res) => {
    const { password } = req.body || {};
    const row = await q.userByEmail.get(String(req.user.email).toLowerCase());
    if (!row || typeof password !== 'string' || !verifyPassword(password, row.password_salt, row.password_hash)) {
      return res.status(403).json({ error: 'invalid_credentials' });
    }
    await db.prepare('DELETE FROM users WHERE id = ?').run(row.id);
    res.clearCookie('sid', { path: '/' });
    res.json({ deleted: true });
  });

  // --- operator review queue (shared operator token, no public access)
  function requireOperator(req, res, next) {
    if (req.get('x-mod-token') !== modToken) return res.status(401).json({ error: 'operator_token_required' });
    next();
  }

  app.get('/api/mod/reports', requireOperator, async (_req, res) => {
    const rows = await db.prepare(
      `SELECT r.id, r.reason, r.note, r.created_at, r.reporter_id, r.reported_id,
              u.name AS reported_name, u.email AS reported_email, u.is_banned,
              (SELECT CAST(COUNT(*) AS INTEGER) FROM reports r2 WHERE r2.reported_id = r.reported_id) AS total_for_user
         FROM reports r JOIN users u ON u.id = r.reported_id
        WHERE r.reviewed_at IS NULL ORDER BY r.created_at LIMIT 200`
    ).all();
    res.json({ reports: rows });
  });

  app.post('/api/mod/reports/:id/action', requireOperator, async (req, res) => {
    const action = req.body?.action;
    if (!['dismiss', 'ban'].includes(action)) return res.status(400).json({ error: 'invalid_action' });
    const report = await db.prepare('SELECT * FROM reports WHERE id = ?').get(req.params.id);
    if (!report) return res.status(404).json({ error: 'not_found' });
    await db.prepare('UPDATE reports SET reviewed_at = ?, review_action = ? WHERE id = ?').run(now(), action, req.params.id);
    if (action === 'ban') {
      await db.prepare('UPDATE users SET is_banned = 1 WHERE id = ?').run(report.reported_id);
      await db.prepare('DELETE FROM sessions WHERE user_id = ?').run(report.reported_id);
    }
    res.json({ report_id: report.id, action });
  });

  // --- photo messages (raw body, magic-byte checked, metadata stripped)
  app.post(
    '/api/conversations/:id/photos',
    requireAuth,
    memberOnly,
    requireVerified,
    express.raw({ type: ['image/png', 'image/jpeg', 'image/webp'], limit: MAX_BYTES }),
    async (req, res) => {
      const peer = await peerOf(req.params.id, req.user.id);
      if (peer && await q.isBlocked.get(req.user.id, peer, peer, req.user.id)) return res.status(403).json({ error: 'blocked' });
      const buf = Buffer.isBuffer(req.body) ? req.body : null;
      if (!buf || !buf.length) return res.status(400).json({ error: 'empty_file' });
      const mime = sniff(buf);
      if (!mime) return res.status(415).json({ error: 'unsupported_type' });
      const clean = sanitize(buf, mime);
      const stored = store(mediaDir, clean, mime, req.user.id);
      await q.insertMedia.run(stored.id, req.user.id, mime, stored.bytes, stored.sha256, now(), clean);
      const messageId = newId('msg');
      await q.insertMessage.run(messageId, req.params.id, req.user.id, '', now());
      await db.prepare('UPDATE messages SET kind = ?, media_id = ? WHERE id = ?').run('photo', stored.id, messageId);
      await notify(peer, 'photo', `${req.user.name} mengirim foto`, req.params.id);
      res.status(201).json({
        message: { id: messageId, sender_id: req.user.id, sender_name: req.user.name, body: '', kind: 'photo', media_id: stored.id, created_at: now() },
      });
    }
  );

  app.get('/api/media/:id', requireAuth, async (req, res) => {
    const media = await q.mediaById.get(req.params.id);
    if (!media) return res.status(404).json({ error: 'not_found' });
    if (!await q.mediaInConversation.get(req.user.id, media.id)) return res.status(404).json({ error: 'not_found' });
    const ext = media.mime === 'image/jpeg' ? 'jpg' : media.mime === 'image/png' ? 'png' : 'webp';
    try {
      // bytes live in the database, so a redeploy does not lose photos
      const row = await q.mediaData.get(media.id);
      const fromDb = row && row.data ? Buffer.from(row.data) : null;
      const bytes = fromDb || readFileSync(`${mediaDir}/${media.id}.${ext}`);
      res.setHeader('Content-Type', media.mime);
      res.setHeader('Cache-Control', 'private, max-age=300');
      res.send(bytes);
    } catch (e) {
      res.status(404).json({ error: 'not_found' });
    }
  });

  // --- notifications (local only; no push service)
  app.get('/api/notifications', requireAuth, async (req, res) => {
    res.json({ unread: (await q.unreadCount.get(req.user.id)).n, notifications: await q.listNotifications.all(req.user.id) });
  });

  app.post('/api/notifications/read', requireAuth, async (req, res) => {
    await q.markRead.run(now(), req.user.id);
    res.json({ unread: 0 });
  });

  if (process.env.APP_DIR) {
    app.use('/app', express.static(process.env.APP_DIR));
  }
  app.use((err, _req, res, next) => {
    if (err && (err.type === 'entity.too.large' || err.status === 413)) {
      return res.status(413).json({ error: 'file_too_large', max_bytes: MAX_BYTES });
    }
    next(err);
  });

  app.use(express.static(new URL('../public', import.meta.url).pathname));
  return app;
}
