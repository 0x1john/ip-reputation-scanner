'use strict';
/*
 * Team sign-in (email OTP) + encrypted API-key vault.
 *
 * Only addresses @ALLOWED_EMAIL_DOMAIN (default cybersecon.com) can sign in.
 * Keys are AES-256-GCM encrypted before they are written to Supabase, so the
 * database only ever holds ciphertext.
 *
 * Required env (Render):
 *   APP_SECRET            >= 32 random chars (signs sessions + encrypts the vault)
 *   SUPABASE_URL          https://<project>.supabase.co
 *   SUPABASE_SERVICE_KEY  service_role key (server only, never sent to browsers)
 *   BREVO_API_KEY         Brevo transactional email API key
 *   OTP_FROM_EMAIL        verified Brevo sender address
 * Optional:
 *   OTP_FROM_NAME         default "SOC Threat Scanner"
 *   ALLOWED_EMAIL_DOMAIN  default cybersecon.com
 *   TEAM_ADMINS           comma list of emails allowed to edit TEAM keys
 *                         (empty = every verified user can edit them)
 */
const crypto = require('crypto');

const DOMAIN      = (process.env.ALLOWED_EMAIL_DOMAIN || 'cybersecon.com').toLowerCase().replace(/^@/, '');
const APP_SECRET  = process.env.APP_SECRET || '';
const SB_URL      = (process.env.SUPABASE_URL || '').replace(/\/$/, '');
const SB_KEY      = process.env.SUPABASE_SERVICE_KEY || '';
const BREVO_KEY   = process.env.BREVO_API_KEY || '';
const FROM_EMAIL  = process.env.OTP_FROM_EMAIL || '';
const FROM_NAME   = process.env.OTP_FROM_NAME || 'SOC Threat Scanner';
const TEAM_ADMINS = (process.env.TEAM_ADMINS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);

const OTP_TTL_MS     = 10 * 60 * 1000;
const OTP_RESEND_MS  = 60 * 1000;
const OTP_MAX_TRIES  = 5;
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const TABLE          = 'key_vault';

// Shape of a key set: service → max number of keys
const KEY_SHAPE = { vt: 4, abuse: 4, mb: 1, otx: 1, malshare: 1, ha: 1 };

const missing = [
  APP_SECRET.length >= 32 ? null : 'APP_SECRET (>=32 chars)',
  SB_URL ? null : 'SUPABASE_URL',
  SB_KEY ? null : 'SUPABASE_SERVICE_KEY',
  BREVO_KEY ? null : 'BREVO_API_KEY',
  FROM_EMAIL ? null : 'OTP_FROM_EMAIL',
].filter(Boolean);
const enabled = missing.length === 0;

const SIG_KEY = crypto.createHash('sha256').update('sig:' + APP_SECRET).digest();
const ENC_KEY = crypto.createHash('sha256').update('enc:' + APP_SECRET).digest();

// ── helpers ──
const b64u = b => Buffer.from(b).toString('base64url');
const hmac = s => crypto.createHmac('sha256', SIG_KEY).update(s).digest();
function safeEq(a, b) { return a.length === b.length && crypto.timingSafeEqual(a, b); }

function normEmail(e) { return String(e || '').trim().toLowerCase(); }
function emailAllowed(e) {
  if (e.length > 254) return false;
  const m = /^([a-z0-9._%+-]+)@([a-z0-9.-]+)$/.exec(e);
  return !!m && m[2] === DOMAIN && !m[1].startsWith('.') && !m[1].includes('..');
}
function clientIp(req) {
  return String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
}

function issueToken(email) {
  const payload = b64u(JSON.stringify({ e: email, x: Date.now() + SESSION_TTL_MS }));
  return `${payload}.${b64u(hmac(payload))}`;
}
function readToken(req) {
  const h = req.headers['authorization'] || '';
  const t = h.startsWith('Bearer ') ? h.slice(7).trim() : '';
  const [payload, sig] = t.split('.');
  if (!payload || !sig) return null;
  let given; try { given = Buffer.from(sig, 'base64url'); } catch { return null; }
  if (!safeEq(given, hmac(payload))) return null;
  try {
    const p = JSON.parse(Buffer.from(payload, 'base64url').toString());
    if (!p.e || !p.x || p.x < Date.now() || !emailAllowed(p.e)) return null;
    return { email: p.e, exp: p.x };
  } catch { return null; }
}
const canEditTeam = email => TEAM_ADMINS.length === 0 || TEAM_ADMINS.includes(email);

function encrypt(obj, aad) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', ENC_KEY, iv);
  c.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([c.update(JSON.stringify(obj), 'utf8'), c.final()]);
  return 'v1:' + Buffer.concat([iv, c.getAuthTag(), ct]).toString('base64');
}
function decrypt(str, aad) {
  if (!str || !str.startsWith('v1:')) return null;
  const raw = Buffer.from(str.slice(3), 'base64');
  const d = crypto.createDecipheriv('aes-256-gcm', ENC_KEY, raw.subarray(0, 12));
  d.setAAD(Buffer.from(aad));
  d.setAuthTag(raw.subarray(12, 28));
  return JSON.parse(Buffer.concat([d.update(raw.subarray(28)), d.final()]).toString('utf8'));
}

function cleanKeys(input) {
  const out = {};
  for (const [svc, n] of Object.entries(KEY_SHAPE)) {
    const arr = Array.isArray(input && input[svc]) ? input[svc] : [];
    out[svc] = Array.from({ length: n }, (_, i) =>
      typeof arr[i] === 'string' ? arr[i].replace(/[^\x21-\x7e]/g, '').slice(0, 256) : '');
  }
  return out;
}
const emptyKeys = () => cleanKeys({});

// ── Supabase (PostgREST) ──
async function sb(pathAndQuery, opts = {}) {
  const r = await fetch(`${SB_URL}/rest/v1/${pathAndQuery}`, {
    ...opts,
    headers: { apikey: SB_KEY, Authorization: `Bearer ${SB_KEY}`, 'Content-Type': 'application/json', ...(opts.headers || {}) },
  });
  const text = await r.text();
  if (!r.ok) throw new Error(`Supabase ${r.status}: ${text.slice(0, 200)}`);
  return text ? JSON.parse(text) : null;
}
async function vaultGet(id) {
  const rows = await sb(`${TABLE}?id=eq.${encodeURIComponent(id)}&select=data,updated_by,updated_at`);
  if (!rows || !rows.length) return { keys: emptyKeys(), updatedBy: null, updatedAt: null };
  let keys = emptyKeys();
  try { keys = cleanKeys(decrypt(rows[0].data, id)); } catch { /* wrong secret / tampered → treat as empty */ }
  return { keys, updatedBy: rows[0].updated_by, updatedAt: rows[0].updated_at };
}
async function vaultPut(id, keys, by) {
  await sb(`${TABLE}?on_conflict=id`, {
    method: 'POST',
    headers: { Prefer: 'resolution=merge-duplicates,return=minimal' },
    body: JSON.stringify([{ id, data: encrypt(keys, id), updated_by: by, updated_at: new Date().toISOString() }]),
  });
}

// ── Brevo ──
async function sendOtpEmail(to, code) {
  const html = `<div style="font-family:Segoe UI,Arial,sans-serif;max-width:420px;margin:auto;padding:24px;border:1px solid #e5e7eb;border-radius:12px">
    <h2 style="margin:0 0 8px;color:#111827">Your sign-in code</h2>
    <p style="color:#4b5563;margin:0 0 18px">Use this code to sign in to the SOC Threat Scanner. It expires in 10 minutes.</p>
    <div style="font-size:32px;font-weight:800;letter-spacing:8px;color:#1d4ed8;background:#eff6ff;border-radius:10px;padding:14px;text-align:center">${code}</div>
    <p style="color:#9ca3af;font-size:12px;margin:18px 0 0">If you didn't request this, you can ignore this email.</p></div>`;
  const r = await fetch('https://api.brevo.com/v3/smtp/email', {
    method: 'POST',
    headers: { 'api-key': BREVO_KEY, 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({
      sender: { name: FROM_NAME, email: FROM_EMAIL },
      to: [{ email: to }],
      subject: `${code} is your SOC Threat Scanner sign-in code`,
      htmlContent: html,
      textContent: `Your SOC Threat Scanner sign-in code is ${code}. It expires in 10 minutes.`,
    }),
  });
  if (!r.ok) throw new Error(`Brevo ${r.status}: ${(await r.text()).slice(0, 200)}`);
}

// ── in-memory OTP + rate limits ──
const otps = new Map();      // email → { hash, exp, tries, sentAt }
const ipHits = new Map();    // ip → [timestamps]
function ipLimited(ip, max = 15, windowMs = 60 * 60 * 1000) {
  const now = Date.now();
  const arr = (ipHits.get(ip) || []).filter(t => now - t < windowMs);
  arr.push(now); ipHits.set(ip, arr);
  return arr.length > max;
}
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of otps) if (v.exp < now) otps.delete(k);
  for (const [k, v] of ipHits) if (!v.some(t => now - t < 3600000)) ipHits.delete(k);
}, 5 * 60 * 1000).unref();

function readJson(req, limit = 16 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0; const buf = [];
    req.on('data', c => { size += c.length; if (size > limit) { reject(new Error('Body too large')); req.destroy(); } else buf.push(c); });
    req.on('end', () => { try { resolve(buf.length ? JSON.parse(Buffer.concat(buf).toString()) : {}); } catch { reject(new Error('Invalid JSON')); } });
    req.on('error', reject);
  });
}

/** Returns true if the request was an auth/vault route (and has been answered). */
async function handle(req, u, send) {
  const p = u.pathname;
  if (!p.startsWith('/api/auth/') && !p.startsWith('/api/vault')) return false;

  if (p === '/api/auth/config') {
    send(200, { enabled, domain: DOMAIN, ...(enabled ? {} : { missing }) });
    return true;
  }
  if (!enabled) { send(503, { error: `Team sign-in is not configured on the server (missing: ${missing.join(', ')})` }); return true; }

  try {
    // ── request OTP ──
    if (p === '/api/auth/request-otp' && req.method === 'POST') {
      const { email: raw } = await readJson(req);
      const email = normEmail(raw);
      if (!emailAllowed(email)) { send(403, { error: `Only @${DOMAIN} addresses can sign in` }); return true; }
      if (ipLimited(clientIp(req))) { send(429, { error: 'Too many requests — try again later' }); return true; }
      const prev = otps.get(email);
      if (prev && Date.now() - prev.sentAt < OTP_RESEND_MS) {
        send(429, { error: `Please wait ${Math.ceil((OTP_RESEND_MS - (Date.now() - prev.sentAt)) / 1000)}s before requesting another code` });
        return true;
      }
      const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
      await sendOtpEmail(email, code);
      otps.set(email, { hash: hmac(`otp:${email}:${code}`), exp: Date.now() + OTP_TTL_MS, tries: 0, sentAt: Date.now() });
      send(200, { ok: true, expiresIn: OTP_TTL_MS / 1000 });
      return true;
    }

    // ── verify OTP ──
    if (p === '/api/auth/verify' && req.method === 'POST') {
      const body = await readJson(req);
      const email = normEmail(body.email);
      const code = String(body.code || '').replace(/\D/g, '');
      if (ipLimited(clientIp(req), 40)) { send(429, { error: 'Too many attempts — try again later' }); return true; }
      const rec = otps.get(email);
      if (!rec || rec.exp < Date.now()) { otps.delete(email); send(400, { error: 'Code expired — request a new one' }); return true; }
      if (code.length !== 6 || !safeEq(hmac(`otp:${email}:${code}`), rec.hash)) {
        rec.tries++;
        if (rec.tries >= OTP_MAX_TRIES) { otps.delete(email); send(400, { error: 'Too many wrong codes — request a new one' }); }
        else send(400, { error: `Incorrect code (${OTP_MAX_TRIES - rec.tries} attempts left)` });
        return true;
      }
      otps.delete(email);
      send(200, { token: issueToken(email), email, expiresAt: Date.now() + SESSION_TTL_MS, canEditTeam: canEditTeam(email) });
      return true;
    }

    // ── everything below needs a session ──
    const sess = readToken(req);
    if (!sess) { send(401, { error: 'Not signed in or session expired' }); return true; }

    if (p === '/api/auth/me') { send(200, { email: sess.email, expiresAt: sess.exp, canEditTeam: canEditTeam(sess.email) }); return true; }

    if (p === '/api/vault' && req.method === 'GET') {
      const [personal, team] = await Promise.all([vaultGet(`user:${sess.email}`), vaultGet('team')]);
      send(200, { email: sess.email, canEditTeam: canEditTeam(sess.email), personal, team });
      return true;
    }

    const m = /^\/api\/vault\/(personal|team)$/.exec(p);
    if (m && (req.method === 'PUT' || req.method === 'POST')) {
      if (m[1] === 'team' && !canEditTeam(sess.email)) { send(403, { error: 'Only team admins can change team keys' }); return true; }
      const body = await readJson(req);
      const keys = cleanKeys(body.keys);
      await vaultPut(m[1] === 'team' ? 'team' : `user:${sess.email}`, keys, sess.email);
      send(200, { ok: true, updatedAt: new Date().toISOString() });
      return true;
    }

    send(404, { error: 'Not found' });
    return true;
  } catch (e) {
    console.error('[auth]', e.message);
    const userMsg = /^Brevo/.test(e.message) ? 'Could not send the code email — check the Brevo configuration'
      : /^Supabase/.test(e.message) ? 'Key vault storage error'
      : e.message === 'Invalid JSON' || e.message === 'Body too large' ? e.message : 'Server error';
    send(500, { error: userMsg });
    return true;
  }
}

module.exports = { handle, enabled, missing, DOMAIN };
