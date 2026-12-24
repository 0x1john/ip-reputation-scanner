'use strict';
/*
 * Team sign-in (email OTP) + encrypted API-key vault.
 *
 * Only addresses @ALLOWED_EMAIL_DOMAIN or listed in ALLOWED_EMAILS can sign in (both set on the server only).
 * Key sets are AES-256-GCM encrypted before they are written to storage
 * (a PRIVATE Vercel Blob store), so storage only ever holds ciphertext.
 * One-time codes are stored hashed (HMAC) in the same private store, so the
 * flow works on serverless (Vercel functions) as well as on a single server.
 *
 * Env:
 *   APP_SECRET              >= 32 random chars (signs sessions + encrypts the vault)
 *   BLOB_READ_WRITE_TOKEN   private Vercel Blob store (auto-set when the store is linked)
 *   Email — any ONE of:
 *     SMTP_USER + SMTP_PASS (+ SMTP_HOST, default smtp.gmail.com; SMTP_PORT, default 465)
 *     BREVO_API_KEY + OTP_FROM_EMAIL
 *     RESEND_API_KEY + OTP_FROM_EMAIL
 *   Optional: OTP_FROM_EMAIL, OTP_FROM_NAME, ALLOWED_EMAIL_DOMAIN, TEAM_ADMINS
 */
const crypto = require('crypto');

let blobSdk = null;
try { blobSdk = require('@vercel/blob'); } catch { /* not installed (e.g. Render) → sign-in disabled there */ }

// strip whitespace / CR / BOM that can sneak in when env values are piped in from a shell
const envClean = name => (process.env[name] || '').replace(/[\s﻿]+/g, '');
const DOMAIN      = envClean('ALLOWED_EMAIL_DOMAIN').toLowerCase().replace(/^@/, '');   // never sent to the browser
const APP_SECRET  = process.env.APP_SECRET || '';
const BLOB_TOKEN  = process.env.BLOB_READ_WRITE_TOKEN || '';
const SMTP_USER   = envClean('SMTP_USER');
const SMTP_PASS   = envClean('SMTP_PASS');
const SMTP_HOST   = envClean('SMTP_HOST') || 'smtp.gmail.com';
const SMTP_PORT   = parseInt(envClean('SMTP_PORT') || '465', 10);
const BREVO_KEY   = envClean('BREVO_API_KEY');
const RESEND_KEY  = envClean('RESEND_API_KEY');
const FROM_EMAIL  = envClean('OTP_FROM_EMAIL') || SMTP_USER;
const FROM_NAME   = process.env.OTP_FROM_NAME || 'SOC Threat Scanner';
// Extra individual addresses allowed besides @DOMAIN (e.g. the owner's account)
const ALLOWED_EMAILS = envClean('ALLOWED_EMAILS').toLowerCase().split(',').filter(Boolean);
const TEAM_ADMINS = (process.env.TEAM_ADMINS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);

const MAILER = SMTP_USER && SMTP_PASS ? 'smtp' : BREVO_KEY && FROM_EMAIL ? 'brevo' : RESEND_KEY && FROM_EMAIL ? 'resend' : null;
const OTP_TTL_MS     = 10 * 60 * 1000;
const OTP_RESEND_MS  = 60 * 1000;
const OTP_MAX_TRIES  = 5;
const OTP_DAILY_CAP  = parseInt(process.env.OTP_DAILY_CAP || '100', 10);   // all addresses together: stops anyone using sign-in to flood mailboxes
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

// Shape of a key set: service → max number of keys
const KEY_SHAPE = { vt: 4, abuse: 4, mb: 1, otx: 1, malshare: 1, ha: 1, md: 1, kt: 1 };

const missing = [
  APP_SECRET.length >= 32 ? null : 'APP_SECRET (>=32 chars)',
  blobSdk && BLOB_TOKEN ? null : 'BLOB_READ_WRITE_TOKEN (private Vercel Blob store)',
  MAILER ? null : 'email sender (SMTP_USER+SMTP_PASS, or BREVO_API_KEY/RESEND_API_KEY + OTP_FROM_EMAIL)',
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
  if (!m || m[1].startsWith('.') || m[1].includes('..')) return false;
  return (!!DOMAIN && m[2] === DOMAIN) || ALLOWED_EMAILS.includes(e);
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

// ── private Vercel Blob storage (strongly consistent reads: useCache:false) ──
const sha = v => crypto.createHash('sha256').update(v).digest('hex');
const vaultPath = id => id === 'team' ? 'vault/team.json' : `vault/user-${sha(id)}.json`;
const otpPath = email => `otp/${sha('otp:' + email)}.json`;
async function kvGet(pathname) {
  const r = await blobSdk.get(pathname, { access: 'private', useCache: false, token: BLOB_TOKEN });
  if (!r || !r.stream) return null;
  const text = await new Response(r.stream).text();
  // a compressed answer has a weak tag (W/"…"), and a save is refused unless it names the strong one
  return { value: JSON.parse(text), etag: String((r.blob && r.blob.etag) || '').replace(/^W\//, '') };
}
async function kvPut(pathname, value, ifMatch) {
  return blobSdk.put(pathname, JSON.stringify(value), {
    access: 'private', addRandomSuffix: false, allowOverwrite: true, contentType: 'application/json',
    cacheControlMaxAge: 60, token: BLOB_TOKEN, ...(ifMatch ? { ifMatch } : {}),
  });
}
async function kvDel(pathname) { try { await blobSdk.del(pathname, { token: BLOB_TOKEN }); } catch {} }

async function vaultGet(id) {
  const rec = await kvGet(vaultPath(id)).catch(e => { if (e && /not.?found/i.test(e.name + e.message)) return null; throw e; });
  if (!rec) return { keys: emptyKeys(), updatedBy: null, updatedAt: null };
  let keys = emptyKeys();
  try { keys = cleanKeys(decrypt(rec.value.data, id)); } catch { /* wrong secret / tampered → treat as empty */ }
  return { keys, updatedBy: rec.value.updatedBy || null, updatedAt: rec.value.updatedAt || null };
}
async function vaultPut(id, keys, by) {
  await kvPut(vaultPath(id), { data: encrypt(keys, id), updatedBy: by, updatedAt: new Date().toISOString() });
}

// ── email (SMTP / Brevo / Resend) ──
async function sendOtpEmail(to, code) {
  const html = `<div style="font-family:Segoe UI,Arial,sans-serif;max-width:420px;margin:auto;padding:24px;border:1px solid #e5e7eb;border-radius:12px">
    <h2 style="margin:0 0 8px;color:#111827">Your sign-in code</h2>
    <p style="color:#4b5563;margin:0 0 18px">Use this code to sign in to the SOC Threat Scanner. It expires in 10 minutes.</p>
    <div style="font-size:32px;font-weight:800;letter-spacing:8px;color:#1d4ed8;background:#eff6ff;border-radius:10px;padding:14px;text-align:center">${code}</div>
    <p style="color:#9ca3af;font-size:12px;margin:18px 0 0">If you didn't request this, you can ignore this email.</p></div>`;
  const subject = `${code} is your SOC Threat Scanner sign-in code`;
  const text = `Your SOC Threat Scanner sign-in code is ${code}. It expires in 10 minutes.`;
  return sendMail(to, subject, text, html);
}
// attachments: [{ filename, content: Buffer, contentType?, cid? }] (cid → inline image referenced as cid:… in the HTML)
async function sendMail(to, subject, text, html, attachments = []) {
  if (MAILER === 'smtp') {
    const nodemailer = require('nodemailer');
    const t = nodemailer.createTransport({ host: SMTP_HOST, port: SMTP_PORT, secure: SMTP_PORT === 465, auth: { user: SMTP_USER, pass: SMTP_PASS } });
    try { await t.sendMail({ from: `"${FROM_NAME}" <${FROM_EMAIL}>`, to, subject, text, html, attachments }); }
    catch (e) { throw new Error(`Mail SMTP: ${e.message}`); }
    return;
  }
  const isBrevo = MAILER === 'brevo';
  const r = await fetch(isBrevo ? 'https://api.brevo.com/v3/smtp/email' : 'https://api.resend.com/emails', {
    method: 'POST',
    headers: isBrevo ? { 'api-key': BREVO_KEY, 'Content-Type': 'application/json', Accept: 'application/json' }
                     : { Authorization: `Bearer ${RESEND_KEY}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(isBrevo
      ? { sender: { name: FROM_NAME, email: FROM_EMAIL }, to: String(to).split(',').map(email => ({ email: email.trim() })), subject, htmlContent: html, textContent: text,
          ...(attachments.length ? { attachment: attachments.filter(a => !a.cid).map(a => ({ name: a.filename, content: Buffer.from(a.content).toString('base64') })) } : {}) }
      : { from: `${FROM_NAME} <${FROM_EMAIL}>`, to: String(to).split(',').map(x => x.trim()), subject, html, text,
          ...(attachments.length ? { attachments: attachments.map(a => ({ filename: a.filename, content: Buffer.from(a.content).toString('base64'), ...(a.cid ? { content_id: a.cid } : {}) })) } : {}) }),
  });
  if (!r.ok) throw new Error(`Mail ${MAILER} ${r.status}: ${(await r.text()).slice(0, 200)}`);
}

// ── in-memory OTP + rate limits ──
const ipHits = new Map();    // ip → [timestamps]
function ipLimited(ip, max = 15, windowMs = 60 * 60 * 1000) {
  const now = Date.now();
  const arr = (ipHits.get(ip) || []).filter(t => now - t < windowMs);
  arr.push(now); ipHits.set(ip, arr);
  return arr.length > max;
}
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of ipHits) if (!v.some(t => now - t < 3600000)) ipHits.delete(k);
}, 5 * 60 * 1000).unref();

function readJson(req, limit = 16 * 1024) {
  if (req.body !== undefined && req.body !== null) {   // Vercel functions pre-parse the body
    if (typeof req.body === 'object' && !Buffer.isBuffer(req.body)) return Promise.resolve(req.body);
    try { return Promise.resolve(JSON.parse(String(req.body) || '{}')); } catch { return Promise.reject(new Error('Invalid JSON')); }
  }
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
    send(200, { enabled });
    return true;
  }
  if (!enabled) { send(503, { error: 'Sign-in is not available right now' }); return true; }

  try {
    // ── request OTP ──
    if (p === '/api/auth/request-otp' && req.method === 'POST') {
      const { email: raw } = await readJson(req);
      const email = normEmail(raw);
      if (!emailAllowed(email)) { send(403, { error: 'This email address cannot sign in' }); return true; }
      if (ipLimited(clientIp(req))) { send(429, { error: 'Too many requests — try again later' }); return true; }
      const prevRec = await kvGet(otpPath(email)).catch(() => null);
      const prev = prevRec && prevRec.value;
      const now = Date.now();
      if (prev && now - prev.sentAt < OTP_RESEND_MS) {
        send(429, { error: `Please wait ${Math.ceil((OTP_RESEND_MS - (now - prev.sentAt)) / 1000)}s before requesting another code` });
        return true;
      }
      const winStart = prev && now - (prev.winStart || 0) < 3600000 ? prev.winStart : now;
      const sends = (prev && winStart === prev.winStart ? prev.sends || 0 : 0) + 1;
      if (sends > 6) { send(429, { error: 'Too many codes requested for this address — try again in an hour' }); return true; }
      const day = new Date().toISOString().slice(0, 10);
      const gRec = await kvGet('otp/_daily.json').catch(() => null);
      const g = gRec && gRec.value && gRec.value.day === day ? gRec.value : { day, n: 0 };
      if (g.n >= OTP_DAILY_CAP) { send(429, { error: 'Sign-in codes are temporarily unavailable — try again tomorrow' }); return true; }
      await kvPut('otp/_daily.json', { day, n: g.n + 1 }).catch(() => {});
      const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
      await kvPut(otpPath(email), { hash: hmac(`otp:${email}:${code}`).toString('hex'), exp: now + OTP_TTL_MS, tries: 0, sentAt: now, winStart, sends });
      try { await sendOtpEmail(email, code); }
      catch (e) {   // don't burn the cooldown / hourly quota on a failed send
        if (prevRec) await kvPut(otpPath(email), prev).catch(() => {}); else await kvDel(otpPath(email));
        throw e;
      }
      send(200, { ok: true, expiresIn: OTP_TTL_MS / 1000 });
      return true;
    }

    // ── verify OTP ──
    if (p === '/api/auth/verify' && req.method === 'POST') {
      const body = await readJson(req);
      const email = normEmail(body.email);
      const code = String(body.code || '').replace(/\D/g, '');
      if (ipLimited(clientIp(req), 40)) { send(429, { error: 'Too many attempts — try again later' }); return true; }
      const got = await kvGet(otpPath(email)).catch(() => null);
      const rec = got && got.value;
      if (!rec || !rec.hash || rec.exp < Date.now()) { send(400, { error: 'Code expired — request a new one' }); return true; }
      if (rec.tries >= OTP_MAX_TRIES) { await kvPut(otpPath(email), { ...rec, hash: null }); send(400, { error: 'Too many wrong codes — request a new one' }); return true; }
      // count the attempt atomically BEFORE checking, so parallel guesses can't bypass the limit
      try { await kvPut(otpPath(email), { ...rec, tries: rec.tries + 1 }, got.etag); }
      catch { send(409, { error: 'Please try again' }); return true; }
      if (code.length !== 6 || !safeEq(hmac(`otp:${email}:${code}`), Buffer.from(rec.hash, 'hex'))) {
        const left = OTP_MAX_TRIES - rec.tries - 1;
        send(400, { error: left > 0 ? `Incorrect code (${left} attempt${left > 1 ? 's' : ''} left)` : 'Too many wrong codes — request a new one' });
        return true;
      }
      await kvPut(otpPath(email), { ...rec, hash: null, tries: rec.tries + 1 });   // one-time use (keeps resend cooldown info)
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
    const userMsg = /^Mail/.test(e.message) ? 'Could not send the code email — check the email configuration'
      : /blob/i.test(e.name + e.message) ? 'Key vault storage error'
      : e.message === 'Invalid JSON' || e.message === 'Body too large' ? e.message : 'Server error';
    send(500, { error: userMsg });
    return true;
  }
}

module.exports = { handle, enabled, missing, DOMAIN, MAILER, sendMail, readToken, kvGet, kvPut, emailAllowed, normEmail, ipLimited, clientIp };
