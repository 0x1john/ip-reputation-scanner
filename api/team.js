'use strict';
// Author: Johnson Patel — SOC Threat Scanner / Company Threat Intel. © 2026 Johnson Patel.
// Vercel function: team sign-in (email OTP) + encrypted key vault.
// Routes /api/auth/* and /api/vault* are rewritten here (see vercel.json).
const auth = require('../auth');

module.exports = async (req, res) => {
  const u = new URL(req.url, 'https://local');
  const p = u.searchParams.get('__p');
  if (p) u.pathname = p;
  res.setHeader('Cache-Control', 'no-store');
  // Bearer-token auth (no cookies) → open CORS is safe and lets other hosts of the static page use it
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type,Authorization');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  const send = (code, body) => {
    res.statusCode = code;
    res.setHeader('Content-Type', 'application/json');
    res.end(typeof body === 'string' ? body : JSON.stringify(body));
  };
  if (req.method === 'OPTIONS') { res.statusCode = 204; return res.end(); }
  try {
    if (!(await auth.handle(req, u, send))) send(404, { error: 'Not found' });
  } catch (e) {
    console.error('[team]', e);
    if (!res.writableEnded) send(500, { error: 'Server error' });
  }
};
