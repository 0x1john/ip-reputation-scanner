'use strict';
// The alert job, subscriptions and the asset list on a store that behaves like Vercel Blob: a file over 1 KB is read compressed and gets a weak tag,
// and a save with a tag is refused unless it is the strong tag of the version that is stored now.
const { test } = require('node:test'), assert = require('node:assert/strict'), { Readable } = require('node:stream'), path = require('node:path');
for (const k of Object.keys(process.env)) if (/BLOB|SECRET|TOKEN|SMTP|RESEND|BREVO|ANTHROPIC/i.test(k)) delete process.env[k];
const files = new Map(); let version = 0, broken = false;
const write = (p, body) => files.set(p, { body, etag: `"${++version}"` });
const id = require.resolve('@vercel/blob', { paths: [path.join(__dirname, '..')] });
require.cache[id] = { id, filename: id, loaded: true, exports: {
  get: async p => { const f = files.get(p); return f ? { stream: new Response(f.body).body, blob: { etag: f.body.length > 1024 ? 'W/' + f.etag : f.etag } } : null; },
  put: async (p, body, o = {}) => {
    if (broken) throw new Error('fetch failed');
    if (o.ifMatch && o.ifMatch !== (files.get(p) || {}).etag) throw new Error('Vercel Blob: Precondition failed: ETag mismatch.');
    write(p, body);
  },
  del: async p => { files.delete(p); },
} };
const auth = require('../auth.js'), intel = require('../intel.js'), advisory = require('../advisory.js'), api = require('../api/intel.js');
const mails = []; auth.MAILER = 'test'; auth.sendMail = async (to, subject) => { mails.push(`${to} ${subject}`); }; auth.readToken = () => ({ email: 'analyst@example.org' });
const call = (url, body) => new Promise(done => api(Object.assign(Readable.from(body ? [JSON.stringify(body)] : []), { url, method: body ? 'POST' : 'GET', headers: {} }),
  { setHeader() {}, end(b) { this.writableEnded = true; done({ status: this.statusCode, body: JSON.parse(b) }); } }));
const STATE = 'intel/state.json', state = () => JSON.parse(files.get(STATE).body), real = Date.now; let clock = real(); Date.now = () => clock;
const seen = Object.fromEntries(Array.from({ length: 80 }, (_, i) => [`CVE-2026-${1000 + i}`, clock])); // makes the file larger than 1 KB
let cves = [], during = async () => {};
intel.build = async () => ({ ms: 1, items: [], cves: cves.map(cve => ({ cve, priority: 'P1' })), attacks: [], actors: [], sources: [] });
advisory.build = async () => { await during(); return { items: [] }; };
const hour = async () => { clock += 36e5; mails.length = 0; return call('/api/intel/cron'); };

test('an alert is saved and sent once', async () => {
  write(STATE, JSON.stringify({ subscribers: ['soc@example.org'], cves: seen, items: {}, read: {}, watch: {}, adv: {}, lastRun: clock - 864e5, armed: true, advArmed: true }));
  cves = ['CVE-2026-9999']; const r = await hour();
  assert.deepEqual([r.status, r.body.skipped, r.body.mailed], [200, undefined, 1]); assert.equal(mails.length, 1); assert.ok(state().cves['CVE-2026-9999']); assert.deepEqual(state().subscribers, ['soc@example.org']);
  await hour(); assert.equal(mails.length, 0);
});
test('alerts can be switched on and off, and findings can be added', async () => {
  assert.equal((await call('/api/intel/subscribe', { on: true })).status, 200); assert.deepEqual(state().subscribers, ['soc@example.org', 'analyst@example.org']);
  assert.equal((await call('/api/intel/subscribe', { on: false })).status, 200); assert.deepEqual(state().subscribers, ['soc@example.org']);
  for (let i = 1; i <= 12; i++) assert.equal((await call('/api/intel/asm', { op: 'upsert', finding: { asset: `host${i}.example.org`, exposure: 'Login page open to the internet' } })).status, 200, `finding ${i}`);
  assert.equal(JSON.parse(files.get('intel/asm.json').body).findings.length, 12);
});
test('two runs at the same time send one mail', async () => {
  cves = ['CVE-2026-9999', 'CVE-2026-8888'];
  during = async () => { const s = state(); s.cves['CVE-2026-8888'] = clock; s.lastRun = clock; write(STATE, JSON.stringify(s)); }; // the other run is faster
  const r = await hour(); during = async () => {};
  assert.equal(r.body.skipped, 'another run saved first'); assert.equal(mails.length, 0);
});
test('a save that fails is reported, not hidden, and the alert is sent next time', async () => {
  cves.push('CVE-2026-7777'); broken = true; const r = await hour(); broken = false;
  assert.equal(r.status, 500); assert.equal(mails.length, 0);
  assert.deepEqual((await hour()).body.newCves, ['CVE-2026-7777']); assert.equal(mails.length, 1);
});
