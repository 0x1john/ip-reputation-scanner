'use strict';
// A storage read that fails must stop the job. If it looked like an empty store, the next save would wipe subscribers, IOCs and findings.
const { test } = require('node:test'), assert = require('node:assert/strict'), { Readable } = require('node:stream');
for (const k of Object.keys(process.env)) if (/BLOB|SECRET|TOKEN|SMTP|RESEND|BREVO|ANTHROPIC/i.test(k)) delete process.env[k];
const auth = require('../auth.js'), api = require('../api/intel.js');
auth.readToken = () => ({ email: 'analyst@example.org' });
const call = (url, body) => new Promise(done => api(Object.assign(Readable.from(body ? [JSON.stringify(body)] : []), { url, method: body ? 'POST' : 'GET', headers: {} }),
  { setHeader() {}, end(b) { this.writableEnded = true; done({ status: this.statusCode, body: JSON.parse(b) }); } }));
const store = get => { const s = { reads: 0, saved: [] }; auth.kvGet = async k => { s.reads++; return get(k, s.reads); }; auth.kvPut = async (k, v, etag) => { s.saved.push({ k, v, etag }); }; return s; };
const down = () => { throw new TypeError('fetch failed'); };
const finding = { op: 'upsert', finding: { asset: 'vpn.example.org', exposure: 'Login page open to the internet' } };

for (const [name, url, body] of [['alert job', '/api/intel/cron'], ['subscribe', '/api/intel/subscribe', { on: true }], ['asset list change', '/api/intel/asm', finding], ['asset list', '/api/intel/asm']])
  test(`${name}: storage down, nothing is saved`, async () => {
    const s = store(down), r = await call(url, body);
    assert.equal(r.status, 503); assert.match(r.body.error, /Nothing was changed/); assert.equal(s.reads, 3); assert.deepEqual(s.saved, []);
  });
test('one failed read is tried again and keeps what is stored', async () => {
  const old = { scan: {}, findings: [{ id: 'ASM-001', asset: 'a.example.org' }, { id: 'ASM-002', asset: 'b.example.org' }] };
  const s = store((k, n) => (n === 1 ? down() : { value: structuredClone(old), etag: 'e1' })), r = await call('/api/intel/asm', finding);
  assert.equal(r.status, 200); assert.deepEqual(s.saved[0].v.findings.map(f => f.id), ['ASM-001', 'ASM-002', 'ASM-003']); assert.equal(s.saved[0].etag, 'e1');
});
test('an empty store is fine the first time', async () => {
  const s = store(() => null), r = await call('/api/intel/subscribe', { on: true });
  assert.equal(r.status, 200); assert.deepEqual(s.saved[0].v.subscribers, ['analyst@example.org']);
});
