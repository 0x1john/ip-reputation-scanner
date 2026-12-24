'use strict';
// Two rules for the store. A read that fails must stop the job: if it looked like an empty store, the next save would wipe the real one.
// And saves are rare: the free plan allows 2,000 in 30 days, then locks the store (and team sign-in with it) for 30 days.
const { test } = require('node:test'), assert = require('node:assert/strict'), { Readable } = require('node:stream');
for (const k of Object.keys(process.env)) if (/BLOB|SECRET|TOKEN|SMTP|RESEND|BREVO|ANTHROPIC/i.test(k)) delete process.env[k];
process.env.WATCHER_PUSH_SECRET = 'only-for-this-test';
const auth = require('../auth.js'), intel = require('../intel.js'), advisory = require('../advisory.js'), api = require('../api/intel.js');
auth.readToken = () => ({ email: 'analyst@example.org' });
const call = (url, body, headers = {}) => new Promise(done => api(Object.assign(Readable.from(body ? [JSON.stringify(body)] : []), { url, method: body ? 'POST' : 'GET', headers }),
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

/** A store in memory and a clock that the test moves. */
async function withClock(run) {
  const kv = new Map(), saves = [], real = Date.now; let t = real(); Date.now = () => t;
  auth.kvGet = async k => (kv.has(k) ? { value: structuredClone(kv.get(k)), etag: 'e' } : null);
  auth.kvPut = async (k, v) => { saves.push(k); kv.set(k, structuredClone(v)); };
  try { await run({ kv, saves, wait: ms => { t += ms; } }); } finally { Date.now = real; }
}
test('hourly checks: news is saved at once, a day without news almost never', () => withClock(async ({ kv, saves, wait }) => {
  const cves = [{ cve: 'CVE-2026-1111', priority: 'P1' }];
  intel.build = async () => ({ ms: 1, items: [], cves: structuredClone(cves), attacks: [], actors: [], sources: [] }); advisory.build = async () => ({ items: [] });
  const check = async () => { wait(36e5); const r = await call('/api/intel/cron'); assert.equal(r.status, 200); return r.body; };
  await check(); saves.length = 0; // the first run records what is already known
  for (let h = 0; h < 24; h++) await check();
  assert.ok(saves.length <= 6, `${saves.length} saves: ${saves.join(', ')}`);
  saves.length = 0; cves.push({ cve: 'CVE-2026-2222', priority: 'P1' });
  assert.deepEqual((await check()).newCves, ['CVE-2026-2222']); assert.ok(saves.includes('intel/state.json')); assert.ok(kv.get('intel/state.json').cves['CVE-2026-2222']);
  assert.equal(((await check()).newCves || []).length, 0, 'and is not reported again');
  wait(60e3); assert.match((await call('/api/intel/cron')).body.skipped, /less than 4 min/);
}));
test('the Kali VM sends every 5 minutes, the site saves every 3 hours or for a new critical summary', () => withClock(async ({ saves, wait }) => {
  wait(864e5); // past anything the tests above left in memory
  const summaries = [{ id: 1, summary_text: 'Old news. Alert Score: 9/10 (Critical)' }];
  const push = async () => { wait(5 * 60e3); return (await call('/api/intel/watcher', { words: [{ name: 'Ivanti', mentions_24h: 3 }], summaries }, { authorization: 'Bearer only-for-this-test' })).body.saved; };
  assert.equal(await push(), true); saves.length = 0;
  for (let i = 0; i < 288; i++) await push();
  assert.ok(saves.length >= 7 && saves.length <= 8, `${saves.length} saves in a day`);
  assert.equal(await push(), false); summaries.unshift({ id: 2, summary_text: 'New attack. Alert Score: 10/10 (Critical)' });
  assert.equal(await push(), true); assert.equal(await push(), false);
}));
test('page visits never save, and a mail address never shows in the answer of the public job', () => withClock(async ({ saves, wait }) => {
  wait(5 * 864e5); intel.build = async () => ({ ms: 1, items: [], cves: [], attacks: [], actors: [], sources: [] }); advisory.build = async () => ({ items: [] });
  for (const p of ['feed', 'advisories', 'iocs', 'attack?id=nope', 'attack?id=constructor', 'config']) await call('/api/intel/' + p);
  assert.deepEqual(saves, []);
  advisory.build = async () => { throw new Error('550 rejected: <analyst@example.org>'); };
  const r = await call('/api/intel/cron'); assert.match(r.body.advError, /rejected/); assert.ok(!JSON.stringify(r.body).includes('@'));
}));
