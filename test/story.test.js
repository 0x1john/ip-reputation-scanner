'use strict';
// Hunt library: every leg must find its planted attack and stay silent on the look-alikes; every builder must give clean KQL.
const { test } = require('node:test'), assert = require('node:assert/strict');
const KQL = require('../kql.js'), H = require('../hunts.js'), { check, columns, execute } = require('./kqlrun.js'), { D, NOW, day, at, BAD, OK, SHA } = require('./hunts.data.js');
const clean = (name, q) => assert.deepEqual(check(q).map(x => `${name}: ${x.code} ${x.msg} | ${x.src}`), []);
const noisy = r => /zok/i.test(JSON.stringify(r)) || JSON.stringify(r).includes('99.99.99.');

test('a report becomes hunts that match what happened', () => {
  const m = (t, s = '', b = '') => H.matchHunts(t, s, b);
  assert.ok(m('Fake CAPTCHA pages push ClickFix commands').includes('clickfix'));
  assert.ok(m('Ransomware gang disables EDR with a vulnerable driver').includes('vuln-driver'));
  assert.ok(m('Device code phishing hits Microsoft 365 tenants').includes('device-code'));
  assert.ok(m('Helpdesk impersonation over Microsoft Teams').includes('teams-helpdesk'));
  assert.deepEqual(m('Company names new chief financial officer'), []);
  assert.ok(m('ransomware clickfix device code phishing vulnerable driver kerberoasting web shell dns tunnel').length <= 6);
});
const story = { title: 'Report */ | take 1 //\n let x = 1;', link: 'https://example.org/a?x=1', source: 'Test', iocs: { ips: ['185.220.101.45'], domains: ['bad-domain.top'], sha256: [SHA] }, cves: ['CVE-2026-1111'], hunts: ['clickfix', 'device-code'] };
test('one report gives one valid query', () => {
  const k = H.storyKql(story, {}, new Map([['CVE-2026-1111', { cve: 'CVE-2026-1111', product: 'FortiOS', vendor: 'Fortinet', families: ['edge'] }]]));
  clean('story', k); clean('story rule', H.storyKql(story, { rule: true }));
  for (const s of ['185.220.101.45', 'bad-domain.top', SHA, 'CVE-2026-1111']) assert.ok(k.includes(s), s);
  assert.equal(k.split('\n').filter(l => /^\s*let x = 1;/.test(l)).length, 0);
});
test('a report without IOCs, CVEs or behaviour gives no query', () => assert.ok(!H.storyKql({ title: 'x', iocs: {}, cves: [], hunts: [] })));
test('recommendations use the hunts stored on the report', () => {
  const r = H.recommend([{ id: 'a', title: 'Something vague', summary: '', link: 'https://x.y/1', source: 'S', published: Date.now(), hunts: ['device-code'] }], { now: Date.now() });
  assert.equal(r[0].hunt.id || r[0].hunt, 'device-code'); assert.equal(r[0].why[0].title, 'Something vague');
});
