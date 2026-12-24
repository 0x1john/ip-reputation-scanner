'use strict';
// Hunt library: every leg must find its planted attack and stay silent on the look-alikes; every builder must give clean KQL.
const { test } = require('node:test'), assert = require('node:assert/strict');
const KQL = require('../kql.js'), H = require('../hunts.js'), { check, columns, execute } = require('./kqlrun.js'), { D, NOW, day, at, BAD, OK, SHA } = require('./hunts.data.js');
const clean = (name, q) => assert.deepEqual(check(q).map(x => `${name}: ${x.code} ${x.msg} | ${x.src}`), []);
const noisy = r => /zok/i.test(JSON.stringify(r)) || JSON.stringify(r).includes('99.99.99.');

const sev = (id, find) => { const r = execute(H.huntKql([id]), D[id]).rows.find(find); assert.ok(r, id); return r.Severity; };
test('severity follows the outcome', () => {
  assert.equal(sev('spray', x => x.IP === BAD), 'High');                                   // password was right for one account
  assert.equal(sev('mfa-fatigue', x => x.Account === 'v@c.com'), 'High');                  // approved in the end
  assert.equal(sev('brute-windows', x => x.Host === 'SRV1'), 'High');
  assert.equal(sev('fg-vpn', x => /then a login/.test(x.Section)), 'High');
  assert.equal(sev('privileged-role', x => x.Indicator === 'Global Administrator'), 'High');
  assert.equal(sev('web-scan', x => x.IP === BAD), 'Low');
  const ps = execute(H.huntKql(['powershell']), D.powershell).rows;
  assert.ok(ps.some(r => /\[decoded\].*DownloadString/.test(r.Detail.join())), 'encoded command is decoded');
  assert.ok(!JSON.stringify(execute(H.huntKql(['ai-keys']), D['ai-keys']).rows).includes('a1b2a1b2'), 'the key is masked');
});
