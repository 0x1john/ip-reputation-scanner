'use strict';
// Every leg of the hunt library must find its planted attack and stay silent on the look-alikes. The *.test.js files run it in slices, side by side.
const { test } = require('node:test'), assert = require('node:assert/strict');
const KQL = require('../kql.js'), H = require('../hunts.js'), { check, columns, execute } = require('./kqlrun.js'), { D } = require('./hunts.data.js');
const clean = (name, q) => assert.deepEqual(check(q).map(x => `${name}: ${x.code} ${x.msg} | ${x.src}`), []);
const noisy = r => /zok/i.test(JSON.stringify(r)) || JSON.stringify(r).includes('99.99.99.');
module.exports = (part, of) => { for (const h of H.HUNTS.filter((_, i) => i % of === part)) test(`hunt ${h.id}`, () => {
  assert.ok(D[h.id], 'has sample logs');
  h.legs.forEach((leg, i) => {
    const rows = execute(KQL.assemble({ title: h.name, legs: [leg] }), D[h.id]).rows, name = `${h.id} step ${i + 1} (${leg.t}: ${leg.sec})`;
    assert.ok(rows.length, `${name} finds the attack`);
    assert.deepEqual(rows.filter(noisy), [], `${name} ignores look-alikes`);
    for (const r of rows) { assert.ok(r.Section && r.Severity && r.Detail.length, name); assert.match(r.Technique, /^T\d{4}(\.\d{3})?$/); assert.ok(r.Host || r.Account || r.IP, `${name} says where`); assert.ok(r.Indicator, `${name} has an indicator`); }
  });
  clean(h.id, H.huntKql([h.id])); assert.deepEqual(columns(H.huntKql([h.id])).map(c => c.split(':')[0]), KQL.COLUMNS);
  if (!h.huntOnly) { const rule = H.huntKql([h.id], { rule: true }); clean(h.id + ' rule', rule); assert.ok(rule.length < KQL.RULE_LIMIT, `${h.id} fits an analytics rule (${rule.length})`); }
}); };
