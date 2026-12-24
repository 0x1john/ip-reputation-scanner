'use strict';
// Hunt library: every leg must find its planted attack and stay silent on the look-alikes; every builder must give clean KQL.
const { test } = require('node:test'), assert = require('node:assert/strict');
const KQL = require('../kql.js'), H = require('../hunts.js'), { check, columns, execute } = require('./kqlrun.js'), { D, NOW, day, at, BAD, OK, SHA } = require('./hunts.data.js');
const clean = (name, q) => assert.deepEqual(check(q).map(x => `${name}: ${x.code} ${x.msg} | ${x.src}`), []);
const noisy = r => /zok/i.test(JSON.stringify(r)) || JSON.stringify(r).includes('99.99.99.');

// split over files so that they run side by side
for (const p of H.PACKS.slice(6, 20)) test('pack: ' + p.id, () => {
  for (const id of p.ids) assert.ok(H.BY_ID.has(id), `${p.id}: ${id}`);
  clean(p.id, H.huntKql(p.ids)); clean(p.id + ' rule', H.huntKql(p.ids, { rule: true }));
});
