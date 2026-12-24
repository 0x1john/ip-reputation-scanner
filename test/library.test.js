'use strict';
// Hunt library: every leg must find its planted attack and stay silent on the look-alikes; every builder must give clean KQL.
const { test } = require('node:test'), assert = require('node:assert/strict');
const KQL = require('../kql.js'), H = require('../hunts.js'), { check, columns, execute } = require('./kqlrun.js'), { D, NOW, day, at, BAD, OK, SHA } = require('./hunts.data.js');
const clean = (name, q) => assert.deepEqual(check(q).map(x => `${name}: ${x.code} ${x.msg} | ${x.src}`), []);
const noisy = r => /zok/i.test(JSON.stringify(r)) || JSON.stringify(r).includes('99.99.99.');

const every = H.huntKql(H.HUNTS.map(h => h.id)), data = {};
for (const d of Object.values(D)) for (const [t, r] of Object.entries(d)) if (t !== '_external') (data[t] = data[t] || []).push(...r);
data._external = { torbulkexitlist: D.tor._external.torbulkexitlist, samples_vulnerable: D['vuln-driver']._external.samples_vulnerable };
test('the full library runs as one query', () => assert.ok(execute(every, data).rows.length > 120));
test('only the chosen tables are read', () => {
  const only = H.huntKql(H.PACKS[0].ids, { tables: ['SigninLogs'] }); clean('only', only); assert.deepEqual(execute(only, data).used, ['SigninLogs']);
  clean('tables', H.tablesKql());
});
