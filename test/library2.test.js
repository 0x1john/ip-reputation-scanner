'use strict';
// Hunt library: every leg must find its planted attack and stay silent on the look-alikes; every builder must give clean KQL.
const { test } = require('node:test'), assert = require('node:assert/strict');
const KQL = require('../kql.js'), H = require('../hunts.js'), { check, columns, execute } = require('./kqlrun.js'), { D, NOW, day, at, BAD, OK, SHA } = require('./hunts.data.js');
const clean = (name, q) => assert.deepEqual(check(q).map(x => `${name}: ${x.code} ${x.msg} | ${x.src}`), []);
const noisy = r => /zok/i.test(JSON.stringify(r)) || JSON.stringify(r).includes('99.99.99.');

test('the full library is one valid query', () => clean('everything', H.huntKql(H.HUNTS.map(h => h.id))));
