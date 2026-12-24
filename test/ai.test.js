'use strict';
// The prompt for AI-written rules may only name tables and columns that exist.
const test = require('node:test'), assert = require('node:assert'), fs = require('fs'), path = require('path');
const schemas = require('./schemas.json');
const columns = t => { const s = schemas[t]; if (!s) return null; const o = s.columns || s; return Array.isArray(o) ? o.map(x => (typeof x === 'string' ? x.split(':')[0] : x.name || x[0])) : Object.keys(o); };
test('AI prompt names only documented tables and columns', () => {
  const prompt = fs.readFileSync(path.join(__dirname, '..', 'api', 'intel.js'), 'utf8').match(/const AI_SYSTEM = \`([\s\S]*?)\`;/)[1];
  let checked = 0;
  for (const line of prompt.split(/\r?\n/).filter(l => l.startsWith('- '))) {
    for (const m of line.slice(2).matchAll(/((?:[A-Z][A-Za-z0-9_]+(?: \/ )?)+) \(([^)]*)\)/g)) for (const t of m[1].split(' / ')) {
      const have = columns(t); assert.ok(have, `unknown table ${t}`);
      for (const c of m[2].replace(/^[^:]*: /, '').split(/, */)) { assert.ok(have.includes(c.trim()), `${t} has no column ${c}`); checked++; }
    }
  }
  assert.ok(checked > 100, `only ${checked} columns found`);
});
