'use strict';
// Minimal KQL engine for tests: Microsoft's parser (Kusto.Language) gives the syntax tree and decodes string literals,
// this file evaluates the operators and functions our hunts use, following the documented semantics.
// Unknown syntax throws, so a hunt can never pass by accident.
require('@kusto/language-service-next/bridge.min.js');
require('@kusto/language-service-next/Kusto.Language.Bridge.min.js');
const L = Kusto.Language, S = L.Symbols, SK = L.Syntax.SyntaxKind;
const NAME = {}; for (const k of Object.getOwnPropertyNames(SK)) if (typeof SK[k] === 'number') NAME[SK[k]] = k;
const each = x => { const r = [], e = Bridge.getEnumerator(x); while (e.moveNext()) r.push(e.Current); return r; };
const schemas = require('./schemas.json');
const globals = (sc => {
  const tabs = Object.entries(sc).map(([n, c]) => S.TableSymbol.From('(' + Object.entries(c).map(([k, t]) => `['${k}']: ${t}`).join(', ') + ')').WithName(n));
  const wl = S.FunctionSymbol ? L.KustoCode.Parse('1') && null : null; void wl;
  return L.GlobalState.Default.WithDatabase(new S.DatabaseSymbol.$ctor1('ws', tabs, false));
})(schemas);
const WATCHLIST = 'let _GetWatchlist = (alias:string) { datatable(SearchKey:string, IndicatorType:string, Threat:string, Reference:string)[] };\n';
/** Syntax + semantic check with the documented table schemas. Sentinel's _GetWatchlist() is not a core function, so it is declared first. */
function check(query) {
  const pre = /_GetWatchlist/.test(query) ? WATCHLIST : '', text = pre + query;
  return each(L.KustoCode.ParseAndAnalyze(text, globals).GetDiagnostics()).filter(d => d.Severity !== 'Suggestion')
    .map(d => { const line = text.slice(0, d.Start).split('\n').length; return { sev: d.Severity, code: d.Code, msg: d.Message, at: text.slice(d.Start, d.Start + Math.min(d.Length || 0, 60)), src: text.split('\n')[line - 1] }; });
}
function columns(query) {
  const t = L.KustoCode.ParseAndAnalyze((/_GetWatchlist/.test(query) ? WATCHLIST : '') + query, globals).ResultType;
  return t && t.Columns ? each(t.Columns).map(c => `${c.Name}:${c.Type.Name}`) : null;
}

class DT { constructor(t) { this.t = t; } valueOf() { return this.t; } toJSON() { return new Date(this.t).toISOString(); } toString() { return this.toJSON(); } }
class TS { constructor(ms) { this.ms = ms; } valueOf() { return this.ms; } toString() { return `${this.ms}ms`; } }
class Fn { constructor(params, body, env) { Object.assign(this, { params, body, env }); } }
class Tab { constructor(cols, rows) { this.cols = cols; this.rows = rows; } }
class NoTable extends Error {}
const kids = n => { const r = []; for (let i = 0; i < n.ChildCount; i++) { const c = n.GetChild(i); if (c) r.push(c); } return r; };
const kind = n => NAME[n.Kind];
const text = n => n.ToString(L.Syntax.IncludeTrivia.Interior);
const items = n => kids(n).map(c => (kind(c) === 'SeparatedElement' ? c.GetChild(0) : c)); // List → its elements
const find = (n, k) => kids(n).find(c => kind(c) === k);
const nameOf = n => { let t = text(n); if (/^\[['"]/.test(t)) t = t.slice(2, -2); return t; };
const isNull = v => v === null || v === undefined;
const eq = (a, b) => (a instanceof DT || a instanceof TS || b instanceof DT || b instanceof TS ? +a === +b : typeof a === typeof b ? (typeof a === 'object' ? JSON.stringify(a) === JSON.stringify(b) : a === b) : String(a) === String(b));
const str = v => (isNull(v) ? '' : typeof v === 'string' ? v : typeof v === 'object' && !(v instanceof DT) && !(v instanceof TS) ? JSON.stringify(v) : String(v));
const low = v => str(v).toLowerCase();
const AN = /[\p{L}\p{N}]/u;
/** KQL "has": the needle must start and end on a term boundary (a term = letters and digits only). */
function hasTerm(hay, needle) {
  hay = low(hay); needle = low(needle); if (!needle) return true;
  for (let i = hay.indexOf(needle); i >= 0; i = hay.indexOf(needle, i + 1)) {
    const before = hay[i - 1], after = hay[i + needle.length];
    if (!(before && AN.test(before) && AN.test(needle[0])) && !(after && AN.test(after) && AN.test(needle[needle.length - 1]))) return true;
  }
  return false;
}
const reCache = new Map();
function re(p, flags = '') {
  const key = flags + p; if (reCache.has(key)) return reCache.get(key);
  if (/\(\?[=!]|\(\?<[=!]|\\[1-9]/.test(p.replace(/\\\\/g, ''))) throw new Error('RE2 has no look-around or back-references: ' + p);
  let f = flags, s = p; const m = /^\(\?([is]+)\)/.exec(s); if (m) { f += m[1]; s = s.slice(m[0].length); }
  if (/\(\?[is]+\)/.test(s)) throw new Error('inline flag not at the start: ' + p);
  const r = new RegExp(s, f + 'u'.repeat(0)); reCache.set(key, r); return r;
}
const ipNum = ip => { const p = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(str(ip)); if (!p || p.slice(1).some(x => +x > 255)) return null; return p.slice(1).reduce((a, x) => a * 256 + +x, 0); };
const inNet = (ip, net) => { const n = ipNum(ip), [a, b] = str(net).split('/'), m = ipNum(a); if (n === null || m === null) return null; const s = 2 ** (32 - (b === undefined ? 32 : +b)); return Math.floor(n / s) === Math.floor(m / s); };
const flat = a => a.flatMap(v => (Array.isArray(v) ? v : v instanceof Tab ? v.rows.map(r => r[v.cols[0]]) : [v]));
const json = v => { if (typeof v !== 'string') return v; try { return JSON.parse(v); } catch { return v; } };
const slice = (a, s, e) => { if (!Array.isArray(a)) return null; const n = a.length; if (s < 0) s += n; if (e < 0) e += n; return a.slice(Math.max(0, s), e + 1); };

const F = { // scalar functions (arguments already evaluated)
  ago: a => new DT(NOW - a), now: () => new DT(NOW), not: a => (isNull(a) ? null : !a),
  strcat: (...a) => a.map(str).join(''), strcat_array: (a, d) => (Array.isArray(a) ? a.map(str).join(d) : ''), strlen: s => str(s).length,
  tolower: low, toupper: s => str(s).toUpperCase(), tostring: str, split: (s, d) => str(s).split(str(d)),
  substring: (s, i, n) => str(s).slice(i, n === undefined ? undefined : i + n), indexof: (s, x) => str(s).indexOf(str(x)),
  trim: (p, s) => str(s).replace(re(`^(?:${p})+|(?:${p})+$`, 'g'), ''), trim_start: (p, s) => str(s).replace(re(`^(?:${p})`), ''), trim_end: (p, s) => str(s).replace(re(`(?:${p})$`), ''),
  replace_string: (s, a, b) => str(s).split(str(a)).join(str(b)), replace_regex: (s, p, r) => str(s).replace(re(p, 'g'), str(r).replace(/\\(\d)/g, '$$$1')),
  extract: (p, g, s) => { const m = re(p).exec(str(s)); return m ? m[g] || '' : ''; }, extract_all: (p, s) => { const m = [...str(s).matchAll(re(p, 'g'))].map(x => (x.length > 2 ? x.slice(1) : x[1] ?? x[0])); return m.length ? m : null; },
  coalesce: (...a) => { for (const v of a) if (!isNull(v) && v !== '') return v; return a.some(v => typeof v === 'string') ? '' : null; },
  isempty: v => isNull(v) || v === '', isnotempty: v => !(isNull(v) || v === ''), isnull: isNull, isnotnull: v => !isNull(v),
  toint: v => { const n = parseInt(typeof v === 'boolean' ? +v : str(v), 10); return Number.isNaN(n) ? null : n; }, todouble: v => { const n = parseFloat(str(v)); return Number.isNaN(n) ? null : n; },
  tobool: v => (/^(true|1)$/i.test(str(v)) ? true : /^(false|0)$/i.test(str(v)) ? false : null), todatetime: v => { const t = v instanceof DT ? +v : Date.parse(str(v)); return Number.isNaN(t) ? null : new DT(t); },
  parse_json: json, parse_url: v => { try { const u = new URL(str(v)); return { Scheme: u.protocol.slice(0, -1), Host: u.hostname, Port: u.port, Path: u.pathname, Fragment: u.hash.slice(1) }; } catch { return { Host: '' }; } },
  url_decode: s => { try { return decodeURIComponent(str(s)); } catch { return ''; } }, base64_decode_tostring: s => Buffer.from(str(s), 'base64').toString('utf8'),
  array_length: a => (Array.isArray(a) ? a.length : null), array_concat: (...a) => a.flatMap(x => (Array.isArray(x) ? x : [])), array_slice: slice, set_has_element: (a, v) => Array.isArray(a) && a.some(x => eq(x, v)),
  pack_array: (...a) => a, bag_pack: (...a) => { const o = {}; for (let i = 0; i < a.length; i += 2) o[str(a[i])] = a[i + 1]; return o; }, set_union: (...a) => [...new Set(a.flat())], set_intersect: (a, ...b) => [...new Set(a || [])].filter(v => b.every(x => (x || []).some(y => eq(v, y)))),
  ipv4_is_private: ip => (ipNum(ip) === null ? null : ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'].some(n => inNet(ip, n))),
  ipv4_is_in_range: inNet, ipv4_is_in_any_range: (ip, ...n) => (ipNum(ip) === null ? null : flat(n).some(x => inNet(ip, x) === true)),
  has_any_ipv4: (s, ...l) => { const ips = str(s).match(/(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w])/g) || []; const set = new Set(flat(l).map(str)); return ips.some(i => set.has(i)); },
  has_any_index: (s, l) => (Array.isArray(l) ? l.findIndex(x => hasTerm(s, x)) : -1),
  bin: (v, b) => (isNull(v) ? null : v instanceof DT ? new DT(Math.floor(v / b) * b) : v instanceof TS ? new TS(Math.floor(v / b) * b) : Math.floor(v / b) * b),
  round: (v, d = 0) => (isNull(v) ? null : Math.round(v * 10 ** d) / 10 ** d), min_of: (...a) => a.reduce((x, y) => (y < x ? y : x)), max_of: (...a) => a.reduce((x, y) => (y > x ? y : x)), abs: Math.abs,
  startofday: d => new DT(Math.floor(d / 864e5) * 864e5), hourofday: d => new Date(+d).getUTCHours(), countof: (s, x) => str(s).split(str(x)).length - 1,
  format_timespan: v => str(v), gettype: v => typeof v, hash_sha256: v => require('crypto').createHash('sha256').update(str(v)).digest('hex'),
};
F.iif = null; F.tolong = F.toint; F.toreal = F.todouble; F.todynamic = F.parse_json; F.pack = F.bag_pack; F.floor = F.bin; F.array_sort_asc = a => (Array.isArray(a) ? [...a].sort() : a);
let NOW = Date.parse('2026-12-24T12:00:00Z');

const AGG = {
  count: () => (rows => rows.length), countif: ([p]) => (rows => rows.filter(r => ev(p, r) === true).length),
  dcount: ([e]) => (rows => new Set(rows.map(r => ev(e, r)).filter(v => !isNull(v)).map(str)).size), dcountif: ([e, p]) => (rows => new Set(rows.filter(r => ev(p, r) === true).map(r => str(ev(e, r)))).size),
  sum: ([e]) => (rows => rows.reduce((a, r) => a + (ev(e, r) || 0), 0)), sumif: ([e, p]) => (rows => rows.reduce((a, r) => a + (ev(p, r) === true ? ev(e, r) || 0 : 0), 0)),
  avg: ([e]) => (rows => { const v = rows.map(r => ev(e, r)).filter(x => !isNull(x)); return v.length ? v.reduce((a, b) => a + +b, 0) / v.length : null; }),
  stdev: ([e]) => (rows => { const v = rows.map(r => +ev(e, r)); const m = v.reduce((a, b) => a + b, 0) / v.length; return v.length < 2 ? 0 : Math.sqrt(v.reduce((a, b) => a + (b - m) ** 2, 0) / (v.length - 1)); }),
  min: ([e]) => (rows => rows.map(r => ev(e, r)).filter(v => !isNull(v)).reduce((a, b) => (a === null || b < a ? b : a), null)), max: ([e]) => (rows => rows.map(r => ev(e, r)).filter(v => !isNull(v)).reduce((a, b) => (a === null || b > a ? b : a), null)),
  minif: ([e, p]) => (rows => AGG.min([e])(rows.filter(r => ev(p, r) === true))), maxif: ([e, p]) => (rows => AGG.max([e])(rows.filter(r => ev(p, r) === true))),
  make_set: ([e, n]) => (rows => dedupe(flat(rows.map(r => ev(e, r))).filter(v => !isNull(v))).slice(0, n ? ev(n, {}) : 1e6)), make_set_if: ([e, p, n]) => (rows => dedupe(flat(rows.filter(r => ev(p, r) === true).map(r => ev(e, r))).filter(v => !isNull(v))).slice(0, n ? ev(n, {}) : 1e6)),
  make_list: ([e, n]) => (rows => flat(rows.map(r => ev(e, r))).filter(v => !isNull(v)).slice(0, n ? ev(n, {}) : 1e6)),
  take_any: ([e]) => (rows => (rows.length ? ev(e, rows[0]) : null)), take_anyif: ([e, p]) => (rows => { const r = rows.find(x => ev(p, x) === true); return r ? ev(e, r) : null; }),
};
const dedupe = a => { const s = new Set(), o = []; for (const v of a) { const k = typeof v + str(v); if (!s.has(k)) { s.add(k); o.push(v); } } return o; };

let ENV = null; // current let-scope, chained by .up
const lookup = (name) => { for (let e = ENV; e; e = e.up) if (name in e.v) return e.v[name]; return undefined; };
const tabular = new Set(['PipeExpression', 'DataTableExpression', 'UnionOperator', 'ExternalDataExpression', 'PrintOperator', 'RangeOperator', 'MaterializeExpression']);
const BIN = {
  AndExpression: (a, b, r) => { const x = ev(a, r); if (x === false) return false; const y = ev(b, r); return y === false ? false : isNull(x) || isNull(y) ? null : true; },
  OrExpression: (a, b, r) => { const x = ev(a, r); if (x === true) return true; const y = ev(b, r); return y === true ? true : isNull(x) || isNull(y) ? null : false; },
};
const cmp = f => (a, b) => (isNull(a) || isNull(b) ? null : f(a, b));
const num = f => (a, b) => (isNull(a) || isNull(b) ? null : f(a, b));
const OP = {
  EqualExpression: cmp(eq), NotEqualExpression: (a, b) => (isNull(a) || isNull(b) ? null : !eq(a, b)), GreaterThanExpression: cmp((a, b) => a > b), GreaterThanOrEqualExpression: cmp((a, b) => a >= b), LessThanExpression: cmp((a, b) => a < b), LessThanOrEqualExpression: cmp((a, b) => a <= b),
  EqualTildeExpression: (a, b) => low(a) === low(b), BangTildeExpression: (a, b) => low(a) !== low(b),
  HasExpression: hasTerm, NotHasExpression: (a, b) => !hasTerm(a, b), ContainsExpression: (a, b) => low(a).includes(low(b)), NotContainsExpression: (a, b) => !low(a).includes(low(b)),
  StartsWithExpression: (a, b) => low(a).startsWith(low(b)), NotStartsWithExpression: (a, b) => !low(a).startsWith(low(b)), EndsWithExpression: (a, b) => low(a).endsWith(low(b)), NotEndsWithExpression: (a, b) => !low(a).endsWith(low(b)),
  MatchesRegexExpression: (a, b) => re(str(b)).test(str(a)),
  AddExpression: num((a, b) => (a instanceof DT ? new DT(+a + +b) : a instanceof TS ? new TS(+a + +b) : a + b)), SubtractExpression: num((a, b) => (a instanceof DT ? (b instanceof DT ? new TS(a - b) : new DT(a - b)) : a instanceof TS ? new TS(a - b) : a - b)),
  MultiplyExpression: num((a, b) => (a instanceof TS || b instanceof TS ? new TS(a * b) : a * b)), DivideExpression: num((a, b) => { if (+b === 0) return null; const x = +a / +b; return a instanceof TS && !(b instanceof TS) ? new TS(x) : Number.isInteger(+a) && Number.isInteger(+b) && !(a instanceof TS) ? Math.trunc(x) : x; }), ModuloExpression: num((a, b) => a % b),
};
const LISTOP = {
  InExpression: (a, l) => l.some(x => eq(str(a), str(x))), NotInExpression: (a, l) => !l.some(x => eq(str(a), str(x))), InCsExpression: (a, l) => l.some(x => low(a) === low(x)), NotInCsExpression: (a, l) => !l.some(x => low(a) === low(x)),
  HasAnyExpression: (a, l) => l.some(x => hasTerm(a, x)), HasAllExpression: (a, l) => l.every(x => hasTerm(a, x)),
};
/** Evaluate a scalar expression for one row. */
function ev(n, row) {
  const k = kind(n), c = kids(n);
  if (BIN[k]) return BIN[k](c[0], c[2], row);
  if (OP[k]) return OP[k](ev(c[0], row), ev(c[c.length - 1], row));
  if (LISTOP[k]) { const l = flat(items(find(c[c.length - 1], 'List')).map(x => (isTab(x) ? run(x) : ev(x, row)))); return LISTOP[k](ev(c[0], row), l); }
  switch (k) {
    case 'ParenthesizedExpression': return isTab(c[1]) ? run(c[1]) : ev(c[1], row);
    case 'StringLiteralExpression': return L.KustoFacts.GetStringLiteralValue(text(n));
    case 'CompoundStringLiteralExpression': return c.map(x => L.KustoFacts.GetStringLiteralValue(text(x))).join('');
    case 'LongLiteralExpression': case 'IntLiteralExpression': case 'RealLiteralExpression': return Number(text(n).replace(/^\w+\((.*)\)$/, '$1'));
    case 'BooleanLiteralExpression': return /true/i.test(text(n));
    case 'TimespanLiteralExpression': { const m = /^(?:time\(|timespan\()?([\d.]+)\s*(d|h|m|min|s|ms)/.exec(text(n)); return new TS(+m[1] * { d: 864e5, h: 36e5, m: 6e4, min: 6e4, s: 1e3, ms: 1 }[m[2]]); }
    case 'DateTimeLiteralExpression': { const v = text(n).replace(/^datetime\(|\)$/g, ''); return v === 'null' ? null : new DT(Date.parse(/T|Z/.test(v) ? v : v + 'Z')); }
    case 'UnaryMinusExpression': { const v = ev(c[1], row); return v instanceof TS ? new TS(-v) : -v; }
    case 'UnaryPlusExpression': return ev(c[1], row);
    case 'DynamicExpression': return ev(c[2], row);
    case 'JsonArrayExpression': return (find(n, 'List') ? items(find(n, 'List')) : []).map(x => ev(x, row));
    case 'JsonObjectExpression': return Object.fromEntries(items(find(n, 'List')).map(p => [ev(p.GetChild(0), row), ev(p.GetChild(2), row)]));
    case 'BetweenExpression': case 'NotBetweenExpression': { const v = ev(c[0], row), p = kids(c[2]), ok = isNull(v) ? null : v >= ev(p[1], row) && v <= ev(p[3], row); return k === 'BetweenExpression' ? ok : !ok; }
    case 'PathExpression': { const o = json(ev(c[0], row)); return isNull(o) || typeof o !== 'object' ? null : o[nameOf(c[2])] ?? null; }
    case 'ElementExpression': { const o = json(ev(c[0], row)), i = ev(kids(c[1])[1], row); return isNull(o) || typeof o !== 'object' ? null : (Array.isArray(o) && i < 0 ? o[o.length + i] : o[i]) ?? null; }
    case 'ToScalarExpression': { const t = run(c.find(x => isTab(x))); return t.rows.length ? t.rows[0][t.cols[0]] : null; }
    case 'NameReference': {
      const name = nameOf(n);
      if (row && Object.prototype.hasOwnProperty.call(row, name)) return row[name];
      const v = lookup(name); if (v !== undefined) return v;
      throw new Error(`unknown name ${name}`);
    }
    case 'FunctionCallExpression': return call(n, row);
    default: throw new Error(`not implemented: ${k} – ${text(n).slice(0, 80)}`);
  }
}
const argsOf = n => { const l = find(find(n, 'ExpressionList'), 'List'); return l ? items(l) : []; };
function call(n, row) {
  const f = nameOf(n.GetChild(0)), a = argsOf(n), user = lookup(f);
  if (user instanceof Fn) return invoke(user, a.map(x => (isTab(x) ? run(x) : ev(x, row))));
  if (f === 'iff' || f === 'iif') return ev(a[0], row) === true ? ev(a[1], row) : ev(a[2], row);
  if (f === 'case') { for (let i = 0; i + 1 < a.length; i += 2) if (ev(a[i], row) === true) return ev(a[i + 1], row); return ev(a[a.length - 1], row); }
  if (f === 'column_ifexists') { const c = ev(a[0], row); return row && c in row ? row[c] : ev(a[1], row); }
  if (!F[f]) throw new Error(`function not implemented: ${f}`);
  return F[f](...a.map(x => ev(x, row)));
}
function invoke(fn, args) {
  const save = ENV; ENV = { v: {}, up: fn.env };
  try { fn.params.forEach((p, i) => { ENV.v[p] = args[i]; }); const b = kids(fn.body).filter(c => !/Token$/.test(kind(c))); return statements(b); } finally { ENV = save; }
}
/** let statements, then the final expression */
function statements(nodes) {
  let out;
  for (const n of nodes) {
    const k = kind(n);
    if (k === 'List') { const r = statements(items(n)); if (r !== undefined) out = r; } else if (k === 'LetStatement') {
      const name = nameOf(find(n, 'NameDeclaration')), e = kids(n)[3];
      if (kind(e) === 'FunctionDeclaration') ENV.v[name] = new Fn(items(find(find(e, 'FunctionParameters'), 'List') || { ChildCount: 0 }).map(p => nameOf(p.GetChild(0).GetChild(0))), find(e, 'FunctionBody'), ENV);
      else ENV.v[name] = isTab(e) ? run(e) : ev(e, null);
    } else if (k === 'ExpressionStatement') out = isTab(n.GetChild(0)) ? run(n.GetChild(0)) : ev(n.GetChild(0), null);
    else out = isTab(n) ? run(n) : ev(n, null);
  }
  return out;
}
function isTab(n) {
  const k = kind(n);
  if (tabular.has(k)) return true;
  if (k === 'ParenthesizedExpression') return isTab(n.GetChild(1));
  if (k === 'NameReference') { const v = lookup(nameOf(n)); return v instanceof Tab || (v === undefined && (nameOf(n) in DATA || nameOf(n) in schemas)); }
  if (k === 'FunctionCallExpression') { const v = lookup(nameOf(n.GetChild(0))); return nameOf(n.GetChild(0)) === '_GetWatchlist' || nameOf(n.GetChild(0)) === 'materialize' || (v instanceof Fn && kids(v.body).some(c => /Pipe|DataTable/.test(kind(c)))); }
  return false;
}
let DATA = {}, USED = new Set();
const DEFAULT = { string: '' };
function table(name) {
  if (!(name in DATA)) throw new NoTable(name);
  USED.add(name);
  const sc = schemas[name] || {}, cols = Object.keys(sc);
  const rows = DATA[name].map(r => { for (const c of Object.keys(r)) if (!(c in sc)) throw new Error(`test data: ${name} has no column ${c}`); const o = {}; for (const c of cols) o[c] = c in r ? (sc[c] === 'datetime' && typeof r[c] === 'string' ? new DT(Date.parse(r[c])) : r[c]) : sc[c] in DEFAULT ? DEFAULT[sc[c]] : null; if ('TimeGenerated' in sc && isNull(o.TimeGenerated)) o.TimeGenerated = new DT(NOW - 36e5 / 2); return o; });
  return new Tab(cols, rows);
}
const autoName = n => { const k = kind(n); if (k === 'NameReference') return nameOf(n); if (k === 'PathExpression') return nameOf(kids(n)[2]); if (k === 'FunctionCallExpression') { const f = nameOf(n.GetChild(0)), a = argsOf(n); const inner = a.length ? autoName(a[0]) : ''; if (/^(bin|tostring|tolower|toint|tolong)$/.test(f)) return inner; return `${{ make_set: 'set', make_set_if: 'set', make_list: 'list', take_any: '' }[f] ?? f}_${inner}`.replace(/^_/, ''); } return 'Column1'; };
const named = n => (kind(n) === 'SimpleNamedExpression' ? [nameOf(n.GetChild(0)), n.GetChild(2)] : [autoName(n), n]);
const wild = (cols, n) => { const p = nameOf(n); return p.includes('*') ? cols.filter(c => new RegExp('^' + p.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$').test(c)) : [p]; };
const param = (n, name) => { const l = find(n, 'List'); for (const p of l ? kids(l) : []) if (kind(p) === 'NamedParameter' && nameOf(p.GetChild(0)) === name) return text(p.GetChild(2)); return null; };
/** Evaluate a tabular expression. */
function run(n) {
  const k = kind(n), c = kids(n);
  switch (k) {
    case 'ParenthesizedExpression': return run(c[1]);
    case 'NameReference': { const v = lookup(nameOf(n)); return v instanceof Tab ? v : table(nameOf(n)); }
    case 'MaterializeExpression': return run(c[2]);
    case 'FunctionCallExpression': { const f = nameOf(n.GetChild(0)); if (f === 'materialize') return run(argsOf(n)[0]); if (f === '_GetWatchlist') return new Tab(['SearchKey', 'IndicatorType', 'Threat', 'Reference'], DATA._watchlist || []); return call(n, null); }
    case 'DataTableExpression': case 'ExternalDataExpression': {
      const cols = items(kids(find(n, 'RowSchema')).find(x => kind(x) === 'List')).map(d => nameOf(d.GetChild(0)));
      if (k === 'ExternalDataExpression') return new Tab(cols, (Array.isArray(DATA._external) ? DATA._external : Object.entries(DATA._external || {}).filter(([u]) => text(n).includes(u)).flatMap(([, r]) => r)).map(r => Object.fromEntries(cols.map(x => [x, r[x] ?? '']))));
      const vals = kids(n).filter(x => kind(x) === 'List').slice(-1)[0], v = vals && vals.ChildCount && text(vals) ? items(vals).map(x => ev(x, null)) : [], rows = [];
      for (let i = 0; i < v.length; i += cols.length) rows.push(Object.fromEntries(cols.map((x, j) => [x, v[i + j]])));
      return new Tab(cols, rows);
    }
    case 'UnionOperator': {
      const legs = [], lists = kids(n).filter(x => kind(x) === 'List'), fuzzy = /isfuzzy\s*=\s*true/.test(text(lists[0]));
      for (const e of items(lists[lists.length - 1])) { try { legs.push(run(e)); } catch (x) { if (!(x instanceof NoTable && fuzzy)) throw x; } }
      return unionOf(legs);
    }
    case 'PrintOperator': { const r = {}; items(find(n, 'List')).forEach((e, i) => { const [nm, x] = kind(e) === 'SimpleNamedExpression' ? named(e) : [`print_${i}`, e]; r[nm] = ev(x, null); }); return new Tab(Object.keys(r), [r]); }
    case 'PipeExpression': return pipe(run(c[0]), c[2]);
    default: throw new Error(`table expression not implemented: ${k} – ${text(n).slice(0, 80)}`);
  }
}
function unionOf(legs) {
  const cols = []; for (const t of legs) for (const x of t.cols) if (!cols.includes(x)) cols.push(x);
  const isStr = Object.fromEntries(cols.map(x => [x, legs.some(t => t.rows.some(r => typeof r[x] === 'string'))]));
  for (const x of cols) { const ty = new Set(legs.flatMap(t => t.rows.map(r => r[x])).filter(v => !isNull(v)).map(v => (v instanceof DT ? 'datetime' : typeof v))); if (ty.size > 1) throw new Error(`union: column ${x} has mixed types ${[...ty]}`); }
  return new Tab(cols, legs.flatMap(t => t.rows.map(r => Object.fromEntries(cols.map(x => [x, x in r && !isNull(r[x]) ? r[x] : isStr[x] ? '' : null])))));
}
function pipe(t, n) {
  const k = kind(n), lists = kids(n).filter(x => kind(x) === 'List'), last = lists[lists.length - 1];
  switch (k) {
    case 'FilterOperator': { const e = kids(n).slice(-1)[0]; return new Tab(t.cols, t.rows.filter(r => ev(e, r) === true)); }
    case 'ExtendOperator': { const x = items(last).map(named), cols = [...t.cols]; x.forEach(([nm]) => { if (!cols.includes(nm)) cols.push(nm); }); return new Tab(cols, t.rows.map(r => { const o = { ...r }; for (const [nm, e] of x) o[nm] = ev(e, r); return o; })); }
    case 'ProjectOperator': { const x = items(last).map(named); return new Tab(x.map(a => a[0]), t.rows.map(r => Object.fromEntries(x.map(([nm, e]) => [nm, ev(e, r)])))); }
    case 'ProjectAwayOperator': { const d = new Set(items(last).flatMap(e => wild(t.cols, e))), cols = t.cols.filter(x => !d.has(x)); return new Tab(cols, t.rows.map(r => Object.fromEntries(cols.map(x => [x, r[x]])))); }
    case 'DistinctOperator': { const x = items(last).map(named), s = new Set(), rows = []; for (const r of t.rows) { const o = Object.fromEntries(x.map(([nm, e]) => [nm, ev(e, r)])), key = JSON.stringify(o); if (!s.has(key)) { s.add(key); rows.push(o); } } return new Tab(x.map(a => a[0]), rows); }
    case 'TakeOperator': return new Tab(t.cols, t.rows.slice(0, ev(kids(n).slice(-1)[0], null)));
    case 'CountOperator': return new Tab(['Count'], [{ Count: t.rows.length }]);
    case 'AsOperator': ENV.v[nameOf(kids(n).slice(-1)[0])] = t; return t;
    case 'SortOperator': case 'TopOperator': {
      const o = (k === 'TopOperator' ? [kids(n).slice(-1)[0]] : items(last)).map(e => (kind(e) === 'OrderedExpression' ? [e.GetChild(0), /^asc/.test(text(e.GetChild(1)))] : [e, false]));
      const rows = t.rows.map((r, i) => ({ r, i, v: o.map(([e]) => ev(e, r)) })).sort((a, b) => { for (let i = 0; i < o.length; i++) { const x = a.v[i], y = b.v[i]; if (eq(x, y)) continue; const s = isNull(x) ? -1 : isNull(y) ? 1 : x < y ? -1 : 1; return o[i][1] ? s : -s; } return a.i - b.i; }).map(x => x.r);
      return new Tab(t.cols, k === 'TopOperator' ? rows.slice(0, ev(kids(n).find(x => /Literal/.test(kind(x))), null)) : rows);
    }
    case 'UnionOperator': { const r = run(n); return unionOf([t, r]); }
    case 'SummarizeOperator': return summarize(t, n);
    case 'JoinOperator': case 'LookupOperator': return join(t, n, k === 'LookupOperator');
    case 'MvExpandOperator': {
      let out = t; for (const e of items(last)) { const x = e.GetChild(0), [nm, ex] = named(x), rows = []; for (const r of out.rows) { const v = json(ev(ex, r)); for (const i of Array.isArray(v) ? v : isNull(v) ? [null] : [v]) rows.push({ ...r, [nm]: i }); } out = new Tab(out.cols.includes(nm) ? out.cols : [...out.cols, nm], rows); } return out;
    }
    default: throw new Error(`operator not implemented: ${k}`);
  }
}
function summarize(t, n) {
  const lists = kids(n).filter(x => kind(x) === 'List'), by = find(n, 'SummarizeByClause'), keys = by ? items(find(by, 'List')).map(named) : [];
  const aggN = lists.filter(l => items(l).some(x => /FunctionCall|SimpleNamed/.test(kind(x)))).slice(-1)[0], aggs = aggN ? items(aggN).map(named) : [];
  const groups = new Map();
  for (const r of t.rows) { const kv = keys.map(([, e]) => ev(e, r)), id = JSON.stringify(kv.map(v => (isNull(v) ? null : str(v)))); if (!groups.has(id)) groups.set(id, { kv, rows: [] }); groups.get(id).rows.push(r); }
  if (!keys.length && !groups.size) groups.set('', { kv: [], rows: [] });
  const cols = keys.map(a => a[0]), plan = [];
  for (const [nm, e] of aggs) {
    const f = kind(e) === 'FunctionCallExpression' ? nameOf(e.GetChild(0)) : '';
    if (f === 'arg_max' || f === 'arg_min') {
      const a = argsOf(e), outs = a.slice(1).flatMap(x => (kind(x) === 'StarExpression' ? t.cols.filter(z => !cols.includes(z) && z !== autoName(a[0])).map(z => [z, null]) : [named(x)])), first = named(a[0]);
      cols.push(first[0], ...outs.map(o => o[0]));
      plan.push((o, rows) => { let best = null, bv = null; for (const r of rows) { const v = ev(first[1], r); if (best === null || (f === 'arg_max' ? v > bv : v < bv)) { best = r; bv = v; } } o[first[0]] = bv; for (const [z, x] of outs) o[z] = x ? ev(x, best) : best[z]; });
    } else { cols.push(nm); const g = aggExpr(e); plan.push((o, rows) => { o[nm] = g(rows); }); }
  }
  if (new Set(cols).size !== cols.length) throw new Error(`summarize: duplicate column in ${cols}`);
  return new Tab(cols, [...groups.values()].map(({ kv, rows }) => { const o = {}; keys.forEach(([nm], i) => { o[nm] = kv[i]; }); plan.forEach(p => p(o, rows)); return o; }));
}
/** An aggregate, or an expression around aggregates such as round(sum(x), 1) or count() > 3. */
function aggExpr(e) {
  if (kind(e) === 'FunctionCallExpression' && AGG[nameOf(e.GetChild(0))]) return AGG[nameOf(e.GetChild(0))](argsOf(e));
  const inner = []; const walk = x => { if (kind(x) === 'FunctionCallExpression' && AGG[nameOf(x.GetChild(0))]) { inner.push([x, AGG[nameOf(x.GetChild(0))](argsOf(x))]); return; } kids(x).forEach(walk); }; walk(e);
  return rows => { const save = call; void save; const m = new Map(inner.map(([x, g]) => [x, g(rows)])); PRE = m; try { return evPre(e); } finally { PRE = null; } };
}
let PRE = null;
function evPre(n) { if (PRE.has(n)) return PRE.get(n); const k = kind(n), c = kids(n); if (OP[k]) return OP[k](evPre(c[0]), evPre(c[c.length - 1])); if (k === 'FunctionCallExpression') return F[nameOf(n.GetChild(0))](...argsOf(n).map(evPre)); if (k === 'ParenthesizedExpression') return evPre(c[1]); return ev(n, {}); }
function join(l, n, isLookup) {
  const how = param(n, 'kind') || (isLookup ? 'leftouter' : 'innerunique'), right = run(kids(n).find(x => isTab(x)));
  const on = items(find(find(n, 'JoinOnClause'), 'List')).map(e => { if (kind(e) === 'NameReference') return [nameOf(e), nameOf(e)]; const p = [e.GetChild(0), e.GetChild(2)].map(x => [nameOf(kids(x)[0]), nameOf(kids(x)[2])]); const L1 = p.find(x => x[0] === '$left')[1], R1 = p.find(x => x[0] === '$right')[1]; return [L1, R1]; });
  on.forEach(([a, b]) => { if (!l.cols.includes(a)) throw new Error(`join: left has no ${a}`); if (!right.cols.includes(b)) throw new Error(`join: right has no ${b}`); });
  const key = (r, i) => JSON.stringify(on.map(p => str(r[p[i]]))), idx = new Map(); for (const r of right.rows) { const x = key(r, 1); if (!idx.has(x)) idx.set(x, []); idx.get(x).push(r); }
  if (how === 'leftanti' || how === 'anti') return new Tab(l.cols, l.rows.filter(r => !idx.has(key(r, 0))));
  if (how === 'leftsemi') return new Tab(l.cols, l.rows.filter(r => idx.has(key(r, 0))));
  const rc = right.cols.filter(x => !isLookup || !on.some(p => p[1] === x)).map(x => [x, l.cols.includes(x) ? x + '1' : x]), rows = []; let left = l.rows;
  if (how === 'innerunique') { const s = new Set(); left = left.filter(r => { const x = key(r, 0); if (s.has(x)) return false; s.add(x); return true; }); }
  for (const r of left) { const m = idx.get(key(r, 0)); if (m) for (const q of m) rows.push({ ...r, ...Object.fromEntries(rc.map(([a, b]) => [b, q[a]])) }); else if (how === 'leftouter') rows.push({ ...r, ...Object.fromEntries(rc.map(([a, b]) => [b, right.rows.some(q => typeof q[a] === 'string') ? '' : null])) }); }
  return new Tab([...l.cols, ...rc.map(x => x[1])], rows);
}
/** Run a query over { Table: [rows] }. Tables that are not in data count as "does not exist" (skipped by union isfuzzy=true). */
function execute(query, data, { now } = {}) {
  if (now) NOW = Date.parse(now);
  DATA = data; USED = new Set(); ENV = { v: {}, up: null };
  const root = L.KustoCode.ParseAndAnalyze(query, globals).Syntax;
  const t = statements(items(kids(root).find(x => kind(x) === 'List' && text(x))));
  return { cols: t.cols, rows: t.rows.map(r => JSON.parse(JSON.stringify(r))), used: [...USED] };
}
module.exports = { check, columns, execute, schemas, hasTerm };
