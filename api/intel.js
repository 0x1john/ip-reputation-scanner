'use strict';
// Threat-intel feed API. Routes /api/intel/* are rewritten here (see vercel.json).
//   GET  /api/intel/feed                 live snapshot (CDN-cached 60 s)
//   GET  /api/intel/cve?id=CVE-…         one CVE (record, EPSS, KEV, PoCs, exploit paths)
//   GET  /api/intel/article?url=&title=  full article → IOCs + hunting KQL (known security publishers only)
//   GET  /api/intel/config               which optional features are on
//   GET  /api/intel/subscription         (signed in) am I subscribed to e-mail alerts?
//   POST /api/intel/subscribe {on}       (signed in) subscribe / unsubscribe
//   GET  /api/intel/cron                 poll + e-mail new P1 CVEs and new IOC reports (scheduler)
//   POST /api/intel/ai {cve|link,title}  (signed in) Claude writes a tailored Sentinel hunt/rule
//   POST /api/intel/watcher              Threats Watcher push from the Kali bridge (Bearer WATCHER_PUSH_SECRET)
//   GET  /api/intel/keyword?w=           IOCs and CVEs known for an actor, malware family or trending word
//   GET  /api/intel/iocs                 kept IOC store: counts, recent IOCs, reports that published them
//   GET  /api/intel/iocs.csv?days=&type= Sentinel watchlist CSV (SearchKey = IndicatorValue); ?attack=<id> → one attack's IOCs
//   GET  /api/intel/attack?id=           one attack (curated or report): story, all IOCs, hunting KQL
//   GET  /api/intel/advisories           vendor PSIRT advisories (Fortinet, Microsoft, Cisco, Palo Alto, Ivanti, Chrome, CISA, ZDI, GitHub)
//   GET  /api/intel/advisory.pdf?…       "Security Advisory" PDF for the filtered advisories
//   POST /api/intel/advisory/mail {…}    (signed in) e-mail that PDF to me (+ team addresses)
//   GET  /api/intel/asm                  (signed in) Attack Surface Management findings + scan details (Daily report tab)
//   POST /api/intel/asm {op,…}           (signed in) upsert | delete | import | scan
//   GET  /api/intel/cloudflare?hours=    (signed in) Cloudflare external attack trends (needs CLOUDFLARE_API_TOKEN)
const intel = require('../intel');
const auth = require('../auth');
const advisory = require('../advisory');
const cloudflare = require('../cloudflare');
const { matchHunts } = require('../hunts');
let reportMod; const report = new Proxy({}, { get: (_, k) => (reportMod = reportMod || require('../report'))[k] }); // lazy: pdfkit loads only for PDF/e-mail
const CURATED = require('../data/attacks.json').map(c => ({ ...c, published: Date.parse(c.published) || Date.now() }));
const ADV_CACHE = 'intel/advcache.json', CVE_CACHE = 'intel/cvecache.json';

const STATE = 'intel/state.json';
const SITE = 'https://ip-reputation-scanner-chi.vercel.app';
const CRON_SECRET = (process.env.CRON_SECRET || '').trim();
const ALERT_TO = (process.env.INTEL_ALERT_TO || '').toLowerCase().split(',').map(s => s.trim()).filter(Boolean);
const AI_KEY = !!(process.env.ANTHROPIC_API_KEY || '').trim();
const WATCHER_SECRET = (process.env.WATCHER_PUSH_SECRET || '').trim();
const WATCHER_KEY = 'intel/watcher.json';
const IOC_KEY = 'intel/iocs.json';
const WATCHLIST = 'TI_FEED_IOC';
const IOC_TTL = 90 * 864e5, IOC_MAX = 25000;
const ASM_KEY = 'intel/asm.json';
const ASM_SEV = ['Critical', 'High', 'Medium', 'Low', 'Info'];
const ASM_STATUS = ['Open', 'In progress', 'Done', 'Accepted risk'];

const EMPTY = () => ({ value: null, etag: null });
/** Read a stored value before changing it. Only "not there yet" counts as empty: after a failed read, saving would wipe the real data. */
async function readKey(key) {
  for (let i = 0; ; i++) {
    try { return (await auth.kvGet(key)) || EMPTY(); } catch (e) {
      if (/not.?found/i.test(`${e && e.name} ${e && e.message}`)) return EMPTY();
      if (i === 2) { console.error('[intel] storage read', key, e); throw new Error('Storage did not answer. Nothing was changed, try again in a minute.'); }
      await new Promise(ok => { setTimeout(ok, 300 * (i + 1)); });
    }
  }
}
const loadKey = key => readKey(key).catch(EMPTY); // only for caches and for data that is shown, never before a save
let watcherCache = { at: 0, v: null };
async function loadWatcher() { // 10 minutes in memory: the free storage plan also counts reads
  if (Date.now() - watcherCache.at < 10 * 60e3) return watcherCache.v;
  const v = (await loadKey(WATCHER_KEY)).value;
  watcherCache = { at: Date.now(), v };
  return v;
}
let snapMemo = { at: 0, p: null }, cveWarm = null;
function cachedBuild() {
  cveWarm = cveWarm || loadKey(CVE_CACHE).then(r => intel.loadCveCache(r.value)); // CVE details survive cold starts
  if (snapMemo.p && Date.now() - snapMemo.at < 60e3) return snapMemo.p;
  snapMemo = { at: Date.now(), p: Promise.all([loadWatcher(), cveWarm]).then(([watcher]) => intel.build({ watcher }).then(snap => {
    snap.curated = CURATED.map(c => attackMeta(c, true));
    return snap;
  })) };
  snapMemo.p.catch(() => { snapMemo = { at: 0, p: null }; });
  return snapMemo.p;
}
// ───────────────────────── vendor advisories (10-min memo per instance; the alert job keeps the CVRF / CVE caches in Blob)
let advMemo = { at: 0, p: null }, advCacheLoaded = false;
function cachedAdvisories(force) {
  if (!force && advMemo.p && Date.now() - advMemo.at < 10 * 60e3) return advMemo.p;
  advMemo = { at: Date.now(), p: (async () => {
    if (!advCacheLoaded) { advisory.loadCache((await loadKey(ADV_CACHE)).value); advCacheLoaded = true; }
    const snap = await cachedBuild().catch(() => ({ items: [], attacks: [] }));
    const auItems = snap.items.filter(i => i.au);
    const r = await advisory.build({ auText: auItems.map(i => `${i.title} ${i.summary}`).join('\n'), auCves: new Set(auItems.flatMap(i => i.cves || [])),
      auItems: auItems.map(i => ({ text: `${i.title} ${i.summary}`, published: i.published })) });
    r.au = { news: auItems.slice(0, 30).map(i => ({ id: i.id, title: i.title, source: i.source, link: i.link, published: i.published, cves: i.cves || [], ai: i.ai || [] })),
      victims: (snap.attacks || []).filter(a => intel.AU_COUNTRY.test(a.country || '')).slice(0, 50) };
    return r;
  })() };
  advMemo.p.catch(() => { advMemo = { at: 0, p: null }; });
  return advMemo.p;
}
function advQuery(src) {
  const g = k => (src instanceof URLSearchParams ? src.get(k) : src[k]);
  const s = (k, d = '') => String(g(k) ?? d).slice(0, 200);
  return { vendor: s('vendor'), sev: s('sev', 'high'), days: s('days', '30'), from: s('from'), to: s('to'), q: s('q'), au: s('au'), kev: s('kev'),
    ai: s('ai'), oss: s('oss', '0'), ids: String(g('ids') || '').slice(0, 4000), label: s('label').slice(0, 60) };
}
async function advisoryDoc(q) {
  const r = await cachedAdvisories();
  const rows = advisory.filter(r.items, q).sort(advisory.order).slice(0, 150);
  if (!rows.length) throw new Error('No advisories match these filters');
  const meta = report.describe(rows, r.publishers, { au: !!+q.au, vendor: q.vendor, label: q.label });
  return { rows, meta, pdf: await report.advisoryPdf(rows, meta) };
}
async function mailAdvisory(to, q, intro) {
  const { rows, meta, pdf } = await advisoryDoc(q);
  const text = `${meta.title} – ${meta.subtitle}\n\n` + rows.map((r, i) => `${i + 1}. ${r.product || r.vendor} – ${r.vulnerability} – ${r.cves.join(', ') || r.ref} – CVSS ${r.cvss ?? 'n/a'} ${r.severity} – ${r.attack} – ${r.action}`).join('\n')
    + `\n\nReferences: ${meta.links.map(l => l.url).join(' ')}`;
  await auth.sendMail(to.join(','), `${meta.title}: ${meta.subtitle}`, text,
    (intro ? `<p style="font-family:Arial,Helvetica,sans-serif;color:#374151">${escH(intro)}</p>` : '') + report.advisoryHtml(rows, meta),
    [{ filename: meta.file, content: pdf, contentType: 'application/pdf' }]);
  return { rows: rows.length, file: meta.file, to };
}

// ───────────────────────── attacks (curated + every report that published IOCs)
const iocTotal = i => Object.values(i || {}).reduce((a, v) => a + v.length, 0);
function attackMeta(r, pinned) {
  return { id: r.id, pinned: !!pinned, kind: r.kind || '', title: r.title, link: r.link, source: r.source, published: r.published,
    hunts: r.hunts || matchHunts(r.title, `${r.summary || ''} ${(r.story || []).join(' ')}`), summary: intel._h.clip(String(r.summary || ''), 420), story: (r.story || []).slice(0, 2), actors: r.actors || [], cves: r.cves || [], ai: r.ai || [], au: !!r.au,
    iocCount: iocTotal(r.iocs), byType: Object.fromEntries(Object.entries(r.iocs || {}).map(([k, v]) => [k, v.length])) };
}
// Feed items that carry IOCs right now (so attacks show before the cron has stored them)
async function liveReports(wait = 2500) {
  const none = { items: [] }, snap = await Promise.race([cachedBuild().catch(() => none), new Promise(ok => { setTimeout(ok, wait, none); })]); // the stored reports never wait long for the feed
  return (snap.items || []).filter(it => it.iocCount > 0).map(it => ({ id: it.id, title: it.title, link: it.link, source: it.source, published: it.published,
    summary: String(it.summary || '').slice(0, 700), story: intel.storyOf(it.summary, 3), actors: it.actorNames || [], cves: (it.cves || []).slice(0, 20),
    ai: it.ai || [], au: !!it.au, hunts: it.hunts || [], techs: it.techs || [], iocs: it.iocs }));
}
async function allReports(store, wait) {
  const out = { ...(store.reports || {}) }, links = new Set(Object.values(out).map(r => r.link));
  for (const r of await liveReports(wait)) if (!out[r.id] && !links.has(r.link)) out[r.id] = r;
  return out;
}
// One report by id. A report too new to be stored is still in the feed, so a link or download on a cold server waits for it.
async function findReport(id) {
  const own = o => (Object.hasOwn(o, id) ? o[id] : null);
  return CURATED.find(c => c.id === id) || own((await shownStore()).reports) || own((await shownStore(20e3)).reports) || own(await allReports(await shownStore(), 40000));
}
const GONE = 'This report is no longer stored. Reports are kept for 90 days.';
function upsertReport(store, it) {
  const r = store.reports[it.id] || { id: it.id, first: Date.now(), iocs: {} };
  Object.assign(r, { title: it.title, link: it.link, source: it.source, published: it.published, summary: String(it.summary || '').slice(0, 700),
    actors: it.actorNames || [], cves: (it.cves || []).slice(0, 20), ai: it.ai || [], au: !!it.au, hunts: it.hunts || r.hunts, techs: it.techs || r.techs, last: Date.now() });
  const story = it.story && it.story.length ? it.story : intel.storyOf(it.summary, 3);
  if (story.length && (!r.story || story.length >= r.story.length)) r.story = story;
  for (const [k, v] of Object.entries(it.iocs || {})) r.iocs[k] = [...new Set([...(r.iocs[k] || []), ...v])].slice(0, 500);
  store.reports[it.id] = r;
}
const TYPE_KEY = Object.fromEntries(Object.entries({ ips: 'ipv4', ip6: 'ipv6', domains: 'domain', urls: 'url', sha256: 'sha256', sha1: 'sha1', md5: 'md5' }).map(([k, v]) => [v, k]));
function backfillReports(store) {
  const linked = new Set([...Object.values(store.reports).map(r => r.link), ...CURATED.map(c => c.link)]);
  const groups = {};
  for (const e of Object.values(store.iocs)) { const l = e.refs[0]; if (l && !linked.has(l)) (groups[l] = groups[l] || []).push(e); }
  for (const [l, es] of Object.entries(groups)) {
    const id = 'bf' + require('crypto').createHash('sha1').update(l).digest('hex').slice(0, 14);
    const iocs = {};
    es.forEach(e => { const k = TYPE_KEY[e.t]; if (k) (iocs[k] = iocs[k] || []).push(e.v); });
    store.reports[id] = { id, title: es[0].threat, link: l, source: es[0].src, published: Math.min(...es.map(e => e.first)), summary: '', story: [],
      actors: [], cves: [], ai: [], au: false, first: Math.min(...es.map(e => e.first)), last: Math.max(...es.map(e => e.last)), iocs };
  }
}
function pruneReports(store) {
  const keep = Object.values(store.reports).filter(r => Date.now() - (r.last || r.published) < IOC_TTL).sort((a, b) => b.published - a.published).slice(0, 400);
  store.reports = Object.fromEntries(keep.map(r => [r.id, r]));
}
function attackCsv(r) {
  const iso = t => new Date(t || Date.now()).toISOString().slice(0, 19) + 'Z';
  const rows = [];
  for (const [k, list] of Object.entries(r.iocs || {})) {
    const t = k === 'userAgents' ? 'user-agent' : IOC_TYPES[k]; if (!t) continue;
    for (const v of list) rows.push([v, t, r.title.slice(0, 160), r.source, r.link, iso(r.first || r.published), iso(r.last || r.published), `${r.title.slice(0, 120)} (${r.source})`]);
  }
  return ['IndicatorValue,IndicatorType,Threat,Source,Reference,FirstSeen,LastSeen,Description', ...rows.map(x => x.map(csvCell).join(','))].join('\r\n') + '\r\n';
}

const safeEq = (a, b) => { const c = require('crypto'); const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && c.timingSafeEqual(x, y); };

// ───────────────────────── IOC store (kept 90 days, exported as a Sentinel watchlist)
const IOC_TYPES = { ips: 'ipv4', ip6: 'ipv6', domains: 'domain', urls: 'url', sha256: 'sha256', sha1: 'sha1', md5: 'md5' };
function mergeIocs(store, iocs, meta) {
  let added = 0;
  const now = Date.now();
  for (const [k, list] of Object.entries(intel.cleanIocs(iocs))) {
    const type = IOC_TYPES[k]; if (!type) continue;
    for (const raw of list || []) {
      const v = String(raw).trim(); if (!v || v.length > 600) continue;
      const id = `${type}|${type === 'url' ? v : v.toLowerCase()}`;
      const e = store.iocs[id];
      if (e) { e.last = now; if (!e.refs.includes(meta.link) && e.refs.length < 5) e.refs.push(meta.link); }
      else { store.iocs[id] = { v: type === 'url' ? v : v.toLowerCase(), t: type, threat: meta.threat, src: meta.source, refs: [meta.link], first: now, last: now }; added++; }
    }
  }
  return added;
}
function pruneIocs(store) {
  const now = Date.now();
  let entries = Object.entries(store.iocs).filter(([, e]) => now - e.last < IOC_TTL);
  if (entries.length > IOC_MAX) entries = entries.sort((a, b) => b[1].last - a[1].last).slice(0, IOC_MAX);
  store.iocs = Object.fromEntries(entries);
}
const csvCell = x => { let s = String(x ?? '').replace(/[\r\n]+/g, ' '); if (/^[=+\-@\t]/.test(s) && !/^-?\d/.test(s)) s = s.replace(/^[=+\-@\t]+/, ''); return /[",]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
function iocCsv(store, { days = 30, type = '' } = {}) {
  const since = Date.now() - days * 864e5;
  const rows = Object.values(store.iocs).filter(e => e.last >= since && (!type || e.t === type)).sort((a, b) => b.last - a.last);
  const iso = t => new Date(t).toISOString().slice(0, 19) + 'Z';
  return ['IndicatorValue,IndicatorType,Threat,Source,Reference,FirstSeen,LastSeen,Description',
    ...rows.map(e => [e.v, e.t, e.threat, e.src, e.refs[0], iso(e.first), iso(e.last), `Published IOC (${e.src}) – ${e.threat}`].map(csvCell).join(','))].join('\r\n') + '\r\n';
}
/** The IOC store, without what older versions should not have kept (google.com, pastebin.com, blockchain values …). */
async function loadStore(read = loadKey) {
  const r = await read(IOC_KEY), store = r.value || {}, before = Object.keys(store.iocs || {}).length;
  store.iocs = store.iocs || {}; store.reports = store.reports || {};
  const by = {}; for (const e of Object.values(store.iocs)) { const k = TYPE_KEY[e.t]; if (k) (by[k] = by[k] || []).push(e.v); }
  const ok = new Set(); for (const [k, v] of Object.entries(intel.cleanIocs(by))) for (const x of v) ok.add(`${IOC_TYPES[k]}|${k === 'urls' ? x : x.toLowerCase()}`);
  store.iocs = Object.fromEntries(Object.entries(store.iocs).filter(([id]) => ok.has(id)));
  for (const [id, x] of Object.entries(store.reports)) { x.iocs = intel.cleanIocs(x.iocs); if (!iocTotal(x.iocs)) delete store.reports[id]; }
  return { value: store, etag: r.etag, cleaned: before - Object.keys(store.iocs).length };
}

let storeMemo = { at: 0, v: null };
/** The IOC store for display: 5 minutes in memory, and the last good copy when the storage does not answer. */
async function shownStore(maxAge = 5 * 60e3) {
  if (!storeMemo.v || Date.now() - storeMemo.at > maxAge) {
    try { storeMemo = { at: Date.now(), v: (await loadStore(readKey)).value }; } catch { if (!storeMemo.v) return (await loadStore(async () => EMPTY())).value; }
  }
  return storeMemo.v;
}

const loadState = () => readKey(STATE);
const saveState = (v, etag) => auth.kvPut(STATE, v, etag || undefined);

function readBody(req, limit = 32 * 1024) {
  return new Promise((resolve, reject) => {
    let d = '';
    req.on('data', c => { d += c; if (d.length > limit) { reject(new Error('Body too large')); req.destroy(); } });
    req.on('end', () => { try { resolve(d ? JSON.parse(d) : {}); } catch { reject(new Error('Invalid JSON')); } });
    req.on('error', reject);
  });
}
const escH = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// ───────────────────────── e-mail alerts
function alertHtml(cves, reports, intro, watch = []) {
  // Gmail hides everything after 102 KB, and half a query does not run: whole queries while there is room, and always a link to the query on the site
  let room = 80000 - (cves.length + reports.length + watch.length) * 1600;
  const query = (kql, hash) => {
    const q = escH(kql), fits = q.length < room; if (fits) room -= q.length + 300;
    return `<p style="margin:10px 0"><a href="${SITE}/#${hash}" style="display:inline-block;background:#2563eb;color:#fff;text-decoration:none;font-weight:600;border-radius:8px;padding:8px 14px">Open the hunting query</a></p>${fits ? `<div style="color:#6b7280;font-size:12px">Or copy it from here into Sentinel, Logs. It covers the last 7 days.</div><pre style="background:#f4f6f9;color:#1f2937;border:1px solid #e5e7eb;padding:10px;border-radius:8px;font-size:11px;white-space:pre-wrap;word-break:break-word;overflow-wrap:anywhere">${q}</pre>` : ''}`;
  };
  const cveBlocks = cves.map(c => `<div style="border:1px solid #e5e7eb;border-radius:10px;padding:12px;margin:12px 0">
    <div style="font-size:16px;font-weight:700"><a href="https://nvd.nist.gov/vuln/detail/${escH(c.cve)}">${escH(c.cve)}</a> <span style="color:#dc2626">${escH(c.priority)}</span> ${c.kev ? '<span style="background:#dc2626;color:#fff;border-radius:4px;padding:0 6px;font-size:11px">CISA KEV</span>' : ''}</div>
    <div style="color:#374151">${escH(c.vendor || '')} ${escH(c.product || '')}</div>
    <div style="color:#6b7280;font-size:12px">CVSS ${escH(c.cvss ?? 'n/a')} · EPSS ${c.epss != null ? (c.epss * 100).toFixed(1) + '%' : 'n/a'} · exploitation ${escH(c.exploitation || 'n/a')} · PoCs ${(c.pocs || []).length} · sources: ${escH((c.sources || []).join(', '))}</div>
    <p style="color:#111827">${escH((c.description || '').slice(0, 500))}</p>
    ${query(intel.cveKql(c), `cve/${c.cve}`)}</div>`).join('');
  const repBlocks = reports.map(r => `<div style="border:1px solid #e5e7eb;border-radius:10px;padding:12px;margin:12px 0">
    <div style="font-size:15px;font-weight:700"><a href="${escH(r.link)}">${escH(r.title)}</a></div>
    <div style="color:#6b7280;font-size:12px">${escH(r.source)} · ${r.iocCount} IOCs ${r.cves && r.cves.length ? '· ' + escH(r.cves.join(', ')) : ''}</div>
    <p>${escH(r.summary || '')}</p>${query(intel.storyKql({ ...r, hunts: [] }), `attack/${encodeURIComponent(r.id)}`)}</div>`).join('');
  return `<div style="font-family:Segoe UI,Arial,sans-serif;max-width:900px">
    <h2 style="margin:0">🛰️ Threat Intel alert</h2><p style="color:#4b5563">${escH(intro)} <a href="${SITE}/#intel">Open the live feed</a></p>
    ${cves.length ? `<h3>New priority-1 vulnerabilities (${cves.length})</h3>${cveBlocks}` : ''}
    ${reports.length ? `<h3>New threat reports with IOCs (${reports.length})</h3>${repBlocks}` : ''}
    ${watch.length ? `<h3>Threats Watcher (Kali) – high-impact trends (${watch.length})</h3>${watch.map(x => `<div style="border:1px solid #e5e7eb;border-radius:10px;padding:12px;margin:12px 0">
      <div style="font-size:15px;font-weight:700">${escH(x.keywords)} <span style="color:#dc2626">${escH(x.alert)}/10</span> <span style="color:#6b7280;font-size:12px">${escH(x.impact)} · ${escH(x.sectors)}</span></div>
      <p>${escH(x.text)}</p><div style="color:#6b7280;font-size:12px">${escH(x.why)}</div>
      <div style="font-size:12px"><a href="${SITE}/#intel">Open Threat intel for the hunting query</a></div></div>`).join('')}` : ''}
    <p style="color:#9ca3af;font-size:11px">You get this because you subscribed on the SOC Threat Scanner. Unsubscribe in the Threat Intel tab.</p></div>`;
}
const alertText = (cves, reports, watch = []) => [
  ...watch.map(x => `Threats Watcher: ${x.keywords} – alert ${x.alert}/10 (${x.impact})\n${x.text}`),
  ...cves.map(c => `${c.cve} [${c.priority}] ${c.vendor || ''} ${c.product || ''} – CVSS ${c.cvss ?? 'n/a'}, KEV ${c.kev ? 'yes' : 'no'}\n${(c.description || '').slice(0, 300)}`),
  ...reports.map(r => `${r.title} (${r.source}, ${r.iocCount} IOCs)\n${r.link}`),
].join('\n\n') + `\n\nLive feed and KQL: ${SITE}/#intel`;

const noMail = m => String(m || '').replace(/[^\s<>"']+@[^\s<>"']+/g, '(address)').slice(0, 200); // the answer of the job is public
let lastCheck = 0; // on this server; the stored time is only as new as the last save
/** Runs every hour. The free storage plan allows 2,000 saves in 30 days and then locks the store for 30 days, team sign-in included.
    So a check without news saves nothing, and what it read is read again next time. Everything else is saved twice a day. */
async function runCron(req) {
  const authed = CRON_SECRET && (req.headers.authorization === `Bearer ${CRON_SECRET}`), tooSoon = t => !authed && Date.now() - t < 4 * 60e3;
  if (tooSoon(lastCheck)) return { skipped: 'ran less than 4 min ago' };
  const st = await loadState();
  const state = st.value || { subscribers: [], cves: {}, items: {}, lastRun: 0, armed: false };
  const savedRun = state.lastRun || 0;
  if (tooSoon(savedRun)) return { skipped: 'ran less than 4 min ago' };
  lastCheck = Date.now();
  snapMemo = { at: 0, p: null };
  const snap = await cachedBuild();
  // read the full article of new threat reports (RSS summaries rarely carry the IOC list)
  state.read = state.read || {};
  const THREATY = /malware|ransomware|campaign|indicators?|IOCs?|backdoor|\bAPT|phishing|botnet|stealer|loader|\bRAT\b|exploit|threat actor|C2|infrastructure|trojan|wiper|espionage/i;
  const hosts = new Set(intel.ARTICLE_HOSTS);
  const okHost = l => { try { const h = new URL(l).hostname.replace(/^www\./, ''); return [...hosts].some(a => h === a || h.endsWith('.' + a)); } catch { return false; } };
  const toRead = snap.items.filter(i => (i.type === 'research' || i.type === 'news') && !state.read[i.id] && okHost(i.link) &&
    (i.type === 'research' || THREATY.test(`${i.title} ${i.summary}`))).slice(0, state.armed ? 12 : 25);
  let pi = 0;
  await Promise.all(Array.from({ length: 4 }, async () => {
    while (pi < toRead.length) {
      const it = toRead[pi++];
      state.read[it.id] = Date.now();
      try {
        const a = await intel.article(it.link, it.title);
        if (a.iocCount > (it.iocCount || 0)) Object.assign(it, { iocs: a.iocs, iocCount: a.iocCount });
        it.hunts = [...new Set([...(it.hunts || []), ...a.hunts])].slice(0, 6); if (a.techs.length) it.techs = a.techs;
        it.story = intel.storyOf(a.text);
      } catch { /* unreachable article */ }
    }
  }));
  const ist = await loadStore(readKey);
  const store = ist.value, reportsBefore = Object.keys(store.reports).length;
  let iocAdded = 0;
  for (const it of snap.items) if (it.iocCount) { iocAdded += mergeIocs(store, it.iocs, { threat: it.title.slice(0, 160), source: it.source, link: it.link }); upsertReport(store, it); }
  for (const c of CURATED) iocAdded += mergeIocs(store, { ips: c.iocs.ips, domains: c.iocs.domains, urls: c.iocs.urls, sha256: c.iocs.sha256 }, { threat: c.title.slice(0, 160), source: c.source.slice(0, 80), link: c.link });
  pruneIocs(store); backfillReports(store); pruneReports(store);
  const now = Date.now();
  const newCves = snap.cves.filter(c => c.priority === 'P1' && !state.cves[c.cve]);
  const newReports = snap.items.filter(i => i.iocCount >= 3 && !state.items[i.id]);
  // Threats Watcher AI summaries rated Critical (9-10/10; Gemini rates most items 8)
  state.watch = state.watch || {}; state.adv = state.adv || {};
  const w = await loadWatcher();
  const newWatch = ((w && w.summaries) || []).filter(x => x.alert >= 9 && x.id && !state.watch[x.id]).slice(0, 5);
  // vendor advisories: new Critical / actively-exploited ones (≤3 days old)
  let newAdv = [], advError = null;
  try {
    const adv = await cachedAdvisories(true);
    newAdv = adv.items.filter(a => (a.severity === 'Critical' || a.exploited) && (a.publisher !== 'GitHub' || a.ai) && now - a.published < 3 * 864e5 && !state.adv[a.id]);
  } catch (e) { advError = noMail(e.message || e); }
  const due = now - (state.kept || 0) > 12 * 36e5;
  if (!newCves.length && !newReports.length && !newWatch.length && !newAdv.length && toRead.length < 5 && !due)
    return { news: 0, saved: false, articlesRead: toRead.length, buildMs: snap.ms, advError };
  if (iocAdded || ist.cleaned || Object.keys(store.reports).length !== reportsBefore || due) {
    store.updated = now;
    try { await auth.kvPut(IOC_KEY, store, ist.etag || undefined); } catch { await auth.kvPut(IOC_KEY, store); }
    storeMemo = { at: now, v: store };
  }
  if (due) {
    state.kept = now;
    if (intel.cveCacheNew()) await auth.kvPut(CVE_CACHE, intel.exportCveCache()).catch(() => {});
    if (advisory.cacheDirty()) await auth.kvPut(ADV_CACHE, advisory.exportCache()).catch(() => {});
  }
  newCves.forEach(c => { state.cves[c.cve] = now; });
  newReports.forEach(i => { state.items[i.id] = now; });
  newWatch.forEach(x => { state.watch[x.id] = now; });
  newAdv.forEach(a => { state.adv[a.id] = now; });
  for (const [m, days] of [[state.cves, 30], [state.items, 30], [state.read, 30], [state.watch, 30], [state.adv, 60]]) for (const [k, t] of Object.entries(m)) if (now - t > days * 864e5) delete m[k];
  const { armed, advArmed } = state;
  Object.assign(state, { armed: true, advArmed: true, lastRun: now }); // the first run only records the backlog
  // claim first, then send: when two runs overlap only one of them can save, so nobody gets the same alert twice
  try { await saveState(state, st.etag); } catch (e) {
    if ((((await loadState()).value || {}).lastRun || 0) > savedRun) return { skipped: 'another run saved first' };
    throw e; // not an overlap: fail loudly (GitHub reports the failed run), because no alert is sent before it is saved
  }
  const to = [...new Set([...(state.subscribers || []), ...ALERT_TO])];
  let mailed = 0, error = null, advMailed = 0;
  if (armed && to.length && (newCves.length || newReports.length || newWatch.length) && auth.MAILER) {
    const subj = [newCves.length && `${newCves.length} new P1 CVE${newCves.length > 1 ? 's' : ''} (${newCves.slice(0, 3).map(c => c.cve).join(', ')})`,
      newReports.length && `${newReports.length} new IOC report${newReports.length > 1 ? 's' : ''}`,
      newWatch.length && `Threats Watcher: ${newWatch.slice(0, 2).map(x => x.keywords).join(', ')}`].filter(Boolean).join(' + ');
    try {
      await auth.sendMail(to.join(','), `🛰️ Threat intel: ${subj}`, alertText(newCves, newReports, newWatch),
        alertHtml(newCves, newReports, `Detected ${new Date().toUTCString()}.`, newWatch));
      mailed = to.length;
    } catch (e) { error = noMail(e.message) || 'mail failed'; newCves.forEach(c => { delete state.cves[c.cve]; }); newReports.forEach(i => { delete state.items[i.id]; }); newWatch.forEach(x => { delete state.watch[x.id]; }); }
  }
  if (advArmed && newAdv.length && to.length && auth.MAILER) {
    const au = newAdv.filter(a => a.au).length;
    try {
      await mailAdvisory(to, { ids: newAdv.map(a => a.id).join(',') },
        `${newAdv.length} new critical / actively exploited advisor${newAdv.length > 1 ? 'ies' : 'y'}${au ? ` (${au} relevant to Australia)` : ''} detected ${new Date().toUTCString()}. Hunting query for each one: ${SITE}/#intel/adv`);
      advMailed = to.length;
    } catch (e) { advError = noMail(e.message) || 'mail failed'; newAdv.forEach(a => { delete state.adv[a.id]; }); }
  }
  if (error || (advError && advArmed && newAdv.length)) await saveState(state).catch(() => {}); // mail failed: forget the claim, the next run tries again
  return { newCves: newCves.map(c => c.cve), newReports: newReports.map(i => i.title), newWatch: newWatch.map(x => x.keywords),
    articlesRead: toRead.length, iocAdded, iocTotal: Object.keys(store.iocs).length, reports: Object.keys(store.reports).length, mailed, recipients: to.length, error, buildMs: snap.ms,
    newAdvisories: newAdv.map(a => `${a.vendor}: ${a.product} ${a.cves[0] || a.ref}`), advMailed, advError };
}

async function setSubscription(email, on) {
  for (let attempt = 0; attempt < 3; attempt++) {
    const st = await loadState();
    const state = st.value || { subscribers: [], cves: {}, items: {}, lastRun: 0, armed: false };
    const set = new Set(state.subscribers || []);
    on ? set.add(email) : set.delete(email);
    state.subscribers = [...set];
    try { await saveState(state, st.etag); return state; } catch (e) { if (attempt === 2) throw e; }
  }
}

// ───────────────────────── Claude: tailored Sentinel hunt / rule
const aiHits = new Map(); // email → timestamps (per warm instance; cost guard)
function aiLimited(email, max = 20, windowMs = 3600e3) {
  const now = Date.now(), arr = (aiHits.get(email) || []).filter(t => now - t < windowMs);
  if (arr.length >= max) return true;
  arr.push(now); aiHits.set(email, arr); return false;
}
const AI_SCHEMA = {
  type: 'object', additionalProperties: false,
  required: ['title', 'summary', 'severity', 'tactics', 'techniques', 'query', 'what_it_detects', 'false_positives', 'tuning'],
  properties: {
    title: { type: 'string' }, summary: { type: 'string' },
    severity: { type: 'string', enum: ['High', 'Medium', 'Low', 'Informational'] },
    tactics: { type: 'array', items: { type: 'string' } }, techniques: { type: 'array', items: { type: 'string' } },
    query: { type: 'string' },
    what_it_detects: { type: 'array', items: { type: 'string' } },
    false_positives: { type: 'string' }, tuning: { type: 'string' },
  },
};
const AI_SYSTEM = `You are a senior Microsoft Sentinel detection engineer for an MSSP SOC. You write ONE KQL query per threat:
a single "union isfuzzy=true" of sections, each section projected to the same columns
Severity, Section, Host, Account, IP, Indicator, Events, FirstSeen, LastSeen, Technique, Detail — then sort High first.
Severity is High, Medium, Low or Informational; Technique is the MITRE ATT&CK ID; Indicator is the IOC or artefact that matched. Use "" where a table has no such value.
Start with: let lookback = 7d;      // analytics rule: 1h
Use only these tables and columns (they exist in the client workspaces; isfuzzy skips tables a client lacks):
- SecurityEvent (EventID, Computer, Account, AccountName, TargetUserName, SubjectUserName, IpAddress, LogonType, CommandLine, NewProcessName, ParentProcessName, Process)
- WindowsEvent (EventID, Computer, EventData)
- DeviceProcessEvents (DeviceName, AccountName, FileName, FolderPath, SHA256, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessParentFileName)
- DeviceFileEvents (DeviceName, ActionType, FileName, FolderPath, SHA256, FileOriginUrl, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine)
- DeviceNetworkEvents (DeviceName, ActionType, RemoteIP, RemotePort, RemoteUrl, LocalIP, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine)
- DeviceRegistryEvents (DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine)
- DeviceImageLoadEvents (DeviceName, FileName, FolderPath, SHA256, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine)
- DeviceEvents (DeviceName, ActionType, AccountName, FileName, ProcessCommandLine, RemoteIP, RemoteUrl, AdditionalFields, InitiatingProcessFileName, InitiatingProcessCommandLine)
- DeviceTvmSoftwareVulnerabilities (CveId, DeviceName, SoftwareVendor, SoftwareName, SoftwareVersion) – Defender portal only
- SigninLogs / AADNonInteractiveUserSignInLogs (UserPrincipalName, IPAddress, AppDisplayName, ResultType, UserAgent, Location)
- AuditLogs (OperationName, InitiatedBy, TargetResources, Result)
- OfficeActivity (Operation, UserId, ClientIP, OfficeWorkload, Parameters)
- AzureActivity (OperationNameValue, Caller, CallerIpAddress, ActivityStatusValue, _ResourceId)
- CloudAppEvents (Application, ActionType, AccountDisplayName, IPAddress, UserAgent, RawEventData)
- EmailEvents (SenderFromAddress, SenderFromDomain, SenderIPv4, RecipientEmailAddress, Subject, DeliveryAction, NetworkMessageId), EmailUrlInfo (Url, UrlDomain, NetworkMessageId)
- CommonSecurityLog (FortiGate/CEF: DeviceVendor, DeviceProduct, DeviceName, Activity, DeviceAction, SourceIP, DestinationIP, DestinationPort, RequestURL, AdditionalExtensions, Message)
- Syslog (Computer, HostIP, ProcessName, SyslogMessage), DnsEvents (Computer, ClientIP, Name, IPAddresses)
- W3CIISLog (cIP, csMethod, csUriStem, csUriQuery, csUserAgent, csHost, scStatus, Computer)
- CloudflareV2_CL (ClientIP, ClientRequestHost, ClientRequestMethod, ClientRequestPath, ClientRequestURI, ClientRequestUserAgent, EdgeResponseStatus, SecurityActions)
- SecurityAlert (AlertName, Description, ProductName, CompromisedEntity, Entities, ExtendedProperties)
- ThreatIntelIndicators (ObservableKey, ObservableValue, Confidence, IsActive, Revoked, ValidUntil, Data)
Rules: prefer exact artefacts from the reporting (exploit URI paths, parameters, user agents, file names, child processes,
registry keys, IOCs) over generic behaviour; every section filters TimeGenerated > ago(lookback); scStatus in W3CIISLog is text, so compare it with "200"; never invent IOCs;
escape regexes for KQL verbatim strings (@"...") correctly; keep it runnable as-is.`;

async function aiRule(body) {
  const Anthropic = require('@anthropic-ai/sdk');
  const client = new (Anthropic.default || Anthropic)();
  let context = '';
  if (body.cve) {
    const c = await intel.cveDetail(String(body.cve).toUpperCase(), String(body.context || '').slice(0, 2000));
    context += `<vulnerability>\n${JSON.stringify({ cve: c.cve, description: c.description, vendor: c.vendor, product: c.product, cvss: c.cvss, vector: c.vector, cwe: c.cwe, kev: !!c.kev, exploitation: c.exploitation, epss: c.epss, pocs: (c.pocs || []).map(p => p.url) }, null, 1)}\n</vulnerability>\n`;
  }
  const links = [...(Array.isArray(body.links) ? body.links : []), body.link].filter(Boolean).slice(0, 3);
  for (const l of links) {
    try { const a = await intel.article(String(l)); context += `<report url="${a.link}">\n${a.text.slice(0, 25000)}\n</report>\n`; } catch { /* skip */ }
  }
  if (!context) throw new Error('Nothing to analyse');
  const resp = await client.beta.messages.create({
    model: 'claude-opus-5-5',
    max_tokens: 16000,
    betas: ['server-side-fallback-2026-07-01'],
    fallbacks: 'default',
    system: AI_SYSTEM,
    output_config: { effort: 'medium', format: { type: 'json_schema', schema: AI_SCHEMA } },
    messages: [{ role: 'user', content: `${context}\nWrite the combined Sentinel hunting query for this threat${body.title ? ` ("${String(body.title).slice(0, 200)}")` : ''}.` }],
  });
  if (resp.stop_reason === 'refusal') throw new Error('Claude declined this request');
  if (resp.stop_reason === 'max_tokens') throw new Error('Response was cut off – try again');
  const text = resp.content.filter(b => b.type === 'text').map(b => b.text).join('');
  return { ...JSON.parse(text), model: resp.model };
}

// ───────────────────────── Attack Surface Management findings (team-shared, private Blob)
const asmTxt = (v, n) => String(v ?? '').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').trim().slice(0, n);
const asmPick = (v, list, def) => list.find(x => x.toLowerCase() === String(v || '').trim().toLowerCase()) || def;
function asmClean(f) {
  const sevIn = String(f.severity || f.risk || '').split(/[\s(]/)[0];
  return {
    id: asmTxt(f.id, 40), found: asmTxt(f.found, 20), asset: asmTxt(f.asset, 300), exposure: asmTxt(f.exposure, 500),
    severity: asmPick(sevIn, ASM_SEV, 'Medium'), evidence: asmTxt(f.evidence, 2000), remediation: asmTxt(f.remediation, 2000),
    owner: asmTxt(f.owner, 120), due: asmTxt(f.due, 20), status: asmPick(f.status, ASM_STATUS, 'Open'),
    source: asmTxt(f.source, 120), notes: asmTxt(f.notes, 2000),
  };
}
function asmNextId(list) {
  const n = Math.max(0, ...list.map(f => parseInt((/^ASM-(\d+)$/.exec(f.id) || [])[1], 10) || 0));
  return 'ASM-' + String(n + 1).padStart(3, '0');
}
async function asmUpdate(email, body) {
  for (let attempt = 0; attempt < 3; attempt++) {
    const cur = await readKey(ASM_KEY);
    const st = cur.value || { scan: {}, findings: [] };
    const now = Date.now();
    if (body.op === 'scan') {
      const s = body.scan || {};
      st.scan = { started: asmTxt(s.started, 20), tool: asmTxt(s.tool, 120), scope: asmTxt(s.scope, 1000), notes: asmTxt(s.notes, 2000) };
    } else if (body.op === 'delete') {
      st.findings = st.findings.filter(f => f.id !== String(body.id || ''));
    } else if (body.op === 'upsert' || body.op === 'import') {
      const incoming = (body.op === 'import' ? (Array.isArray(body.findings) ? body.findings : []) : [body.finding || {}]).slice(0, 500).map(asmClean)
        .filter(f => f.asset || f.exposure);
      if (!incoming.length) throw new Error('Bad finding: give at least an asset or an exposure');
      if (body.op === 'import' && body.replace) st.findings = [];
      for (const f of incoming) {
        const i = f.id ? st.findings.findIndex(x => x.id === f.id) : -1;
        if (i >= 0) st.findings[i] = { ...st.findings[i], ...f, updatedBy: email, updatedAt: now };
        else st.findings.push({ ...f, id: f.id || asmNextId(st.findings), createdBy: email, createdAt: now, updatedBy: email, updatedAt: now });
      }
      if (st.findings.length > 1000) throw new Error('Bad finding: limit of 1000 findings reached');
    } else throw new Error('Bad op');
    st.updatedBy = email; st.updatedAt = now;
    try { await auth.kvPut(ASM_KEY, st, cur.etag || undefined); return st; } catch (e) { if (attempt === 2) throw e; }
  }
}

// ───────────────────────── router
module.exports = async (req, res) => {
  const u = new URL(req.url, 'https://local');
  const p = u.searchParams.get('__p') || u.pathname;
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type,Authorization');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  const send = (code, body, cache = 'no-store') => {
    res.statusCode = code;
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Cache-Control', cache);
    res.end(JSON.stringify(body));
  };
  if (req.method === 'OPTIONS') { res.statusCode = 204; return res.end(); }
  try {
    if (p === '/api/intel/feed') {
      const { _actorIocs, ...snap } = await cachedBuild();
      return send(200, snap, 'public, max-age=20, s-maxage=60, stale-while-revalidate=86400'); // an old copy at once, the page asks again for the fresh one
    }
    if (p === '/api/intel/watcher' && req.method === 'POST') {
      if (!WATCHER_SECRET || !safeEq(req.headers.authorization || '', `Bearer ${WATCHER_SECRET}`)) return send(401, { error: 'Unauthorized' });
      const w = intel.cleanWatcher(await readBody(req, 1024 * 1024)), old = await loadWatcher(), known = new Set(((old && old.summaries) || []).map(x => x.id));
      // the VM sends every 5 minutes: save every 3 hours (see runCron), and at once for a new critical summary
      const save = !old || w.pushedAt - old.pushedAt > 3 * 36e5 || w.summaries.some(x => x.alert >= 9 && !known.has(x.id));
      if (save) { await auth.kvPut(WATCHER_KEY, w); watcherCache = { at: Date.now(), v: w }; }
      return send(200, { ok: true, saved: save, words: w.words.length, summaries: w.summaries.length });
    }
    if (p === '/api/intel/keyword') {
      const word = String(u.searchParams.get('w') || '').trim(), k = word.toLowerCase();
      const snap = await cachedBuild();
      const w = ((snap.watcher || { words: [] }).words.find(x => x.name.toLowerCase() === k)) || {};
      const a = snap.actors.find(x => x.name.toLowerCase() === k);
      const meta = { urls: w.urls || [], ...(a ? { kind: a.kind, origin: a.origin, cves: a.cves, iocs: snap._actorIocs[k] || {} } : {}) };
      return send(200, { word: a ? a.name : word, actor: a || null, meta }, 'public, s-maxage=120');
    }
    if (p === '/api/intel/advisories') {
      const r = await cachedAdvisories();
      return send(200, r, 'public, max-age=60, s-maxage=300, stale-while-revalidate=1800');
    }
    if (p === '/api/intel/advisory.pdf') {
      const { meta, pdf } = await advisoryDoc(advQuery(u.searchParams));
      res.statusCode = 200;
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', `${u.searchParams.get('inline') ? 'inline' : 'attachment'}; filename="${meta.file.replace(/–/g, '-').replace(/[^\w .()-]/g, '')}"; filename*=UTF-8''${encodeURIComponent(meta.file)}`);
      res.setHeader('Cache-Control', 'public, s-maxage=300');
      return res.end(pdf);
    }
    if (p === '/api/intel/attack') {
      const r = await findReport(String(u.searchParams.get('id') || ''));
      if (!r) return send(404, { error: GONE });
      return send(200, { ...r, pinned: !!r.pinned, iocCount: iocTotal(r.iocs), hunts: attackMeta(r).hunts }, 'public, s-maxage=120');
    }
    if (p === '/api/intel/iocs' || p === '/api/intel/iocs.csv') {
      const store = await shownStore();
      if (p.endsWith('.csv') && u.searchParams.get('attack')) {
        const r = await findReport(u.searchParams.get('attack'));
        if (!r) return send(404, { error: GONE });
        res.statusCode = 200;
        res.setHeader('Content-Type', 'text/csv; charset=utf-8');
        res.setHeader('Content-Disposition', `attachment; filename="IOC_${String(r.title).replace(/[^\w]+/g, '_').slice(0, 50)}.csv"`);
        res.setHeader('Cache-Control', 'public, s-maxage=120');
        return res.end(attackCsv(r));
      }
      if (p.endsWith('.csv')) {
        const days = Math.min(90, Math.max(1, parseInt(u.searchParams.get('days'), 10) || 30));
        const type = Object.values(IOC_TYPES).includes(u.searchParams.get('type')) ? u.searchParams.get('type') : '';
        res.statusCode = 200;
        res.setHeader('Content-Type', 'text/csv; charset=utf-8');
        res.setHeader('Content-Disposition', `attachment; filename="${WATCHLIST}${type ? '_' + type : ''}_${days}d.csv"`);
        res.setHeader('Cache-Control', 'public, s-maxage=120');
        return res.end(iocCsv(store, { days, type }));
      }
      const all = Object.values(store.iocs);
      const byType = {}; all.forEach(e => { byType[e.t] = (byType[e.t] || 0) + 1; });
      return send(200, { updated: store.updated || null, total: all.length, byType, watchlist: WATCHLIST,
        last24h: all.filter(e => Date.now() - e.first < 864e5).length,
        recent: all.sort((a, b) => b.first - a.first).slice(0, 300).map(e => ({ v: e.v, t: e.t, threat: e.threat, src: e.src, ref: e.refs[0], first: e.first, last: e.last })),
        attacks: [...CURATED.map(c => attackMeta(c, true)), ...Object.values(await allReports(store)).sort((a, b) => b.published - a.published).slice(0, 200).map(r => attackMeta(r))] },
        'public, s-maxage=120');
    }
    if (p === '/api/intel/cve') return send(200, await intel.cveDetail(String(u.searchParams.get('id') || '').toUpperCase()), 'public, s-maxage=3600, stale-while-revalidate=86400');
    if (p === '/api/intel/article') {
      const a = await intel.article(u.searchParams.get('url') || '', u.searchParams.get('title') || '');
      delete a.text;
      return send(200, a, 'public, s-maxage=3600, stale-while-revalidate=86400');
    }
    if (p === '/api/intel/config') return send(200, { ai: AI_KEY, mail: !!auth.MAILER, signIn: auth.enabled, alertTo: ALERT_TO.length, cloudflare: cloudflare.configured() });
    if (p === '/api/intel/cron') return send(200, await runCron(req));

    const who = auth.readToken(req);
    if (p === '/api/intel/subscription') {
      if (!who) return send(401, { error: 'Sign in first' });
      const st = await loadState();
      return send(200, { subscribed: ((st.value && st.value.subscribers) || []).includes(who.email), email: who.email });
    }
    if (p === '/api/intel/subscribe' && req.method === 'POST') {
      if (!who) return send(401, { error: 'Sign in first' });
      const { on } = await readBody(req);
      await setSubscription(who.email, !!on);
      if (on && auth.MAILER) {
        const snap = await cachedBuild();
        const p1 = snap.cves.filter(c => c.priority === 'P1').slice(0, 5);
        await auth.sendMail(who.email, '🛰️ Threat intel alerts are on', alertText(p1, []),
          alertHtml(p1, [], 'You are subscribed. From now on you get an e-mail whenever a new priority-1 CVE or a threat report with IOCs appears. These are the current top P1 threats:'));
      }
      return send(200, { subscribed: !!on, email: who.email });
    }
    if (p === '/api/intel/advisory/mail' && req.method === 'POST') {
      if (!who) return send(401, { error: 'Sign in to e-mail advisories' });
      if (!auth.MAILER) return send(503, { error: 'E-mail is not configured on the server' });
      if (aiLimited('mail:' + who.email, 15)) return send(429, { error: 'Too many e-mails – try later' });
      const body = await readBody(req);
      const extra = (Array.isArray(body.to) ? body.to : String(body.to || '').split(/[,;\s]+/)).map(auth.normEmail).filter(e => e && auth.emailAllowed(e)).slice(0, 10);
      return send(200, await mailAdvisory([...new Set([who.email, ...extra])], advQuery(body), body.note ? String(body.note).slice(0, 500) : ''));
    }
    if (p === '/api/intel/asm') {
      if (!who) return send(401, { error: 'Sign in to see ASM findings' });
      if (req.method === 'POST') {
        if (aiLimited('asm:' + who.email, 120)) return send(429, { error: 'Too many changes – try later' });
        return send(200, await asmUpdate(who.email, await readBody(req, 512 * 1024)));
      }
      return send(200, (await readKey(ASM_KEY)).value || { scan: {}, findings: [] });
    }
    if (p === '/api/intel/cloudflare') {
      if (!who) return send(401, { error: 'Sign in to see Cloudflare trends' });
      const r = await cloudflare.trends(parseInt(u.searchParams.get('hours'), 10) || 24);
      return send(200, { ...r, kql: cloudflare.KQL });
    }
    if (p === '/api/intel/ai' && req.method === 'POST') {
      if (!who) return send(401, { error: 'Sign in to use AI rule writing' });
      if (!AI_KEY) return send(503, { error: 'AI is not configured (ANTHROPIC_API_KEY missing on the server)' });
      if (aiLimited(who.email)) return send(429, { error: 'Too many AI requests – try later' });
      return send(200, await aiRule(await readBody(req)));
    }
    return send(404, { error: 'Not found' });
  } catch (e) {
    console.error('[intel]', e);
    const msg = /No advisories match|Unknown attack|Bad CVE|Bad finding|Bad op|Bad URL|Bad keyword|Source not allowed|Nothing to analyse|declined|cut off|Invalid JSON|Body too large|Storage did not answer/.test(e.message) ? e.message : 'Server error'; // details stay in the server log
    if (!res.writableEnded) send(/^(Source not allowed|Bad|No advisories match)/.test(e.message) ? 400 : /^Unknown attack/.test(e.message) ? 404 : /^Storage/.test(e.message) ? 503 : 500, { error: msg });
  }
};
module.exports._t = { iocCsv, mergeIocs, attackCsv, alertHtml, advisoryDoc, cachedAdvisories, backfillReports, upsertReport }; // for local tests
