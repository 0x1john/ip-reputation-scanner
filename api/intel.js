'use strict';
// Threat-intel feed API. Routes /api/intel/* are rewritten here (see vercel.json).
//   GET  /api/intel/feed                 live snapshot (CDN-cached 60 s)
//   GET  /api/intel/cve?id=CVE-…         one CVE + hunting KQL
//   GET  /api/intel/article?url=&title=  full article → IOCs + hunting KQL (known security publishers only)
//   GET  /api/intel/config               which optional features are on
//   GET  /api/intel/subscription         (signed in) am I subscribed to e-mail alerts?
//   POST /api/intel/subscribe {on}       (signed in) subscribe / unsubscribe
//   GET  /api/intel/cron                 poll + e-mail new P1 CVEs and new IOC reports (scheduler)
//   POST /api/intel/ai {cve|link,title}  (signed in) Claude writes a tailored Sentinel hunt/rule
//   POST /api/intel/watcher              Threats Watcher push from the Kali bridge (Bearer WATCHER_PUSH_SECRET)
//   GET  /api/intel/keyword?w=           hunting KQL for a Threats Watcher trending word
//   GET  /api/intel/iocs                 kept IOC store: counts, recent IOCs, watchlist rule KQL
//   GET  /api/intel/iocs.csv?days=&type= Sentinel watchlist CSV (SearchKey = IndicatorValue)
const intel = require('../intel');
const auth = require('../auth');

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

async function loadKey(key) {
  try { const r = await auth.kvGet(key); if (r) return r; } catch { /* not found */ }
  return { value: null, etag: null };
}
let watcherCache = { at: 0, v: null };
async function loadWatcher() {
  if (Date.now() - watcherCache.at < 30e3) return watcherCache.v;
  const v = (await loadKey(WATCHER_KEY)).value;
  watcherCache = { at: Date.now(), v };
  return v;
}
let snapMemo = { at: 0, p: null };
function cachedBuild() {
  if (snapMemo.p && Date.now() - snapMemo.at < 60e3) return snapMemo.p;
  snapMemo = { at: Date.now(), p: loadWatcher().then(watcher => intel.build({ watcher }).then(snap => { if (watcher) snap.watcher = watcher; return snap; })) };
  snapMemo.p.catch(() => { snapMemo = { at: 0, p: null }; });
  return snapMemo.p;
}
const safeEq = (a, b) => { const c = require('crypto'); const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && c.timingSafeEqual(x, y); };

// ───────────────────────── IOC store (kept 90 days, exported as a Sentinel watchlist)
const IOC_TYPES = { ips: 'ipv4', domains: 'domain', urls: 'url', sha256: 'sha256', sha1: 'sha1', md5: 'md5' };
function mergeIocs(store, iocs, meta) {
  let added = 0;
  const now = Date.now();
  for (const [k, list] of Object.entries(iocs || {})) {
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
/** One combined rule over every table, driven by the TI_FEED_IOC watchlist (re-uses the IOC hunt legs). */
function watchlistRule() {
  const base = intel.iocKql({ ips: ['0.0.0.0'], domains: ['x.invalid'], sha256: ['0'.repeat(64)] }, `${WATCHLIST} watchlist (Threat Intel tab → IOC store → CSV)`);
  const wl = t => `toscalar(_GetWatchlist('${WATCHLIST}') | where IndicatorType ${t} | summarize make_set(tolower(tostring(SearchKey)), 20000))`;
  return base
    .replace(/^let iocIPs = .*$/m, `let iocIPs = ${wl('== "ipv4"')};`)
    .replace(/^let iocDomains = .*$/m, `let iocDomains = array_concat(${wl('== "domain"')},\n    toscalar(_GetWatchlist('${WATCHLIST}') | where IndicatorType == "url" | summarize make_set(tolower(tostring(parse_url(tostring(SearchKey)).Host)), 20000)));`)
    .replace(/^let iocHashes = .*$/m, `let iocHashes = ${wl('in ("sha256", "sha1", "md5")')};`)
    .replace(/^\/\/ \d+ IPs, \d+ domains, \d+ hashes$/m, `// Upload the CSV as watchlist "${WATCHLIST}" (SearchKey = IndicatorValue); refresh it daily. Threat = report the IP came from.`)
    .replace(/^let iocAll = (.*)$/m, `let iocAll = $1\nlet iocThreat = toscalar(_GetWatchlist('${WATCHLIST}') | summarize make_bag(bag_pack(tolower(tostring(SearchKey)), strcat(Threat, " | ", Reference))));`)
    + `\n| extend Threat = tostring(iocThreat[tolower(IP)])`;
}

async function loadState() {
  try { const r = await auth.kvGet(STATE); if (r) return r; } catch { /* first run / not found */ }
  return { value: null, etag: null };
}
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
  const pre = q => `<pre style="background:#0b1220;color:#cbd5e1;padding:10px;border-radius:8px;font-size:11px;white-space:pre-wrap;max-height:none">${escH(q.length > 6000 ? q.slice(0, 6000) + '\n// … truncated – full query on the site' : q)}</pre>`;
  const cveBlocks = cves.map(c => `<div style="border:1px solid #e5e7eb;border-radius:10px;padding:12px;margin:12px 0">
    <div style="font-size:16px;font-weight:700"><a href="https://nvd.nist.gov/vuln/detail/${escH(c.cve)}">${escH(c.cve)}</a> <span style="color:#dc2626">${escH(c.priority)}</span> ${c.kev ? '<span style="background:#dc2626;color:#fff;border-radius:4px;padding:0 6px;font-size:11px">CISA KEV</span>' : ''}</div>
    <div style="color:#374151">${escH(c.vendor || '')} ${escH(c.product || '')}</div>
    <div style="color:#6b7280;font-size:12px">CVSS ${escH(c.cvss ?? 'n/a')} · EPSS ${c.epss != null ? (c.epss * 100).toFixed(1) + '%' : 'n/a'} · exploitation ${escH(c.exploitation || 'n/a')} · PoCs ${(c.pocs || []).length} · sources: ${escH((c.sources || []).join(', '))}</div>
    <p style="color:#111827">${escH((c.description || '').slice(0, 500))}</p>
    <div style="font-weight:600">Sentinel hunting query (lookback 7d – set 1h for an analytics rule):</div>${pre(c.kql || '')}</div>`).join('');
  const repBlocks = reports.map(r => `<div style="border:1px solid #e5e7eb;border-radius:10px;padding:12px;margin:12px 0">
    <div style="font-size:15px;font-weight:700"><a href="${escH(r.link)}">${escH(r.title)}</a></div>
    <div style="color:#6b7280;font-size:12px">${escH(r.source)} · ${r.iocCount} IOCs ${r.cves && r.cves.length ? '· ' + escH(r.cves.join(', ')) : ''}</div>
    <p>${escH(r.summary || '')}</p>${pre(r.kql || '')}</div>`).join('');
  return `<div style="font-family:Segoe UI,Arial,sans-serif;max-width:900px">
    <h2 style="margin:0">🛰️ Threat Intel alert</h2><p style="color:#4b5563">${escH(intro)} <a href="${SITE}/#intel">Open the live feed</a></p>
    ${cves.length ? `<h3>New priority-1 vulnerabilities (${cves.length})</h3>${cveBlocks}` : ''}
    ${reports.length ? `<h3>New threat reports with IOCs (${reports.length})</h3>${repBlocks}` : ''}
    ${watch.length ? `<h3>Threats Watcher (Kali) – high-impact trends (${watch.length})</h3>${watch.map(x => `<div style="border:1px solid #e5e7eb;border-radius:10px;padding:12px;margin:12px 0">
      <div style="font-size:15px;font-weight:700">${escH(x.keywords)} <span style="color:#dc2626">${escH(x.alert)}/10</span> <span style="color:#6b7280;font-size:12px">${escH(x.impact)} · ${escH(x.sectors)}</span></div>
      <p>${escH(x.text)}</p><div style="color:#6b7280;font-size:12px">${escH(x.why)}</div>
      <div style="font-size:12px"><a href="${SITE}/#intel">Hunting KQL for this trend in the Threat Intel tab</a></div></div>`).join('')}` : ''}
    <p style="color:#9ca3af;font-size:11px">You get this because you subscribed on the SOC Threat Scanner. Unsubscribe in the Threat Intel tab.</p></div>`;
}
const alertText = (cves, reports, watch = []) => [
  ...watch.map(x => `Threats Watcher: ${x.keywords} – alert ${x.alert}/10 (${x.impact})\n${x.text}`),
  ...cves.map(c => `${c.cve} [${c.priority}] ${c.vendor || ''} ${c.product || ''} – CVSS ${c.cvss ?? 'n/a'}, KEV ${c.kev ? 'yes' : 'no'}\n${(c.description || '').slice(0, 300)}`),
  ...reports.map(r => `${r.title} (${r.source}, ${r.iocCount} IOCs)\n${r.link}`),
].join('\n\n') + `\n\nLive feed and KQL: ${SITE}/#intel`;

async function runCron(req) {
  const st = await loadState();
  const state = st.value || { subscribers: [], cves: {}, items: {}, lastRun: 0, armed: false };
  const authed = CRON_SECRET && (req.headers.authorization === `Bearer ${CRON_SECRET}`);
  if (!authed && Date.now() - (state.lastRun || 0) < 4 * 60e3) return { skipped: 'ran less than 4 min ago' };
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
        const a = await intel.article(it.link, `${it.source}: ${it.title}`);
        if (a.iocCount > (it.iocCount || 0)) Object.assign(it, { iocs: a.iocs, iocCount: a.iocCount, kql: a.kql });
      } catch { /* unreachable article */ }
    }
  }));
  const ist = await loadKey(IOC_KEY);
  const store = ist.value || { iocs: {} };
  let iocAdded = 0;
  for (const it of snap.items) if (it.iocCount) iocAdded += mergeIocs(store, it.iocs, { threat: it.title.slice(0, 160), source: it.source, link: it.link });
  pruneIocs(store); store.updated = Date.now();
  try { await auth.kvPut(IOC_KEY, store, ist.etag || undefined); } catch { await auth.kvPut(IOC_KEY, store); }
  const newCves = snap.cves.filter(c => c.priority === 'P1' && !state.cves[c.cve]);
  const newReports = snap.items.filter(i => i.iocCount >= 3 && i.kql && !state.items[i.id]);
  // Threats Watcher AI summaries rated Critical (9-10/10; Gemini rates most items 8)
  state.watch = state.watch || {};
  const w = await loadWatcher();
  const newWatch = ((w && w.summaries) || []).filter(x => x.alert >= 9 && x.id && !state.watch[x.id]).slice(0, 5);
  for (const c of newCves) if (!c.kql) Object.assign(c, await intel.cveDetail(c.cve).catch(() => ({})));
  const now = Date.now();
  newCves.forEach(c => { state.cves[c.cve] = now; });
  newReports.forEach(i => { state.items[i.id] = now; });
  newWatch.forEach(x => { state.watch[x.id] = now; });
  for (const m of [state.cves, state.items, state.read, state.watch]) for (const [k, t] of Object.entries(m)) if (now - t > 30 * 864e5) delete m[k];
  const to = [...new Set([...(state.subscribers || []), ...ALERT_TO])];
  let mailed = 0, error = null;
  if (state.armed && to.length && (newCves.length || newReports.length || newWatch.length) && auth.MAILER) {
    const subj = [newCves.length && `${newCves.length} new P1 CVE${newCves.length > 1 ? 's' : ''} (${newCves.slice(0, 3).map(c => c.cve).join(', ')})`,
      newReports.length && `${newReports.length} new IOC report${newReports.length > 1 ? 's' : ''}`,
      newWatch.length && `Threats Watcher: ${newWatch.slice(0, 2).map(x => x.keywords).join(', ')}`].filter(Boolean).join(' + ');
    try {
      await auth.sendMail(to.join(','), `🛰️ Threat intel: ${subj}`, alertText(newCves, newReports, newWatch),
        alertHtml(newCves, newReports, `Detected ${new Date().toUTCString()}.`, newWatch));
      mailed = to.length;
    } catch (e) { error = e.message; }
  }
  state.armed = true; // the first run only records the backlog
  state.lastRun = now;
  try { await saveState(state, st.etag); } catch { await saveState(state); }
  return { newCves: newCves.map(c => c.cve), newReports: newReports.map(i => i.title), newWatch: newWatch.map(x => x.keywords),
    articlesRead: toRead.length, iocAdded, iocTotal: Object.keys(store.iocs).length, mailed, recipients: to.length, error, buildMs: snap.ms };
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
Section, Severity, Entity, IP, Events, FirstSeen, LastSeen, Detail — then sort High first.
Start with: let lookback = 7d;      // analytics rule: 1h
Use only these tables and columns (they exist in the client workspaces; isfuzzy skips tables a client lacks):
- SecurityEvent (EventID, Computer, Account, AccountName, TargetUserName, SubjectUserName, IpAddress, LogonType, CommandLine, NewProcessName, ParentProcessName, Process)
- WindowsEvent (EventID, Computer, EventData)
- DeviceProcessEvents / DeviceFileEvents / DeviceNetworkEvents / DeviceEvents / DeviceRegistryEvents / DeviceImageLoadEvents (standard Defender XDR schema: DeviceName, AccountName, FileName, FolderPath, SHA256, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessParentFileName, RemoteIP, RemotePort, RemoteUrl, ActionType, AdditionalFields)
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
- CloudflareV2_CL (ClientIP, ClientRequestHost, ClientRequestMethod, ClientRequestPath, ClientRequestURI, ClientRequestUserAgent, EdgeResponseStatus, WAFAction, SecurityActions)
- SecurityAlert (AlertName, Description, ProductName, CompromisedEntity, Entities, ExtendedProperties)
- ThreatIntelIndicators (ObservableKey, ObservableValue, Confidence, IsActive, Revoked, ValidUntil, Data)
Rules: prefer exact artefacts from the reporting (exploit URI paths, parameters, user agents, file names, child processes,
registry keys, IOCs) over generic behaviour; every section filters TimeGenerated > ago(lookback); never invent IOCs;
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
      return send(200, snap, 'public, max-age=30, s-maxage=60, stale-while-revalidate=600');
    }
    if (p === '/api/intel/watcher' && req.method === 'POST') {
      if (!WATCHER_SECRET || !safeEq(req.headers.authorization || '', `Bearer ${WATCHER_SECRET}`)) return send(401, { error: 'Unauthorized' });
      const w = intel.cleanWatcher(await readBody(req, 1024 * 1024));
      await auth.kvPut(WATCHER_KEY, w);
      watcherCache = { at: Date.now(), v: w };
      return send(200, { ok: true, words: w.words.length, summaries: w.summaries.length });
    }
    if (p === '/api/intel/keyword') {
      const word = String(u.searchParams.get('w') || '').trim(), k = word.toLowerCase();
      const snap = await cachedBuild();
      const w = ((snap.watcher || { words: [] }).words.find(x => x.name.toLowerCase() === k)) || {};
      const a = snap.actors.find(x => x.name.toLowerCase() === k);
      const meta = a ? { ...w, ...a, iocs: snap._actorIocs[k] || {}, urls: w.urls } : w;
      return send(200, { word, actor: a || null, kql: intel.keywordKql(a ? a.name : word, meta) }, 'public, s-maxage=120');
    }
    if (p === '/api/intel/iocs' || p === '/api/intel/iocs.csv') {
      const store = (await loadKey(IOC_KEY)).value || { iocs: {} };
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
        rule: watchlistRule() }, 'public, s-maxage=120');
    }
    if (p === '/api/intel/cve') return send(200, await intel.cveDetail(String(u.searchParams.get('id') || '').toUpperCase()), 'public, s-maxage=3600, stale-while-revalidate=86400');
    if (p === '/api/intel/article') {
      const a = await intel.article(u.searchParams.get('url') || '', u.searchParams.get('title') || '');
      delete a.text;
      return send(200, a, 'public, s-maxage=3600, stale-while-revalidate=86400');
    }
    if (p === '/api/intel/config') return send(200, { ai: AI_KEY, mail: !!auth.MAILER, signIn: auth.enabled, alertTo: ALERT_TO.length });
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
        const p1 = snap.cves.filter(c => c.priority === 'P1' && c.kql).slice(0, 5);
        await auth.sendMail(who.email, '🛰️ Threat intel alerts are on', alertText(p1, []),
          alertHtml(p1, [], 'You are subscribed. From now on you get an e-mail whenever a new priority-1 CVE or a threat report with IOCs appears. These are the current top P1 threats:'));
      }
      return send(200, { subscribed: !!on, email: who.email });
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
    const msg = /Bad CVE|Bad URL|Bad keyword|Source not allowed|Nothing to analyse|declined|cut off|Invalid JSON|Body too large/.test(e.message) ? e.message : 'Server error: ' + String(e.message || e).slice(0, 160);
    if (!res.writableEnded) send(e.message === 'Source not allowed' || e.message.startsWith('Bad') ? 400 : 500, { error: msg });
  }
};
module.exports._t = { watchlistRule, iocCsv, mergeIocs }; // for local tests
