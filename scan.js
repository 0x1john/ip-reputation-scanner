'use strict';
// Page shell, API keys and sign-in, IP / domain scan, file hash scan. Threat intel and hunting are in ti.js and daily.js.
console.log('%cSOC Threat Scanner%c  Developed by Johnson Patel', 'font:800 14px Inter,sans-serif;color:#818cf8', 'font:600 12px Inter,sans-serif;color:#34d399');
const IS_LOCAL = location.hostname === 'localhost' || location.hostname === '127.0.0.1';

const S = {
  keys: { vt: ['','','',''], abuse: ['','','',''], mb: [''], otx: [''], malshare: [''], ha: [''], md: [''], kt: [''] },
  corsProxy: 'https://ip-reputation-scanner-avl5.onrender.com',
  results: [], scanning: false, paused: false, stopped: false,
  concurrency: 30, vtDelay: 15000,
  svc: { vt: false, abuse: true, talos: true },
  sortKey: 'status', sortDir: 1,
  filter: 'all', search: '', minAbuse: 0,
  page: 0, pageSize: 100,
  startTime: null, processed: 0, total: 0,
  showKeys: false,
};

const HS = {
  results: [], scanning: false, stopped: false,
  concurrency: 4,
  svc: { vt: true, md: true, kt: true, mb: true, tf: true, otx: true, circl: true, ha: true, ms: true },
  sortKey: 'status', sortDir: 1,
  filter: 'all', search: '',
  page: 0, pageSize: 100,
  startTime: null, processed: 0, total: 0,
};

// ═══ KEY SETS / TEAM VAULT ═══
const KEY_SHAPE = { vt: 4, abuse: 4, mb: 1, otx: 1, malshare: 1, ha: 1, md: 1, kt: 1 };
function blankKeys() { const o = {}; for (const [k, n] of Object.entries(KEY_SHAPE)) o[k] = Array(n).fill(''); return o; }
function shapeKeys(src) { const o = blankKeys(); for (const [k, n] of Object.entries(KEY_SHAPE)) for (let i = 0; i < n; i++) o[k][i] = (src && Array.isArray(src[k]) && typeof src[k][i] === 'string') ? src[k][i] : ''; return o; }
const AUTH = { token: null, email: null, canEditTeam: false, personal: blankKeys(), team: blankKeys(), editing: 'personal', dirty: {}, enabled: null };
let tabKeys = blankKeys();   // keys for signed-out users — sessionStorage only
// Keys actually used for lookups: personal first, then team (deduped)
function effKeys(svc) {
  const list = AUTH.token ? [...(AUTH.personal[svc] || []), ...(AUTH.team[svc] || [])] : (tabKeys[svc] || []);
  return [...new Set(list.map(k => (k || '').trim()).filter(Boolean))];
}

// Sign-in + vault run as a Vercel function next to the page (same origin); other hosts call the Vercel deployment
const TEAM_API = 'https://ip-reputation-scanner-chi.vercel.app';
function authBase() { return IS_LOCAL || /\.vercel\.app$/.test(location.hostname) ? '' : TEAM_API; }
async function authApi(path, opts = {}) {
  const headers = { 'Content-Type': 'application/json' };
  if (AUTH.token) headers.Authorization = 'Bearer ' + AUTH.token;
  const r = await fetch(`${authBase()}${path}`, { ...opts, headers });
  let d = {}; try { d = await r.json(); } catch {}
  if (r.status === 401 && AUTH.token && !path.startsWith('/api/auth/verify')) { authSignOut(true); throw new Error('Session expired — sign in again'); }
  if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
  return d;
}
function authMsg(t, color) { const el = document.getElementById('authMsg'); el.textContent = t || ''; el.style.color = color || 'var(--ink3)'; }
async function authSendCode() {
  const email = document.getElementById('authEmail').value.trim().toLowerCase();
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) { authMsg('Enter a valid email address', 'var(--bad)'); return; }
  const btn = document.getElementById('btnSendOtp'); btn.disabled = true;
  authMsg('Sending code…');
  try {
    await authApi('/api/auth/request-otp', { method: 'POST', body: JSON.stringify({ email }) });
    btn.textContent = 'Resend';
    authMsg(`Code sent to ${email} — valid for 10 min`, 'var(--good)');
    document.getElementById('authCode').focus();
  } catch (e) { authMsg(e.message, 'var(--bad)'); }
  finally { setTimeout(() => { btn.disabled = false; }, 2000); }
}
async function authVerify() {
  const email = document.getElementById('authEmail').value.trim().toLowerCase();
  const code = document.getElementById('authCode').value.replace(/\D/g, '');
  if (code.length !== 6) { authMsg('Enter the 6-digit code', 'var(--bad)'); return; }
  const btn = document.getElementById('btnVerifyOtp'); btn.disabled = true;
  try {
    const d = await authApi('/api/auth/verify', { method: 'POST', body: JSON.stringify({ email, code }) });
    AUTH.token = d.token; AUTH.email = d.email; AUTH.canEditTeam = !!d.canEditTeam;
    try { localStorage.setItem('ipscn_auth', JSON.stringify({ token: d.token, email: d.email })); } catch {}
    document.getElementById('authCode').value = '';
    authMsg('');
    await authLoadVault();
    notify('success', `Signed in as ${d.email}`);
  } catch (e) { authMsg(e.message, 'var(--bad)'); }
  finally { btn.disabled = false; }
}
async function authLoadVault() {
  const d = await authApi('/api/vault');
  AUTH.email = d.email; AUTH.canEditTeam = !!d.canEditTeam;
  AUTH.personal = shapeKeys(d.personal?.keys); AUTH.team = shapeKeys(d.team?.keys);
  AUTH.teamMeta = d.team; AUTH.dirty = {};
  // first sign-in: offer to move keys typed in this tab into the personal vault
  const tabHas = Object.values(tabKeys).some(a => a.some(k => k.trim()));
  const personalEmpty = !Object.values(AUTH.personal).some(a => a.some(k => k.trim()));
  if (tabHas && personalEmpty && confirm('Save the API keys you entered in this tab to your personal key vault?')) {
    AUTH.personal = shapeKeys(tabKeys); AUTH.dirty.personal = true; vaultSaveSoon();
  }
  tabKeys = blankKeys(); try { sessionStorage.removeItem('ipscn_tabkeys'); } catch {}
  authEdit(AUTH.editing || 'personal');
}
function authEdit(scope) {
  AUTH.editing = scope;
  S.keys = scope === 'team' ? AUTH.team : AUTH.personal;
  renderAuth(); renderKeys(); rebuildKeyManagers();
}
function renderAuth() {
  const on = !!AUTH.token;
  if (TI.authWas !== AUTH.token) { TI.authWas = AUTH.token; tiAuthChanged(); }
  document.getElementById('authSignedOut').classList.toggle('hidden', on);
  document.getElementById('authSignedIn').classList.toggle('hidden', !on);
  if (AUTH.enabled === false && !on) document.getElementById('authHint').textContent = 'Team sign-in is not configured on the proxy yet. Keys are kept only in this browser tab.';
  if (!on) { document.getElementById('keyStoreNote').textContent = 'Keys stay in this browser tab only and are not saved.'; return; }
  document.getElementById('authWho').textContent = AUTH.email;
  document.getElementById('segPersonal').classList.toggle('on', AUTH.editing === 'personal');
  document.getElementById('segTeam').classList.toggle('on', AUTH.editing === 'team');
  const tm = AUTH.teamMeta?.updatedBy ? ` Last changed by ${AUTH.teamMeta.updatedBy}.` : '';
  document.getElementById('authEditHint').textContent = AUTH.editing === 'team'
    ? (AUTH.canEditTeam ? 'Editing TEAM keys — shared with every verified team member.' : 'Team keys are read-only for you (only team admins can change them).') + tm
    : 'Editing YOUR personal keys — only you can see them. Scans use your keys first, then the team keys.';
  document.getElementById('keyStoreNote').textContent = 'Keys are saved encrypted in the team vault.';
}
function setSync(t, c) { const el = document.getElementById('authSync'); if (el) { el.textContent = t; el.style.color = c || 'var(--ink3)'; } }
function vaultSaveSoon() { setSync('Saving…'); clearTimeout(vaultSaveSoon._t); vaultSaveSoon._t = setTimeout(vaultSave, 900); }
async function vaultSave() {
  for (const scope of ['personal', 'team']) {
    if (!AUTH.dirty[scope]) continue;
    try {
      await authApi(`/api/vault/${scope}`, { method: 'PUT', body: JSON.stringify({ keys: AUTH[scope] }) });
      AUTH.dirty[scope] = false;
      if (scope === 'team') AUTH.teamMeta = { ...(AUTH.teamMeta || {}), updatedBy: AUTH.email };
      setSync('✓ Saved to vault', 'var(--good)');
    } catch (e) { setSync('✕ ' + e.message, 'var(--bad)'); return; }
  }
}
function authSignOut(expired) {
  AUTH.token = null; AUTH.email = null; AUTH.personal = blankKeys(); AUTH.team = blankKeys(); AUTH.dirty = {};
  try { localStorage.removeItem('ipscn_auth'); } catch {}
  S.keys = tabKeys;
  document.getElementById('btnSendOtp').textContent = 'Send code';
  renderAuth(); renderKeys(); rebuildKeyManagers();
  if (expired) notify('error', 'Session expired — sign in again to load your keys');
}
async function authInit() {
  try { const d = await authApi('/api/auth/config'); AUTH.enabled = !!d.enabled; } catch { AUTH.enabled = null; }
  let saved = null; try { saved = JSON.parse(localStorage.getItem('ipscn_auth') || 'null'); } catch {}
  if (saved && saved.token) {
    AUTH.token = saved.token; AUTH.email = saved.email;
    try { await authLoadVault(); } catch (e) { if (AUTH.token) { notify('error', 'Could not load key vault: ' + e.message); renderAuth(); } }
  }
  renderAuth();
}
function rebuildKeyManagers() { vtKM = new KeyManager(effKeys('vt'), 'vt'); abuseKM = new KeyManager(effKeys('abuse'), 'abuse'); refreshKeyStatus(); }

// Keys the provider rejected (401/403) this session — skipped until edited
const BAD_KEYS = { vt: new Set(), abuse: new Set() };
class KeyManager {
  constructor(keys, svc) { this.svc = svc; this.bad = BAD_KEYS[svc] || new Set(); this.keys = (keys || []).filter(k => k && k.trim()); this.idx = 0; this.limited = new Map(); }
  usable() { return this.keys.filter(k => !this.bad.has(k)); }
  alive() { return this.usable().length > 0; }
  markBad(key) { if (this.bad.has(key)) return; this.bad.add(key); refreshKeyDots(this.svc); refreshKeyStatus(); notify('error', `${this.svc === 'vt' ? 'VirusTotal' : 'AbuseIPDB'} key …${key.slice(-4)} was rejected (401) — skipping it. Replace it in API Keys (marked red).`); }
  getKey() { const avail = this.usable().filter(k => !this.limited.has(k)); if (!avail.length) return null; const k = avail[this.idx % avail.length]; this.idx = (this.idx + 1) % avail.length; return k; }
  markLimited(key, ms = 60000) { if (this.limited.has(key)) clearTimeout(this.limited.get(key)); const id = setTimeout(() => { this.limited.delete(key); refreshKeyStatus(); }, ms); this.limited.set(key, id); refreshKeyStatus(); }
  has() { return this.usable().some(k => !this.limited.has(k)); }
  count() { return this.keys.length; }
  limitedCount() { return this.limited.size; }
}
let vtKM, abuseKM;

class Sem {
  constructor(n) { this.n = n; this.active = 0; this.q = []; }
  async acquire() { if (this.active < this.n) { this.active++; return; } await new Promise(r => this.q.push(r)); this.active++; }
  release() { this.active--; if (this.q.length) this.q.shift()(); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));

const MODES = { intel: ['modeIntel', 'Threat intel'], hunt: ['modeHunt', 'Threat hunting'], ip: ['modeIP', 'IP and domain'], hash: ['modeHash', 'File hash'] };
function switchMode(m) {
  if (!MODES[m]) m = 'intel';
  S.mode = m;
  for (const [k, [id]] of Object.entries(MODES)) document.getElementById(id).classList.toggle('hidden', k !== m);
  document.querySelectorAll('.nav a').forEach(a => { if (a.dataset.mode === m) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current'); });
  document.title = `${MODES[m][1]} – SOC Threat Scanner`;
  if (m === 'intel' || m === 'hunt') tiStart(); else { wakeProxy(); tiLive(); }
}
/** The lookup server sleeps when unused: wake it when a scan page opens, not when the user presses the button. */
let proxyState = '';
async function wakeProxy() {
  if (proxyState) return; proxyState = 'wait';
  const say = t => document.querySelectorAll('[data-srv]').forEach(e => { e.textContent = t; });
  const slow = setTimeout(() => say('Lookup server is starting, this can take a minute'), 1500);
  try { const r = await fetch(`${proxyBase()}/api/health`, { signal: AbortSignal.timeout(90000) }); if (!r.ok) throw new Error(r.status); proxyState = 'ok'; say('Lookup server ready'); }
  catch { proxyState = ''; say('Lookup server does not answer'); }
  finally { clearTimeout(slow); }
}

function isIP(s) {
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(s)) return s.split('.').every(n => +n >= 0 && +n <= 255);
  if (/^[0-9a-fA-F:]{2,39}$/.test(s) && s.includes(':')) return true;
  return false;
}
function isDomain(s) { return /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/.test(s) && !isIP(s); }
function isTarget(s) { return isIP(s) || isDomain(s); }
function parseIPs(raw) {
  const s = raw.replace(/[,;'"<>[\]{}()]/g, ' ').replace(/\s+/g, '\n');
  const out = [];
  for (const line of s.split('\n')) { const t = line.trim().toLowerCase(); if (t && isTarget(t)) out.push(t); }
  return out;
}

function hashType(h) {
  h = h.trim().toLowerCase();
  if (/^[a-f0-9]{32}$/.test(h)) return 'MD5';
  if (/^[a-f0-9]{40}$/.test(h)) return 'SHA1';
  if (/^[a-f0-9]{64}$/.test(h)) return 'SHA256';
  return null;
}
function parseHashes(raw) {
  const s = raw.replace(/[,;'"<>[\]{}()\s]+/g, '\n');
  const out = [];
  for (const line of s.split('\n')) { const t = line.trim().toLowerCase(); if (t && hashType(t)) out.push(t); }
  return out;
}

function toUnixSeconds(t) {
  if (t === null || t === undefined || t === '') return null;
  if (typeof t === 'number') return t > 1e12 ? Math.floor(t / 1000) : t;
  const s = String(t).replace(' ', 'T');
  const d = new Date(s.endsWith('Z') ? s : s + 'Z');
  return isNaN(d) ? null : Math.floor(d.getTime() / 1000);
}

function proxyBase() {
  if (IS_LOCAL) return '';
  return (S.corsProxy || '').trim().replace(/\/$/, '');
}

// ── VT IP/domain ──
async function vtFetch(target, key) {
  const type = isIP(target) ? 'ip_addresses' : 'domains';
  const base = proxyBase();
  const url = `${base}/api/vt?target=${encodeURIComponent(target)}`;
  const r = await fetch(url, { headers: { 'x-vt-key': key } });
  if (r.status === 429) { const w = parseInt(r.headers.get('X-RateLimit-Backoff') || '60') * 1000; throw { T: 'RL', key, wait: w }; }
  if (r.status === 404) return { missing: true };
  if (r.status === 401 || r.status === 403) throw { T: 'BAD', key };
  if (!r.ok) throw { T: 'ERR', msg: `VT HTTP ${r.status}` };
  const d = await r.json();
  const a = d.data?.attributes || {};
  const st = a.last_analysis_stats || {};
  const tot = Object.values(st).reduce((s, v) => s + v, 0);
  return { mal: st.malicious || 0, sus: st.suspicious || 0, tot, rep: a.reputation ?? null, country: a.country || null, asOwner: a.as_owner || null, cats: a.categories ? Object.values(a.categories).slice(0,2).join(', ') : '' };
}

// ── VT file (hash) report — VirusTotal-style detection data ──
function normVTFile(d) {
  if (d.condensed) {
    const st = d.stats || {};
    return {
      mal: st.malicious || 0, sus: st.suspicious || 0, undetected: st.undetected || 0, harmless: st.harmless || 0,
      tot: (st.malicious || 0) + (st.suspicious || 0) + (st.undetected || 0) + (st.harmless || 0),
      engines: d.detections || [], label: d.threatLabel || null, category: d.threatCategory || null, threatNames: d.threatNames || [],
      rep: d.reputation ?? null, votes: d.votes || null, name: d.meaningfulName || (d.names || [])[0] || null, names: d.names || [],
      type: d.typeDescription || null, typeTag: d.typeTag || null, size: d.size ?? null,
      firstSeen: d.firstSubmission || null, lastAnalysis: d.lastAnalysis || null, submissions: d.timesSubmitted ?? null,
      tags: d.tags || [], signer: d.signer || null,
    };
  }
  // raw VT v3 shape (older proxy build)
  const a = d.data?.attributes || {};
  const st = a.last_analysis_stats || {};
  const engines = Object.entries(a.last_analysis_results || {})
    .filter(([, v]) => v && (v.category === 'malicious' || v.category === 'suspicious'))
    .map(([k, v]) => ({ engine: v.engine_name || k, category: v.category, result: v.result || null }))
    .sort((x, y) => (x.category === 'malicious' ? 0 : 1) - (y.category === 'malicious' ? 0 : 1));
  const ptc = a.popular_threat_classification || {};
  return normVTFile({
    condensed: true, stats: st, detections: engines,
    threatLabel: ptc.suggested_threat_label || null,
    threatCategory: (ptc.popular_threat_category || [])[0]?.value || null,
    threatNames: (ptc.popular_threat_name || []).map(x => x.value).slice(0, 3),
    reputation: a.reputation ?? null, votes: a.total_votes || null,
    meaningfulName: a.meaningful_name || null, names: (a.names || []).slice(0, 5),
    typeDescription: a.type_description || null, typeTag: a.type_tag || null, size: a.size ?? null,
    firstSubmission: a.first_submission_date || null, lastAnalysis: a.last_analysis_date || null,
    timesSubmitted: a.times_submitted ?? null, tags: (a.tags || []).slice(0, 10),
    signer: a.signature_info?.signers || null,
  });
}
async function vtFileFetch(hash, key) {
  const r = await fetch(`${proxyBase()}/api/vt?target=${encodeURIComponent(hash)}`, { headers: { 'x-vt-key': key } });
  if (r.status === 429) { const w = parseInt(r.headers.get('X-RateLimit-Backoff') || '60') * 1000; throw { T: 'RL', key, wait: w }; }
  if (r.status === 404) return { missing: true };
  if (r.status === 401 || r.status === 403) throw { T: 'BAD', key };
  if (!r.ok) throw { T: 'ERR', msg: `VT HTTP ${r.status}` };
  return normVTFile(await r.json());
}
async function vtHashLookup(hash) {
  if (!vtKM || !vtKM.count()) return { err: 'No VT key', nokey: true };
  for (let tries = 0; tries < 10 && !HS.stopped; tries++) {
    if (!vtKM.alive()) return { err: VT_ALL_BAD };
    while (!HS.stopped && vtKM.alive() && !vtKM.has()) await sleep(1000);
    if (!vtKM.alive()) return { err: VT_ALL_BAD };
    if (HS.stopped) break;
    const key = vtKM.getKey(); if (!key) continue;
    await throttleVT(key, S.vtDelay);
    if (HS.stopped) break;
    try { return await vtFileFetch(hash, key); }
    catch (e) { if (e.T === 'RL') vtKM.markLimited(key, e.wait || 60000); else if (e.T === 'BAD') { vtKM.markBad(key); tries--; } else return { err: e.msg || 'VT error' }; }
  }
  return { err: HS.stopped ? 'Stopped' : 'VT rate-limited' };
}

async function abuseFetch(ip, key) {
  const base = proxyBase();
  const r = await fetch(`${base}/api/abuseipdb?ip=${encodeURIComponent(ip)}`, { headers: { 'x-abuse-key': key } });
  if (r.status === 429) throw { T: 'RL', key, wait: 86400000 };
  if (r.status === 422) throw { T: 'SKIP' };
  if (r.status === 401 || r.status === 403) throw { T: 'BAD', key };
  if (!r.ok) { let msg = `HTTP ${r.status}`; try { const b = await r.json(); msg = b.errors?.[0]?.detail || b.error || msg; } catch {} throw { T: 'ERR', msg }; }
  const json = await r.json();
  const d = json.data || {};
  return { score: d.abuseConfidenceScore ?? null, reports: d.totalReports ?? 0, country: d.countryCode || null, isp: d.isp || null, usage: d.usageType || null, domain: d.domain || null };
}

async function mbFetch(hash) {
  const base = proxyBase();
  const headers = {};
  const key = (effKeys('mb')[0] || '');
  if (key) headers['x-mb-key'] = key;
  const r = await fetch(`${base}/api/mb?hash=${encodeURIComponent(hash)}`, { headers });
  if (!r.ok) { let msg = `MB HTTP ${r.status}`; try { const b = await r.json(); msg = b.error || msg; } catch {} throw { T: 'ERR', msg }; }
  const d = await r.json();
  if (d.missing || !d.data || !d.data.length) return { missing: true };
  const x = d.data[0];
  return {
    family: x.signature || null,
    fileName: x.file_name || null,
    fileType: x.file_type_mime || x.file_type || null,
    fileSize: x.file_size ? parseInt(x.file_size, 10) : null,
    firstSeen: toUnixSeconds(x.first_seen),
    tags: Array.isArray(x.tags) ? x.tags : (typeof x.tags === 'string' ? x.tags.split(',').map(t => t.trim()) : []),
    delivery: x.delivery_method || null,
    reporter: x.reporter || null,
    comment: x.comment || null,
  };
}

async function tfFetch(hash) {
  const base = proxyBase();
  const headers = {};
  const key = (effKeys('mb')[0] || '');
  if (key) headers['x-mb-key'] = key;
  const r = await fetch(`${base}/api/tf?hash=${encodeURIComponent(hash)}`, { headers });
  if (!r.ok) { let msg = `TF HTTP ${r.status}`; try { const b = await r.json(); msg = b.error || msg; } catch {} throw { T: 'ERR', msg }; }
  const d = await r.json();
  if (d.missing || !Array.isArray(d.data) || !d.data.length) return { ioc_count: 0, missing: true };
  const families = [...new Set(d.data.map(x => x.malware_printable || x.malware).filter(Boolean))];
  const tagSet = new Set();
  d.data.forEach(x => {
    if (typeof x.tags === 'string') x.tags.split(',').forEach(t => t.trim() && tagSet.add(t.trim()));
    else if (Array.isArray(x.tags)) x.tags.forEach(t => t && tagSet.add(t));
  });
  return {
    ioc_count: d.data.length,
    family: families[0] || null,
    families,
    threatTypes: [...new Set(d.data.map(x => x.threat_type).filter(Boolean))],
    confidence: d.data[0].confidence_level ?? null,
    reporter: d.data[0].reporter || null,
    firstSeen: toUnixSeconds(d.data[0].first_seen_utc),
    tags: [...tagSet].slice(0, 8),
  };
}

async function otxFetch(hash) {
  const base = proxyBase();
  const headers = {};
  const key = (effKeys('otx')[0] || '');
  if (key) headers['x-otx-key'] = key;
  const r = await fetch(`${base}/api/otx?hash=${encodeURIComponent(hash)}`, { headers });
  if (!r.ok) { let msg = `OTX HTTP ${r.status}`; try { const b = await r.json(); msg = b.error || msg; } catch {} throw { T: 'ERR', msg }; }
  const d = await r.json();
  if (d.missing) return { pulse_count: 0, missing: true };
  const pi = d.pulse_info || {};
  const pulses = pi.pulses || [];
  // Anyone can publish on OTX, and some accounts put thousands of unrelated indicators in one report. So big dumps do not count,
  // and a malware or actor name is only used when AlienVault itself or two different authors say it.
  const focused = pulses.filter(p => (p.indicator_count || 0) <= 2000), who = p => (p.author || {}).username || '', own = p => who(p) === 'AlienVault';
  const agreed = pick => {
    const votes = new Map();
    for (const p of focused) for (const n of new Set(pick(p).filter(Boolean))) votes.set(n, (votes.get(n) || new Set()).add(own(p) ? '*' : who(p)));
    return [...votes].filter(([n, a]) => (a.has('*') || a.size > 1) && !/^(?:unknown|malware|trojan|virus|generic|none|et|mitre.*)$/i.test(n)).sort((a, b) => b[1].size - a[1].size).map(([n]) => n);
  };
  const adversaries = agreed(p => [p.adversary]);
  const malwares = agreed(p => (p.malware_families || []).map(m => m.display_name));
  const tags = agreed(p => p.tags || []);
  // Report names worth showing: AlienVault's own first, then those whose words other authors use too. Date-stamped automatic dumps say nothing.
  const wordsOf = p => [...new Set(String(p.name).toLowerCase().match(/[a-z]{5,}/g) || [])].filter(w => !/^(?:malware|threats?|indicators?|intelligence|analysis|detection|research|windows|suspicious|pulse|report)$/.test(w));
  const said = new Map(); for (const p of focused) for (const w of wordsOf(p)) said.set(w, (said.get(w) || new Set()).add(who(p)));
  const weight = p => Math.max(0, ...wordsOf(p).map(w => said.get(w).size));
  const best = focused.filter(p => !/\b\d{1,4}[-/.]\d{1,2}[-/.]\d{2,4}\b|^[a-f0-9]{32}/i.test(p.name)).sort((a, b) => own(b) - own(a) || weight(b) - weight(a) || (b.subscriber_count || 0) - (a.subscriber_count || 0));
  return {
    pulse_count: pi.count || 0,
    pulseNames: [...new Set(best.map(p => String(p.name || '').trim()).filter(Boolean))].slice(0, 5),
    adversaries,
    malwareFamilies: malwares,
    tags: tags.slice(0, 10),
    validation: (d.validation || []).map(v => v.name).slice(0, 5),
    firstSeen: pulses.map(p => toUnixSeconds(p.created)).filter(Boolean).sort((a, b) => a - b)[0] || null,
  };
}

async function circlFetch(hash) {
  const base = proxyBase();
  const r = await fetch(`${base}/api/circl?hash=${encodeURIComponent(hash)}`);
  if (!r.ok) { let msg = `CIRCL HTTP ${r.status}`; try { const b = await r.json(); msg = b.error || msg; } catch {} throw { T: 'ERR', msg }; }
  const d = await r.json();
  if (d.known_good === false) return { known_good: false, missing: true };
  const pc = d.ProductCode || {};
  const knownMal = d.KnownMalicious || null;              // hashlookup cross-references malware repos (e.g. malshare.com)
  const trust = typeof d['hashlookup:trust'] === 'number' ? d['hashlookup:trust'] : null;
  return {
    known_good: !knownMal,
    known_malicious: knownMal,
    trust,
    productName: (typeof pc === 'object' ? pc.ProductName : null) || null,
    productVersion: (typeof pc === 'object' ? pc.ProductVersion : null) || null,
    applicationType: (typeof pc === 'object' ? pc.ApplicationType : null) || null,
    mfgCode: (typeof pc === 'object' ? pc.MfgCode : null) || null,
    packageName: d.PackageName || null,
    fileName: d.FileName || null,
    opSystem: d.OpSystemCode?.OpSystemName || null,
    source: d.source || 'NSRL',
  };
}

// Sources that need a key: skip the request entirely when none is set (no fake "errors")
const NEEDS_KEY = { mb: 'abuse.ch Auth-Key', tf: 'abuse.ch Auth-Key', ha: 'Hybrid Analysis key', ms: 'MalShare key', md: 'MetaDefender key', kt: 'OpenTIP key' };
const KEY_OF = { mb: 'mb', tf: 'mb', ha: 'ha', ms: 'malshare', md: 'md', kt: 'kt' };
function hasKeyFor(svc) { return !KEY_OF[svc] || effKeys(KEY_OF[svc]).length > 0; }
async function keyedJson(path, header, svc) {
  const key = effKeys(KEY_OF[svc])[0] || '';
  const r = await fetch(`${proxyBase()}${path}`, { headers: { [header]: key } });
  let d = {}; try { d = await r.json(); } catch {}
  if (!r.ok) throw { T: 'ERR', msg: d.error || `HTTP ${r.status}` };
  return d;
}
async function mdFetch(hash) {
  const d = await keyedJson(`/api/md?hash=${encodeURIComponent(hash)}`, 'x-md-key', 'md');
  if (d.missing) return { missing: true };
  return d;   // { detected, total, verdict, threatName, family, engines[], fileType, name, size, scanTime }
}
async function ktFetch(hash) {
  const d = await keyedJson(`/api/kt?hash=${encodeURIComponent(hash)}`, 'x-kt-key', 'kt');
  if (d.missing) return { missing: true };
  return d;   // { zone: Red|Yellow|Green|Grey, status, detections[], fileType, size, firstSeen, ... }
}

async function malshareFetch(hash) {
  const base = proxyBase();
  const headers = {};
  const key = (effKeys('malshare')[0] || '');
  if (key) headers['x-malshare-key'] = key;
  const r = await fetch(`${base}/api/malshare?hash=${encodeURIComponent(hash)}`, { headers });
  if (!r.ok) { let msg = `MalShare HTTP ${r.status}`; try { const b = await r.json(); msg = b.error || msg; } catch {} throw { T: 'ERR', msg }; }
  const d = await r.json();
  if (d.missing) return { missing: true };
  return {
    fileName: d.name || null,
    fileType: d.F_TYPE || null,
    size: d.size ? parseInt(d.size, 10) : null,
    sources: d.sources || null,
    firstSeen: toUnixSeconds(d.first_seen),
    lastSeen: toUnixSeconds(d.last_seen),
  };
}

async function haFetch(hash) {
  const base = proxyBase();
  const headers = {};
  const key = (effKeys('ha')[0] || '');
  if (key) headers['x-ha-key'] = key;
  const r = await fetch(`${base}/api/ha?hash=${encodeURIComponent(hash)}`, { headers });
  if (!r.ok) { let msg = `HA HTTP ${r.status}`; try { const b = await r.json(); msg = b.error || msg; } catch {} throw { T: 'ERR', msg }; }
  const d = await r.json();
  if (d.missing) return { missing: true };
  return {
    verdict: d.verdict || d.classification || null,
    vxFamily: d.vx_family || null,
    type: d.type || null,
    threatScore: d.threat_score ?? null,
    avDetect: d.av_detect ?? null,
    analysisDate: d.analysis_start_time || null,
    tags: d.tags || [],
  };
}

// ── Description builder ──
const PRODUCT_HINTS = [
  [/nordvpn/i, 'NordVPN client/installer'],
  [/expressvpn/i, 'ExpressVPN client/installer'],
  [/surfshark/i, 'Surfshark VPN client/installer'],
  [/cyberghost/i, 'CyberGhost VPN client/installer'],
  [/chrome/i, 'Google Chrome browser'],
  [/firefox/i, 'Mozilla Firefox browser'],
  [/edge/i, 'Microsoft Edge browser'],
  [/7z/i, '7-Zip archiver'],
  [/winrar/i, 'WinRAR archiver'],
  [/vlc/i, 'VLC media player'],
  [/office/i, 'Microsoft Office component'],
  [/python/i, 'Python interpreter'],
  [/java/i, 'Java runtime'],
  [/node/i, 'Node.js runtime'],
];

function productHintFromName(name) {
  if (!name) return null;
  for (const [re, hint] of PRODUCT_HINTS) if (re.test(name)) return hint;
  return null;
}

function buildDescription(r) {
  const parts = [];
  const mb = r.mb || {}, tf = r.tf || {}, otx = r.otx || {}, circl = r.circl || {}, ms = r.malshare || {}, ha = r.ha || {};
  const status = r.status;

  // 0. VirusTotal — vendor ratio + popular threat label
  if (vtOK(r)) {
    const v = r.vt;
    let d = `VirusTotal ${v.mal}/${v.tot}`;
    if (v.label) d += ` — ${v.label}`;
    else if (v.category) d += ` — ${v.category}`;
    if (v.type) d += ` — ${v.type}`;
    if (v.name) d += ` — name: ${v.name}`;
    if (v.signer) d += ` — signed: ${String(v.signer).split(';')[0].trim()}`;
    parts.push(d);
  }

  // 0b. MetaDefender multi-AV + Kaspersky OpenTIP
  const md = r.md || {}, kt = r.kt || {};
  if (mdOK(r)) parts.push(`MetaDefender ${md.detected}/${md.total}` + (md.threatName ? ` — ${md.threatName}` : '') + (md.fileType ? ` — ${md.fileType}` : ''));
  if (kt && !kt.err && !kt.missing && kt.zone) parts.push(`Kaspersky: ${kt.zone} zone` + (kt.status ? ` (${kt.status})` : '') + ((kt.detections || []).length ? ` — ${kt.detections.slice(0, 2).join(', ')}` : ''));
  if (circl.known_malicious) parts.push(`CIRCL hashlookup: listed as known malicious (${circl.known_malicious})`);

  // 1. NSRL known-good — most authoritative identity
  if (circl.known_good && !circl.missing) {
    const name = circl.productName || circl.packageName || circl.fileName || 'known software';
    let d = 'Known-good software';
    if (circl.productName) d += `: ${circl.productName}`;
    if (circl.productVersion) d += ` ${circl.productVersion}`;
    if (circl.applicationType) d += ` (${circl.applicationType})`;
    if (circl.packageName) d += ` — package: ${circl.packageName}`;
    if (circl.fileName && circl.fileName !== name) d += ` — file: ${circl.fileName}`;
    parts.push(d);
  }

  // 2. MalwareBazaar — family + original filename + delivery
  if (mb && !mb.err && !mb.missing && (mb.family || mb.fileName)) {
    let d = 'Malware';
    if (mb.family) d += `: ${mb.family}`;
    if (mb.fileName) d += ` — original name: ${mb.fileName}`;
    if (mb.delivery) d += ` — delivery: ${mb.delivery}`;
    if (mb.tags && mb.tags.length) d += ` — tags: ${mb.tags.slice(0,4).join(', ')}`;
    parts.push(d);
  }

  // 3. Hybrid Analysis — verdict + family + file type
  if (ha && !ha.err && !ha.missing) {
    let d = 'HA';
    if (ha.verdict) d += `: ${ha.verdict}`;
    if (ha.vxFamily) d += ` — family: ${ha.vxFamily}`;
    if (ha.type) d += ` — type: ${ha.type}`;
    if (ha.threatScore != null) d += ` — threat score: ${ha.threatScore}`;
    if (ha.avDetect != null) d += ` — AV detect: ${ha.avDetect}%`;
    parts.push(d);
  }

  // 4. ThreatFox — threat type + malware family
  if (tf && !tf.err && !tf.missing && tf.ioc_count > 0) {
    let d = 'ThreatFox IOC';
    if (tf.family) d += `: ${tf.family}`;
    if (tf.threatTypes && tf.threatTypes.length) d += ` (${tf.threatTypes.join(', ')})`;
    if (tf.confidence) d += ` — confidence: ${tf.confidence}%`;
    parts.push(d);
  }

  // 5. MalShare — file type description + filename
  if (ms && !ms.err && !ms.missing) {
    let d = 'MalShare';
    if (ms.fileName) d += `: ${ms.fileName}`;
    if (ms.fileType) d += ` (${ms.fileType})`;
    if (ms.size) d += ` — ${fmtSize(ms.size)}`;
    parts.push(d);
  }

  // 6. Product hint from filename (e.g., nordvpn-setup.exe → NordVPN client)
  const nameForHint = (r.vt && r.vt.name) || (mb.fileName) || (ms.fileName) || (circl.fileName) || null;
  const hint = productHintFromName(nameForHint);
  if (hint && !circl.known_good) parts.push(`File-name hint: ${hint}`);

  // 7. OTX — pulse names (campaign context)
  if (otx && !otx.err && !otx.missing && otx.pulse_count > 0) {
    const names = (otx.pulseNames || []).slice(0,2).join('; ');
    if (names) parts.push(`OTX reports: ${names}`);
  }

  if (!parts.length) return null;

  // Malicious action line
  if (status === 'malicious') parts.push('⚠ Treat as malicious — isolate/quarantine.');
  else if (status === 'suspicious') parts.push('⚠ Suspicious — investigate before executing.');

  return parts.join(' · ');
}

function talosRepColor(rep) {
  const low = rep.toLowerCase();
  return (low.includes('poor') || low.includes('untrust') || low.includes('malici') || low.includes('bad')) ? 'red'
    : (low.includes('unfavor') || low.includes('neutral') || low.includes('unknown') || low.includes('moderate')) ? 'yellow' : 'green';
}
async function talosFetch(target) {
  const talosLink = `https://talosintelligence.com/reputation_center/lookup?search=${target}`;
  const gnLink = `https://viz.greynoise.io/ip/${target}`;
  if (!isIP(target)) return { rep: null, talosLink, gnLink, src: null };
  const base = proxyBase();
  if (IS_LOCAL || base) {
    try { const r = await fetch(`${base}/api/talos?ip=${encodeURIComponent(target)}`); if (r.ok) { const d = await r.json(); if (d.threat_level) { const rep = d.threat_level; return { rep, color: talosRepColor(rep), talosLink, gnLink, src: 'talos' }; } } } catch {}
    try { const r = await fetch(`${base}/api/greynoise?ip=${encodeURIComponent(target)}`); if (r.ok) { const d = await r.json(); if (d.message === 'Success' || d.classification) { let rep, color; if (d.riot) { rep = 'Trusted'; color = 'green'; } else if (d.classification === 'benign') { rep = 'Benign'; color = 'green'; } else if (d.classification === 'malicious') { rep = 'Malicious'; color = 'red'; } else if (d.noise) { rep = 'Scanner'; color = 'yellow'; } else { rep = 'Unknown'; color = 'muted'; } return { rep, color, noise: d.noise, riot: d.riot, gnLink, talosLink, src: 'gn' }; } } } catch {}
  }
  return { rep: null, talosLink, gnLink, src: null };
}

// AlienVault OTX — public, no key needed, CORS-enabled, so it still gives a verdict when VT/AbuseIPDB keys are missing or rejected
async function otxIpFetch(target) {
  const kind = isDomain(target) ? 'domain' : target.includes(':') ? 'IPv6' : 'IPv4';
  const r = await fetch(`https://otx.alienvault.com/api/v1/indicators/${kind}/${encodeURIComponent(target)}/general`);
  if (r.status === 404) return { pulses: 0 };
  if (!r.ok) throw new Error(`OTX HTTP ${r.status}`);
  const d = await r.json();
  const val = (d.validation || []).map(v => v.name || v.source || '').filter(Boolean);
  const vl = val.join(' ').toLowerCase();
  const pi = d.pulse_info || {};
  return {
    pulses: pi.count || 0,
    names: (pi.pulses || []).map(p => p.name).filter(Boolean).slice(0, 5),
    country: d.country_code || null,
    asn: d.asn || null,
    whitelisted: /whitelist|false positive|known good/.test(vl),
    tor: /tor exit/.test(vl),
    validation: val.slice(0, 4),
  };
}

const vtTimers = {}, vtLocks = {};
async function throttleVT(key, delay) {
  const myTurn = (vtLocks[key] || Promise.resolve()).then(async () => {
    const wait = (delay || S.vtDelay) - (Date.now() - (vtTimers[key] || 0));
    if (wait > 0) await sleep(wait);
    vtTimers[key] = Date.now();
  });
  vtLocks[key] = myTurn.catch(() => {});
  await myTurn;
}

// ═══ IP SCAN ═══
let sem;
async function scanFast(ip, idx) {
  const res = S.results[idx];
  res.status = 'scanning';
  renderRow(idx);
  const tasks = [];
  if (S.svc.abuse) tasks.push((async () => {
    if (isDomain(ip)) { res.abuse = { skip: true }; return; }
    if (!abuseKM.count()) { res.abuse = { err: 'No API key' }; return; }
    let tries = 0;
    while (tries <= abuseKM.count()) {
      if (S.stopped) return;
      if (!abuseKM.alive()) { res.abuse = { err: ABUSE_ALL_BAD }; return; }
      const key = abuseKM.getKey();
      if (!key) { res.abuse = { err: 'Keys rate-limited' }; return; }
      try { res.abuse = await abuseFetch(ip, key); return; }
      catch (e) {
        if (e.T === 'RL') { abuseKM.markLimited(key, e.wait || 86400000); tries++; }
        else if (e.T === 'BAD') { abuseKM.markBad(key); }
        else if (e.T === 'SKIP') { res.abuse = { skip: true }; return; }
        else { res.abuse = { err: e.msg || 'Request failed' }; return; }
      }
    }
    res.abuse = { err: 'All keys exhausted' };
  })());
  if (S.svc.talos) tasks.push((async () => { try { if (!S.stopped) res.talos = await talosFetch(ip); } catch { res.talos = { rep: null }; } })());
  tasks.push((async () => { try { if (!S.stopped) res.otx = await otxIpFetch(ip); } catch (e) { res.otx = { err: e.message || 'OTX error' }; } })());
  await Promise.all(tasks);
  res.status = calcStatus(res);
  res.done = true;
  renderRow(idx);
}

async function runVTQueue(ips) {
  if (!vtKM.alive()) { ips.forEach((_, idx) => { if (S.results[idx]) S.results[idx].vt = { err: vtKM.count() ? VT_ALL_BAD : 'No VT key' }; }); return; }
  const queue = ips.map((ip, idx) => ({ ip, idx }));
  const nW = Math.min(Math.max(vtKM.count(), 1), 4);
  await Promise.all(Array.from({ length: nW }, async () => {
    while (queue.length > 0 && !S.stopped) {
      while (S.paused && !S.stopped) await sleep(300);
      const job = queue.shift(); if (!job) break;
      const { ip, idx } = job;
      const res = S.results[idx];
      while (!res.done && !S.stopped) await sleep(80);
      if (S.stopped) break;
      let done = false;
      while (!done && !S.stopped) {
        if (!vtKM.alive()) { res.vt = { err: VT_ALL_BAD }; break; }
        while (!S.stopped && vtKM.alive() && !vtKM.has()) await sleep(1000);
        if (S.stopped) return;
        const key = vtKM.getKey(); if (!key) continue;
        try { await throttleVT(key, S.vtDelay); if (S.stopped) return; res.vt = await vtFetch(ip, key); done = true; }
        catch (e) { if (e.T === 'RL') { vtKM.markLimited(key, e.wait || 60000); } else if (e.T === 'BAD') { vtKM.markBad(key); } else { res.vt = { err: e.msg || 'VT error' }; done = true; } }
      }
      res.status = calcStatus(res); renderRow(idx); refreshStats();
    }
  }));
}

function calcStatus(res) {
  const vt = res.vt && !res.vt.err && res.vt.mal !== undefined ? res.vt : null, ab = res.abuse && !res.abuse.err && res.abuse.score != null ? res.abuse : null;
  const mal = vt?.mal || 0, sus = vt?.sus || 0, score = ab?.score ?? 0, gn = res.talos?.rep?.toLowerCase();
  const ox = res.otx && !res.otx.err ? res.otx : null;
  if (mal >= 3 || score >= 75 || gn === 'malicious') return 'malicious';
  if (mal >= 1 || sus >= 3 || score >= 25 || gn === 'scanner' || (ox && !ox.whitelisted && (ox.tor || ox.pulses >= 5))) return 'suspicious';
  if (vt || ab || ox?.whitelisted || ['trusted', 'benign', 'favorable', 'good'].includes(gn)) return 'clean';
  return ox || gn ? 'unknown' : 'error'; // nothing bad known, but no source that can really clear it has answered
}

async function startScan() {
  S.svc.vt = document.getElementById('svcVT').checked;
  S.svc.abuse = document.getElementById('svcAbuse').checked;
  S.svc.talos = document.getElementById('svcTalos').checked;
  const allParsed = parseIPs(document.getElementById('ipInput').value);
  if (!allParsed.length) { notify('error', 'No valid IPs found'); return; }
  const seen = new Set();
  const ips = allParsed.filter(ip => seen.has(ip) ? false : (seen.add(ip), true));
  vtKM = new KeyManager(effKeys('vt'), 'vt');
  abuseKM = new KeyManager(effKeys('abuse'), 'abuse');
  S.results = ips.map((ip, i) => ({ ip, idx: i, status: 'pending', done: false, vt: null, abuse: null, talos: null, otx: null }));
  S.total = ips.length; S.processed = 0; S.startTime = Date.now();
  S.scanning = true; S.paused = false; S.stopped = false; S.page = 0;
  sem = new Sem(S.concurrency);
  Object.keys(vtLocks).forEach(k => delete vtLocks[k]);
  Object.keys(vtTimers).forEach(k => delete vtTimers[k]);
  setControls(true);
  show('progressSection'); show('statsRow'); show('resultsCard');
  document.getElementById('btnCSV').disabled = false;
  document.getElementById('btnJSON').disabled = false;
  renderAllRows(); refreshStats();
  notify('info', `Fast scan: ${ips.length} IPs · ${S.concurrency} workers`);
  const fastDone = Promise.all(ips.map((ip, idx) => (async () => {
    await sem.acquire();
    try { while (S.paused && !S.stopped) await sleep(300); if (!S.stopped) await scanFast(ip, idx); }
    finally { S.processed++; refreshProgress(); sem.release(); }
  })()));
  const vtDone = S.svc.vt ? runVTQueue(ips) : Promise.resolve();
  await fastDone; await vtDone;
  S.scanning = false; setControls(false);
  if (!S.stopped) { notify('success', `Done! ${S.total} IPs`); refreshProgress(true); }
}
function togglePause() { S.paused = !S.paused; document.getElementById('btnPause').textContent = S.paused ? 'Resume' : 'Pause'; }
function stopScan() { S.stopped = true; S.scanning = false; S.paused = false; setControls(false); notify('warn', 'Stopped'); }
function setControls(on) { document.getElementById('btnStart').disabled = on; document.getElementById('btnPause').disabled = !on; document.getElementById('btnStop').disabled = !on; if (!on) document.getElementById('btnPause').textContent = 'Pause'; }

function renderAllRows() {
  const tbody = document.getElementById('resultsBody');
  const visible = getVisible();
  const start = S.page * S.pageSize;
  tbody.innerHTML = '';
  for (const r of visible.slice(start, start + S.pageSize)) tbody.appendChild(makeRow(r));
  refreshPagination(visible.length);
}
function renderRow(idx) { const row = document.getElementById(`row-${idx}`); if (row) row.replaceWith(makeRow(S.results[idx])); }
/** Many results arrive per second: redraw the table a few times a second, not once per result. */
const throttled = (fn, ms = 300) => { let t = 0; return () => { if (!t) t = setTimeout(() => { t = 0; fn(); }, ms); }; };
const drawScan = throttled(() => { renderAllRows(); refreshStats(); });
const drawHashScan = throttled(() => { renderHashRows(); refreshHashStats(); });
const STATUS_ORDER = { malicious: 0, suspicious: 1, error: 2, unknown: 3, scanning: 4, pending: 5, clean: 6 };

function getVisible() {
  let list = [...S.results];
  if (S.filter !== 'all') list = list.filter(r => r.status === S.filter || (S.filter === 'error' && r.status === 'unknown'));
  if (S.search) { const q = S.search.toLowerCase(); list = list.filter(r => `${r.ip} ${r.abuse?.domain || ''} ${r.abuse?.isp || ''} ${r.vt?.country || r.abuse?.country || r.otx?.country || ''}`.toLowerCase().includes(q)); }
  if (S.minAbuse > 0) list = list.filter(r => (r.abuse?.score ?? 0) >= S.minAbuse);
  list.sort((a, b) => {
    let va, vb;
    switch (S.sortKey) {
      case 'idx': va = a.idx; vb = b.idx; break;
      case 'vtMal': va = a.vt?.mal ?? -1; vb = b.vt?.mal ?? -1; break;
      case 'abuseScore': va = a.abuse?.score ?? -1; vb = b.abuse?.score ?? -1; break;
      case 'talos': va = a.talos?.rep || ''; vb = b.talos?.rep || ''; break;
      case 'otx': va = a.otx?.pulses ?? -1; vb = b.otx?.pulses ?? -1; break;
      case 'domain': va = a.ip || ''; vb = b.ip || ''; break;
      case 'country': va = a.vt?.country || a.abuse?.country || a.otx?.country || ''; vb = b.vt?.country || b.abuse?.country || b.otx?.country || ''; break;
      case 'status': va = STATUS_ORDER[a.status] ?? 9; vb = STATUS_ORDER[b.status] ?? 9; break;
      default: va = 0; vb = 0;
    }
    return va < vb ? -S.sortDir : va > vb ? S.sortDir : 0;
  });
  return list;
}

const VERDICT = { malicious: ['p-bad', 'Malicious'], suspicious: ['p-warn', 'Suspicious'], clean: ['p-good', 'Clean'], error: ['', 'No answer'], unknown: ['', 'No verdict'], scanning: ['', 'Checking'], pending: ['', 'Waiting'] };
const verdict = s => `<span class="pill ${(VERDICT[s] || [''])[0]}">${(VERDICT[s] || ['', esc(s)])[1]}</span>`;
const SPIN = '<span class="spin" role="img" aria-label="Checking"></span>';
const meter = (text, pct, cls) => `<span class="sc t-${cls}">${text}<i><u style="width:${Math.min(100, pct)}%"></u></i></span>`;
const openIn = list => `<span class="open">${list.map(([n, u]) => `<a href="${esc(u)}" target="_blank" rel="noopener">${n}</a>`).join('')}</span>`;
function makeRow(r) {
  const tr = document.createElement('tr'); tr.id = `row-${r.idx}`;
  const vt = r.vt || {}, ab = r.abuse || {}, tl = r.talos || {}, ox = r.otx || {}, dom = isDomain(r.ip), e = encodeURIComponent(r.ip), busy = r.status === 'scanning' || (S.scanning && !S.stopped);
  const cell = (on, o, got, val) => !on || got.skip ? dash() : got.err ? errCell(got.err) : val || (o === null && busy ? SPIN : dash());
  const vtC = cell(S.svc.vt, r.vt, vt, vt.missing ? '<span class="t-dim">Not found</span>' : vt.mal !== undefined ? meter(`${vt.mal} / ${vt.tot}`, vt.tot ? vt.mal / vt.tot * 100 : 0, vt.mal >= 3 ? 'bad' : vt.mal ? 'warn' : 'good') : '');
  const abC = cell(S.svc.abuse, r.abuse, ab, ab.score != null ? meter(`${ab.score}%`, ab.score, ab.score >= 75 ? 'bad' : ab.score >= 25 ? 'warn' : 'good') : '');
  const oxBad = !ox.whitelisted && (ox.tor || ox.pulses >= 5);
  const oxC = cell(true, r.otx, ox, ox.pulses !== undefined ? `<a class="t-${ox.whitelisted ? 'good' : oxBad ? 'warn' : 'dim'}" target="_blank" rel="noopener" href="https://otx.alienvault.com/indicator/${dom ? 'domain' : 'ip'}/${e}" title="${esc([...(ox.validation || []), ...(ox.names || [])].join(' · '))}">${ox.whitelisted ? 'Known good' : `${ox.tor ? 'Tor exit, ' : ''}${ox.pulses} report${ox.pulses === 1 ? '' : 's'}`}</a>` : '');
  const tone = { green: 'good', red: 'bad', yellow: 'warn' }[tl.color] || 'dim';
  const tlC = cell(S.svc.talos, r.talos, tl, tl.rep ? `<a class="t-${tone}" target="_blank" rel="noopener" href="${esc(tl.src === 'gn' ? tl.gnLink : tl.talosLink)}">${esc(tl.rep)}</a>` : '');
  const owner = [ab.domain || r.rdns, ab.isp].filter(Boolean)[0];
  tr.innerHTML = `<td><span class="mono">${esc(r.ip)}</span>${owner ? `<small>${esc(owner)}</small>` : ''}</td><td>${verdict(r.status)}</td><td>${abC}</td><td>${oxC}</td><td>${tlC}</td><td>${vtC}</td><td>${esc(vt.country || ab.country || ox.country || '–')}</td>
    <td>${openIn([['VirusTotal', `https://www.virustotal.com/gui/${dom ? 'domain' : 'ip-address'}/${e}`], ...(dom ? [] : [['AbuseIPDB', `https://www.abuseipdb.com/check/${e}`]]), ['Talos', `https://talosintelligence.com/reputation_center/lookup?search=${e}`]])}</td>`;
  return tr;
}
const dash = () => '<span class="t-dim">–</span>';
const errCell = msg => `<span class="t-dim" title="${esc(msg)}">${esc(msg.length > 28 ? msg.slice(0, 28) + '…' : msg)}</span>`;

const setNum = (id, n) => { document.getElementById(id).textContent = n.toLocaleString(); };
function refreshStats() {
  const c = { clean: 0, suspicious: 0, malicious: 0, error: 0, unknown: 0 };
  for (const r of S.results) if (r.status in c) c[r.status]++;
  setNum('sClean', c.clean); setNum('sSus', c.suspicious); setNum('sMal', c.malicious); setNum('sErr', c.error + c.unknown); setNum('sTotal', S.results.length);
}

function refreshProgress(done = false) {
  const pct = S.total ? Math.round(S.processed / S.total * 100) : 0;
  document.getElementById('progressFill').style.width = pct + '%';
  document.getElementById('progressText').textContent = `${S.processed} of ${S.total} checked`;
  document.getElementById('etaText').textContent = done ? 'Finished' : eta(S);
  if (done) { renderAllRows(); refreshStats(); } else drawScan();
}
function eta(x) {
  if (!x.startTime || !x.processed || x.processed >= x.total) return '';
  const left = (x.total - x.processed) / (x.processed / ((Date.now() - x.startTime) / 1000));
  return `about ${left > 90 ? Math.round(left / 60) + ' min' : Math.max(1, Math.round(left)) + ' s'} left`;
}
function refreshPagination(total) {
  const pages = Math.ceil(total / S.pageSize);
  const s = S.page * S.pageSize;
  const e = Math.min(s + S.pageSize, total);
  document.getElementById('pageInfo').textContent = total ? `Showing ${s+1}–${e} of ${total}` : 'No results';
  const ctrl = document.getElementById('pageBtns'); ctrl.innerHTML = '';
  if (pages <= 1) return;
  const btn = (label, pg, dis) => { const b = document.createElement('button'); b.className = 'btn btn-ghost btn-sm' + (pg === S.page ? ' btn-primary' : ''); b.style.minWidth = '30px'; b.textContent = label; b.disabled = dis; b.onclick = () => { S.page = pg; renderAllRows(); }; return b; };
  ctrl.appendChild(btn('«', 0, S.page === 0));
  ctrl.appendChild(btn('‹', S.page-1, S.page === 0));
  const lo = Math.max(0, Math.min(S.page-2, pages-5));
  for (let p = lo; p < Math.min(lo+5, pages); p++) ctrl.appendChild(btn(p+1, p));
  ctrl.appendChild(btn('›', S.page+1, S.page >= pages-1));
  ctrl.appendChild(btn('»', pages-1, S.page >= pages-1));
}
const VT_ALL_BAD = 'VT key invalid (401)';
const ABUSE_ALL_BAD = 'AbuseIPDB key invalid (401)';
function keyDotClass(svc, val) { const v = (val || '').trim(); return 'key-status ' + (!v ? 'key-empty' : BAD_KEYS[svc]?.has(v) ? 'key-bad' : 'key-filled'); }
function refreshKeyDots(svc) {
  (S.keys[svc] || []).forEach((val, i) => {
    const dot = document.getElementById(`ks-${svc}-${i}`); if (!dot) return;
    dot.className = keyDotClass(svc, val);
    dot.title = dot.className.includes('key-bad') ? 'Rejected by the provider (401) — replace this key' : '';
  });
}
function refreshKeyStatus() {
  const vtC = effKeys('vt').length, vtBad = effKeys('vt').filter(k => BAD_KEYS.vt.has(k)).length;
  const abuseC = effKeys('abuse').length, abuseBad = effKeys('abuse').filter(k => BAD_KEYS.abuse.has(k)).length;
  const parts = [];
  if (vtC) parts.push(`VT: ${vtC}` + (vtBad ? ` (${vtBad} invalid)` : ''));
  if (abuseC) parts.push(`Abuse: ${abuseC}` + (abuseBad ? ` (${abuseBad} invalid)` : ''));
  if (AUTH.token) parts.unshift('Signed in as ' + AUTH.email);
  document.getElementById('apiStatusMeta').textContent = parts.join(' · ') || 'No keys yet. OTX, GreyNoise and CIRCL work without one.';
  document.getElementById('keysLabel').textContent = AUTH.token ? 'Signed in' : 'API keys';
}

function renderKeys() {
  buildKeys('vt-keys', 'vt', 4);
  buildKeys('abuse-keys', 'abuse', 4);
  buildKeys('mb-keys', 'mb', 1);
  buildKeys('otx-keys', 'otx', 1);
  buildKeys('ha-keys', 'ha', 1);
  buildKeys('malshare-keys', 'malshare', 1);
  buildKeys('md-keys', 'md', 1);
  buildKeys('kt-keys', 'kt', 1);
  refreshKeyStatus();
}
function buildKeys(id, svc, count) {
  const el = document.getElementById(id); if (!el) return;
  const ro = AUTH.token && AUTH.editing === 'team' && !AUTH.canEditTeam;
  el.innerHTML = Array.from({ length: count }, (_, i) => {
    const val = S.keys[svc][i] || '';
    return `<div class="key-row"><span class="${keyDotClass(svc, val)}" id="ks-${svc}-${i}"></span>
      <input type="password" autocomplete="off" id="k-${svc}-${i}" aria-label="${svc} key ${i + 1}" placeholder="${AUTH.token ? (AUTH.editing === 'team' ? 'Team key' : 'Your key') : 'Paste key'}" value="${esc(val)}" ${ro ? 'disabled' : ''} oninput="updateKey('${svc}',${i},this.value)">
      <button class="icon-btn" onclick="toggleVis('${svc}',${i})" aria-label="Show or hide this key"><svg class="i"><use href="#i-eye"/></svg></button>
      <button class="icon-btn" ${ro ? 'disabled' : ''} onclick="clearKey('${svc}',${i})" aria-label="Remove this key"><svg class="i"><use href="#i-x"/></svg></button></div>`;
  }).join('');
}
function updateKey(svc, i, val) {
  if (AUTH.token && AUTH.editing === 'team' && !AUTH.canEditTeam) return;
  S.keys[svc][i] = val;
  const dot = document.getElementById(`ks-${svc}-${i}`); if (dot) { dot.className = keyDotClass(svc, val); dot.title = ''; }
  if (AUTH.token) { AUTH.dirty[AUTH.editing] = true; vaultSaveSoon(); }
  else { saveSettings(); flashSaved(); }
  rebuildKeyManagers();
}
function flashSaved() { const el = document.getElementById('savedPulse'); if (!el) return; el.style.display = 'inline'; clearTimeout(flashSaved._t); flashSaved._t = setTimeout(() => { el.style.display = 'none'; }, 2000); }
function clearKey(svc, i) { S.keys[svc][i] = ''; const el = document.getElementById(`k-${svc}-${i}`); if (el) el.value = ''; updateKey(svc, i, ''); }
function toggleVis(svc, i) { const el = document.getElementById(`k-${svc}-${i}`); if (el) el.type = el.type === 'password' ? 'text' : 'password'; }
function toggleAllKeys() {
  S.showKeys = !S.showKeys;
  [['vt',4],['abuse',4],['mb',1],['otx',1],['ha',1],['malshare',1],['md',1],['kt',1]].forEach(([svc, n]) => { for (let i = 0; i < n; i++) { const el = document.getElementById(`k-${svc}-${i}`); if (el) el.type = S.showKeys ? 'text' : 'password'; } });
}
function clearApiKeys() {
  if (AUTH.token && AUTH.editing === 'team' && !AUTH.canEditTeam) { notify('error', 'Team keys are read-only for you'); return; }
  const what = AUTH.token ? (AUTH.editing === 'team' ? 'all TEAM keys (affects everyone)' : 'all your personal keys') : 'all API keys';
  if (!confirm(`Clear ${what}?`)) return;
  for (const k of Object.keys(S.keys)) S.keys[k] = S.keys[k].map(() => '');
  if (AUTH.token) { AUTH.dirty[AUTH.editing] = true; vaultSaveSoon(); } else saveSettings();
  renderKeys(); rebuildKeyManagers();
}

// ── CSV IP ──
let csvRows = null;
function handleCSVUpload(ev) {
  const file = ev.target.files[0]; if (!file) return;
  const reader = new FileReader();
  reader.onload = e => { // take the column that holds the most IPs or domains, whatever it is called
    const rows = e.target.result.split(/\r?\n/).filter(l => l.trim()).map(l => l.split(/[,;\t]/).map(c => c.trim().replace(/^["']+|["']+$/g, '').toLowerCase()));
    const width = Math.max(0, ...rows.slice(0, 300).map(r => r.length)), hits = Array.from({ length: width }, (_, c) => rows.reduce((n, r) => n + (isIP(r[c] || '') ? 2 : isDomain(r[c] || '') ? 1 : 0), 0));
    const col = hits.indexOf(Math.max(...hits)), found = [...new Set(rows.map(r => r[col] || '').filter(isTarget))];
    document.getElementById('ipInput').value = found.join('\n'); updateIPCount();
    notify(found.length ? 'success' : 'error', found.length ? `${found.length} targets read from column ${col + 1}` : 'No IPs or domains in this file');
  };
  reader.readAsText(file); ev.target.value = '';
}

function updateIPCount() {
  const all = parseIPs(document.getElementById('ipInput').value);
  const badge = document.getElementById('ipCountBadge');
  if (!all.length) { badge.style.display = 'none'; return; }
  const unique = new Set(all).size;
  badge.textContent = all.length === unique ? `${all.length} IPs` : `${all.length} total · ${unique} unique`;
  badge.style.display = 'inline-flex';
}
function clearIPs() { if (S.scanning) stopScan(); document.getElementById('ipInput').value = ''; S.results = []; hide('progressSection'); hide('resultsCard'); updateIPCount(); }

function loadSamples() { document.getElementById('ipInput').value = ['1.1.1.1','8.8.8.8','185.220.101.45','9.9.9.9'].join('\n'); updateIPCount(); }

function exportCSV() {
  const cols = ['Target','Domain','Status','VT_Mal','VT_Sus','VT_Total','VT_Country','Abuse_Score','Abuse_Country','Abuse_ISP','OTX_Pulses','OTX_Flags','GN_Classification'];
  const rows = S.results.map(r => { const vt = r.vt||{}, ab = r.abuse||{}, tl = r.talos||{}; return [r.ip, ab.domain||'', r.status, vt.mal??'', vt.sus??'', vt.tot??'', vt.country??'', ab.score??'', ab.country??'', ab.isp??'', r.otx?.pulses??'', (r.otx?.validation||[]).join('; '), tl.rep??''].map(v => `"${String(v).replace(/"/g,'""')}"`).join(','); });
  dl('ip-scan.csv', [cols.join(','), ...rows].join('\r\n'), 'text/csv');
}
function exportJSON() { dl('ip-scan.json', JSON.stringify(S.results, null, 2), 'application/json'); }
function dl(name, content, type) { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([content], { type })); a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000); }
function copyText(t, msg) { navigator.clipboard.writeText(t).then(() => notify('success', msg), () => notify('error', 'The browser blocked copying')); }
function copyVisible() { const v = getVisible(); copyText(v.map(r => r.ip).join('\n'), `${v.length} copied`); }
function sortBy(key) { if (S.sortKey === key) S.sortDir *= -1; else { S.sortKey = key; S.sortDir = 1; } S.page = 0; renderAllRows(); }
function pick(el) { el.parentNode.querySelectorAll('button').forEach(b => b.classList.toggle('on', b === el)); }
function setFilter(f, el) { S.filter = f; S.page = 0; pick(el); renderAllRows(); }
function updateSearch() { S.search = document.getElementById('searchInput').value.trim(); S.page = 0; renderAllRows(); }
function updateMinAbuse() { const v = parseInt(document.getElementById('minAbuseInput').value) || 0; S.minAbuse = Math.max(0, Math.min(100, v)); S.page = 0; renderAllRows(); }

// ═══ HASH SCAN ═══
// VirusTotal-style detection: "X / Y" = engines (or intel sources) that flagged the file / those that checked it
function vtOK(r) { const v = r.vt; return !!(v && !v.err && !v.missing && v.tot > 0); }
function mdOK(r) { const m = r.md; return !!(m && !m.err && !m.missing && m.total > 0); }
const okSrc = x => x && !x.err;
// Every enabled source, with whether it answered (for coverage)
function sourceStates(r) {
  const list = [['vt','VirusTotal',r.vt],['md','MetaDefender',r.md],['kt','Kaspersky',r.kt],['mb','MalwareBazaar',r.mb],['tf','ThreatFox',r.tf],
    ['otx','OTX',r.otx],['circl','CIRCL hashlookup',r.circl],['ha','Hybrid Analysis',r.ha],['ms','MalShare',r.malshare]];
  return list.filter(([k]) => HS.svc[k]).map(([k, name, v]) => ({ k, name, v, answered: okSrc(v), nokey: !!(v && v.nokey), err: v && v.err }));
}
// Reputation signals from non-AV intel sources
function intelChecks(r) {
  const c = [];
  if (HS.svc.kt && okSrc(r.kt) && !r.kt.missing) {
    const z = (r.kt.zone || '').toLowerCase();
    c.push({ engine: 'Kaspersky OpenTIP', hit: z === 'red' || z === 'yellow', strong: z === 'red', good: z === 'green',
      result: (r.kt.detections || [])[0] || r.kt.status || r.kt.zone });
  } else if (HS.svc.kt && okSrc(r.kt)) c.push({ engine: 'Kaspersky OpenTIP', hit: false });
  if (HS.svc.mb && okSrc(r.mb))    c.push({ engine: 'MalwareBazaar', hit: !r.mb.missing, strong: !r.mb.missing, result: r.mb.family || (r.mb.missing ? null : 'malware sample') });
  if (HS.svc.tf && okSrc(r.tf))    c.push({ engine: 'ThreatFox', hit: (r.tf.ioc_count || 0) > 0, strong: (r.tf.ioc_count || 0) > 0, result: r.tf.family ? `${r.tf.family} (${r.tf.ioc_count} IOC)` : null });
  if (HS.svc.otx && okSrc(r.otx))  c.push({ engine: 'AlienVault OTX', hit: (r.otx.pulse_count || 0) > 0, result: r.otx.pulse_count ? `${r.otx.pulse_count} pulses` : null });
  if (HS.svc.ha && okSrc(r.ha)) {
    const vd = (r.ha.verdict || '').toLowerCase();
    c.push({ engine: 'Hybrid Analysis', hit: !r.ha.missing && (vd.includes('malicious') || vd.includes('suspicious')), strong: vd.includes('malicious'), good: vd.includes('no specific threat') || vd.includes('whitelisted'), result: r.ha.verdict });
  }
  if (HS.svc.ms && okSrc(r.malshare)) c.push({ engine: 'MalShare', hit: !r.malshare.missing, result: r.malshare.fileType || (r.malshare.missing ? null : 'in malware repository') });
  if (HS.svc.circl && okSrc(r.circl)) {
    const km = r.circl.known_malicious;
    c.push({ engine: 'CIRCL hashlookup', hit: !!km, strong: !!km, good: !!r.circl.known_good && !r.circl.missing,
      result: km ? `known malicious (${km})` : r.circl.known_good && !r.circl.missing ? 'known software (NSRL)' : null });
  }
  return c;
}
// VirusTotal-style ring: AV engines first (VT, then MetaDefender), else intel sources
function calcDetection(r) {
  const intel = intelChecks(r);
  const hits = intel.filter(c => c.hit);
  const states = sourceStates(r);
  const answered = states.filter(x => x.answered).length;
  const cov = { answered, enabled: states.length, unavailable: states.filter(x => !x.answered && x.v).map(x => `${x.name}: ${x.nokey ? 'no key' : x.err}`) };
  const base = { intelHits: hits, strong: hits.some(c => c.strong), knownGood: intel.some(c => c.good), cov };
  const label = (r.vt && r.vt.label) || (r.md && (r.md.threatName || r.md.family)) || (r.kt && (r.kt.detections || [])[0]) || (r.mb && r.mb.family) || (r.tf && r.tf.family) || (r.ha && r.ha.vxFamily) || ((r.otx && r.otx.malwareFamilies) || [])[0] || null;
  if (vtOK(r)) {
    const v = r.vt;
    return { ...base, src: 'vt', srcName: 'VirusTotal', flagged: v.mal, sus: v.sus, total: v.tot, label, rep: v.rep, engines: v.engines, sortKey: 100000 + v.mal * 100 + v.sus * 10 + hits.length };
  }
  if (mdOK(r)) {
    const m = r.md;
    return { ...base, src: 'md', srcName: 'MetaDefender', flagged: m.detected, sus: 0, total: m.total, label, rep: null, engines: m.engines || [], sortKey: 100000 + m.detected * 100 + hits.length };
  }
  if (!intel.length) return answered ? { ...base, src: 'none', srcName: 'No data', flagged: 0, sus: 0, total: 0, label, engines: [], sortKey: -1 } : null;
  return { ...base, src: 'intel', srcName: 'Intel sources', flagged: hits.length, sus: 0, total: intel.length, label, rep: null,
    engines: hits.map(c => ({ engine: c.engine, category: c.strong ? 'malicious' : 'suspicious', result: c.result })), sortKey: hits.length * 100 + (hits.some(c => c.strong) ? 50 : 0) };
}

// Verdict = all evidence combined (AV engines + intel), VirusTotal-style thresholds
function hashStatus(res) {
  const states = sourceStates(res);
  if (!states.some(x => x.answered)) return 'error';
  const det = calcDetection(res);
  const vtMal = vtOK(res) ? res.vt.mal : 0, vtSus = vtOK(res) ? res.vt.sus : 0;
  const mdMal = mdOK(res) ? res.md.detected : 0;
  const avMal = Math.max(vtMal, mdMal);
  const avScanned = vtOK(res) || mdOK(res);
  if (avMal >= 3 || det.strong) return 'malicious';
  if (avMal >= 1 || vtSus >= 1 || det.intelHits.length) return 'suspicious';
  if (avScanned || det.knownGood) return 'clean';
  return 'unknown';   // not seen by any source that answered
}

function detTone(det) {
  if (!det || det.src === 'none') return 'dim';
  if (det.strong || ((det.src === 'vt' || det.src === 'md') && det.flagged >= 3)) return 'bad';
  if (det.flagged || det.sus || det.intelHits.length) return 'warn';
  return det.src === 'intel' && !det.knownGood ? 'dim' : 'good';
}

function skipNoKey(svc) { return { err: `needs ${NEEDS_KEY[svc]}`, nokey: true }; }
async function scanHashRes(hash, res) {
  res.status = 'scanning';
  renderHashRow(res.idx);
  const run = (svc, field, fn, label) => {
    if (!HS.svc[svc]) return null;
    if (!hasKeyFor(svc)) { res[field] = skipNoKey(svc); return null; }
    return fn(hash).then(v => res[field] = v).catch(e => res[field] = { err: e.msg || `${label} error` });
  };
  const tasks = [
    run('md', 'md', mdFetch, 'MetaDefender'), run('kt', 'kt', ktFetch, 'OpenTIP'),
    run('mb', 'mb', mbFetch, 'MB'), run('tf', 'tf', tfFetch, 'TF'), run('circl', 'circl', circlFetch, 'CIRCL'),
    run('otx', 'otx', otxFetch, 'OTX'), run('ha', 'ha', haFetch, 'HA'), run('ms', 'malshare', malshareFetch, 'MalShare'),
  ].filter(Boolean);
  if (HS.svc.vt) {
    if (!vtKM || !vtKM.count()) res.vt = { err: 'No VT key', nokey: true };
    else { res.vtPending = true; HS.vtQueue.push(res); pumpVT(); }
  }
  await Promise.all(tasks);
  res.status = hashStatus(res);
  res.done = !res.vtPending;
  renderHashRow(res.idx);
}
// VirusTotal runs separately (rate-limited) so it never blocks the fast sources
function pumpVT() {
  const want = Math.max(1, Math.min(vtKM.count(), 4));
  while (HS.vtWorkers < want && HS.vtQueue.length) {
    HS.vtWorkers++;
    (async () => {
      while (HS.vtQueue.length && !HS.stopped) {
        const res = HS.vtQueue.shift();
        res.vt = await vtHashLookup(res.hash).catch(e => ({ err: e.msg || 'VT error' }));
        res.vtPending = false; res.done = true;
        if (res.status !== 'scanning') res.status = hashStatus(res);
        HS.vtDone++;
        renderHashRow(res.idx); refreshHashStats(); refreshHashProgress();
      }
      HS.vtWorkers--;
      if (HS.stopped) HS.vtQueue.forEach(r => { r.vtPending = false; r.vt = r.vt || { err: 'Stopped' }; renderHashRow(r.idx); });
      if (!HS.vtWorkers && HS.vtResolve) { const f = HS.vtResolve; HS.vtResolve = null; f(); }
    })();
  }
}
function coverageNotice() {
  const names = { vt: 'VirusTotal', md: 'MetaDefender', kt: 'Kaspersky', mb: 'MalwareBazaar', tf: 'ThreatFox', ha: 'Hybrid Analysis', ms: 'MalShare' };
  const missing = Object.keys(names).filter(k => HS.svc[k] && (k === 'vt' ? !effKeys('vt').length : !hasKeyFor(k)));
  const active = Object.keys(HS.svc).filter(k => HS.svc[k] && !missing.includes(k));
  document.getElementById('hashCoverage').innerHTML = `${active.length} source${active.length === 1 ? '' : 's'} in use.${missing.length ? ` Skipped because they need a free key: ${missing.map(k => names[k]).join(', ')}. <a href="#" onclick="openAPIPanel();return false">Add keys</a>` : ''}`;
  return missing.map(k => names[k]);
}
function openAPIPanel() { const d = document.getElementById('apiCard'); if (!d.open) d.showModal(); }

async function startHashScan() {
  HS.svc.vt    = document.getElementById('svcVTH').checked;
  HS.svc.md    = document.getElementById('svcMD').checked;
  HS.svc.kt    = document.getElementById('svcKT').checked;
  HS.svc.mb    = document.getElementById('svcMB').checked;
  HS.svc.tf    = document.getElementById('svcTF').checked;
  HS.svc.otx   = document.getElementById('svcOTX').checked;
  HS.svc.circl = document.getElementById('svcCIRCL').checked;
  HS.svc.ha    = document.getElementById('svcHA').checked;
  HS.svc.ms    = document.getElementById('svcMS').checked;
  vtKM = new KeyManager(effKeys('vt'), 'vt');
  const all = parseHashes(document.getElementById('hashInput').value);
  if (!all.length) { notify('error', 'No valid hashes'); return; }
  const seen = new Set();
  const hashes = all.filter(h => seen.has(h) ? false : (seen.add(h), true));
  HS.results = hashes.map((h, i) => ({ idx: i, hash: h, hashType: hashType(h), status: 'pending', vt: null, md: null, kt: null, mb: null, tf: null, otx: null, circl: null, ha: null, malshare: null, done: false }));
  HS.total = hashes.length; HS.processed = 0; HS.startTime = Date.now();
  HS.scanning = true; HS.stopped = false; HS.page = 0;
  HS.vtQueue = []; HS.vtWorkers = 0; HS.vtDone = 0; HS.vtResolve = null;
  document.getElementById('btnHashStart').disabled = true;
  document.getElementById('btnHashStop').disabled = false;
  document.getElementById('btnHashCSV').disabled = false;
  document.getElementById('btnHashJSON').disabled = false;
  show('hashProgressSection'); show('hashStatsRow'); show('hashResultsCard');
  renderHashRows(); refreshHashStats();
  notify('info', `Hash scan: ${hashes.length} · workers: ${HS.concurrency}`);
  const skipped = coverageNotice();
  if (skipped.length) notify('error', `No key for: ${skipped.join(', ')} — those sources are skipped. Add free keys under API Keys for accurate verdicts.`);
  else if (HS.svc.vt) { const per = Math.ceil(hashes.length / vtKM.count()) * (S.vtDelay / 1000); if (per > 60) notify('info', `VirusTotal: ${vtKM.count()} key(s) · ~${Math.ceil(per / 60)} min for vendor scores (free tier 4/min/key)`); }
  const queue = hashes.map((h, idx) => ({ h, idx }));
  await Promise.all(Array.from({ length: HS.concurrency }, async () => {
    while (queue.length > 0 && !HS.stopped) {
      const job = queue.shift(); if (!job) break;
      await scanHashRes(job.h, HS.results[job.idx]);
      HS.processed++;
      refreshHashStats();
      refreshHashProgress();
    }
  }));
  if (HS.vtWorkers || HS.vtQueue.length) {   // fast sources done — wait for the VirusTotal queue
    refreshHashProgress();
    await new Promise(res => { HS.vtResolve = res; if (!HS.vtWorkers) pumpVT(); });
  }
  HS.scanning = false;
  document.getElementById('btnHashStart').disabled = false;
  document.getElementById('btnHashStop').disabled = true;
  if (!HS.stopped) { notify('success', `Done! ${HS.total} hashes`); refreshHashProgress(true); }
}

function stopHashScan() { HS.stopped = true; HS.scanning = false; document.getElementById('btnHashStart').disabled = false; document.getElementById('btnHashStop').disabled = true; }

function renderHashRows() {
  const tbody = document.getElementById('hashResultsBody');
  const visible = getVisibleHashes();
  const start = HS.page * HS.pageSize;
  tbody.innerHTML = '';
  for (const r of visible.slice(start, start + HS.pageSize)) tbody.appendChild(makeHashRow(r));
  refreshHashPagination(visible.length);
}
function renderHashRow(idx) { const row = document.getElementById(`hrow-${idx}`); if (row) row.replaceWith(makeHashRow(HS.results[idx])); }
const HASH_STATUS_ORDER = { malicious: 0, suspicious: 1, error: 2, unknown: 3, scanning: 4, pending: 5, clean: 6 };

function getVisibleHashes() {
  let list = [...HS.results];
  if (HS.filter !== 'all') {
    if (HS.filter === 'error') list = list.filter(r => r.status === 'error' || r.status === 'unknown');
    else list = list.filter(r => r.status === HS.filter);
  }
  if (HS.search) { const q = HS.search.toLowerCase(); list = list.filter(r => r.hash.includes(q)); }
  list.sort((a, b) => {
    let va, vb;
    switch (HS.sortKey) {
      case 'idx': va = a.idx; vb = b.idx; break;
      case 'ti': va = calcDetection(a)?.sortKey ?? -1; vb = calcDetection(b)?.sortKey ?? -1; break;
      case 'threat': va = (a.vt?.label || a.mb?.family || a.tf?.family || '').toLowerCase(); vb = (b.vt?.label || b.mb?.family || b.tf?.family || '').toLowerCase(); break;
      case 'type': va = a.vt?.type || a.mb?.fileType || a.ha?.type || a.malshare?.fileType || ''; vb = b.vt?.type || b.mb?.fileType || b.ha?.type || b.malshare?.fileType || ''; break;
      case 'size': va = a.vt?.size ?? a.mb?.fileSize ?? a.malshare?.size ?? -1; vb = b.vt?.size ?? b.mb?.fileSize ?? b.malshare?.size ?? -1; break;
      case 'firstSeen': {
        const ts = r => { const arr = [r.vt?.firstSeen, r.mb?.firstSeen, r.tf?.firstSeen, r.otx?.firstSeen, r.malshare?.firstSeen].filter(t => typeof t === 'number' && t > 0); return arr.length ? Math.min(...arr) : -1; };
        va = ts(a); vb = ts(b); break;
      }
      case 'tags': va = ((a.mb?.tags || []).concat(a.tf?.tags || []).concat(a.otx?.tags || [])).join(',').toLowerCase(); vb = ((b.mb?.tags || []).concat(b.tf?.tags || []).concat(b.otx?.tags || [])).join(',').toLowerCase(); break;
      case 'status': va = HASH_STATUS_ORDER[a.status] ?? 9; vb = HASH_STATUS_ORDER[b.status] ?? 9; break;
      default: va = 0; vb = 0;
    }
    return va < vb ? -HS.sortDir : va > vb ? HS.sortDir : 0;
  });
  return list;
}

function fmtSize(b) {
  if (!b && b !== 0) return '—';
  const u = ['B','KB','MB','GB']; let i = 0, n = b;
  while (n >= 1024 && i < u.length-1) { n /= 1024; i++; }
  return `${n.toFixed(n < 10 ? 1 : 0)} ${u[i]}`;
}
function fmtDate(sec) { if (!sec) return '—'; return new Date(sec * 1000).toISOString().slice(0, 10); }

/** Per source: field, name, and what a real answer says → [tone, text]. */
const HASH_SRC = [
  ['vt', 'vt', 'VirusTotal', v => [v.mal >= 3 ? 'bad' : v.mal || v.sus ? 'warn' : 'good', `${v.mal}/${v.tot}`]],
  ['md', 'md', 'MetaDefender', v => [v.detected >= 3 ? 'bad' : v.detected ? 'warn' : 'good', `${v.detected ?? 0}/${v.total ?? 0}`]],
  ['kt', 'kt', 'Kaspersky', v => [{ Red: 'bad', Yellow: 'warn', Green: 'good' }[v.zone] || 'dim', v.zone || 'seen']],
  ['mb', 'mb', 'MalwareBazaar', v => ['bad', v.family || 'malware']],
  ['tf', 'tf', 'ThreatFox', v => (v.ioc_count ? ['bad', `${v.ioc_count} IOC${v.ioc_count > 1 ? 's' : ''}`] : null)],
  ['otx', 'otx', 'OTX', v => (v.pulse_count ? ['warn', `${v.pulse_count} reports`] : null)],
  ['circl', 'circl', 'CIRCL', v => (v.known_malicious ? ['bad', 'known bad'] : v.known_good ? ['good', 'known good'] : null)],
  ['ha', 'ha', 'Hybrid Analysis', v => { const t = String(v.verdict || '').toLowerCase(); return [t.includes('malicious') ? 'bad' : t.includes('suspicious') ? 'warn' : 'dim', v.verdict || 'seen']; }],
  ['ms', 'malshare', 'MalShare', () => ['warn', 'in repository']],
];
function hashSources(r) {
  const out = [], quiet = [], nokey = [], bad = [];
  for (const [k, field, name, say] of HASH_SRC) {
    const v = r[field]; if (!v || !HS.svc[k]) continue;
    if (v.nokey) nokey.push(name); else if (v.err) bad.push(`${name}: ${v.err}`); else { const x = v.missing ? null : say(v); if (x) out.push(`<span class="t-${x[0]}">${name} ${esc(x[1])}</span>`); else quiet.push(name); }
  }
  if (quiet.length) out.push(`<span class="t-dim" title="${esc(quiet.join(', '))}">${quiet.length} not seen</span>`);
  if (nokey.length) out.push(`<span class="t-dim" title="${esc(nokey.join(', '))}">${nokey.length} need a key</span>`);
  if (bad.length) out.push(`<span class="t-dim" title="${esc(bad.join('\n'))}">${bad.length} no answer</span>`);
  return out.length ? `<span class="src-l">${out.join('')}</span>` : dash();
}
/** The EICAR file: every antivirus flags it, and it is harmless. */
const EICAR = new Set(['44d88612fea8a8f36de82e1278abb02f', '3395856ce81f2b7382dee72602f798b642f14140', '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f']);
function makeHashRow(r) {
  const tr = document.createElement('tr'); tr.id = `hrow-${r.idx}`;
  const mb = r.mb || {}, tf = r.tf || {}, otx = r.otx || {}, circl = r.circl || {}, ms = r.malshare || {}, ha = r.ha || {}, md = r.md || {}, kt = r.kt || {}, vt = vtOK(r) ? r.vt : {}, det = calcDetection(r), tone = detTone(det);
  let detC = r.status === 'scanning' ? SPIN : dash();
  if (det) {
    const av = det.src === 'vt' || det.src === 'md', eng = det.engines || [];
    const tip = [av ? `${det.flagged} of ${det.total} antivirus engines flagged this file (${det.srcName})` : det.src === 'none' ? 'No source knows this file' : `${det.flagged} of ${det.total} intel sources flagged this file`,
      ...eng.slice(0, 25).map(x => `${x.engine}: ${x.result || x.category}`), eng.length > 25 ? `and ${eng.length - 25} more` : '', ...det.intelHits.map(c => `${c.engine}${c.result ? ': ' + c.result : ''}`), ...det.cov.unavailable].filter(Boolean).join('\n');
    detC = `<span title="${esc(tip)}">${det.src === 'none' ? '<span class="t-dim">Not seen</span>' : meter(`${det.flagged} / ${det.total}`, det.total ? det.flagged / det.total * 100 : 0, tone)}</span><small>${det.src === 'none' ? '' : (av ? det.srcName + ' engines' : 'intel sources')}${r.vtPending ? ` · VirusTotal ${SPIN}` : ''}</small>`;
  }
  const fam = [...new Set([vt.label, md.threatName, md.family, ...(kt.detections || []).slice(0, 1), mb.family, tf.family, ...(tf.families || []), ...(otx.malwareFamilies || []), ha.vxFamily].filter(Boolean))];
  if (EICAR.has(r.hash.toLowerCase())) fam.splice(0, fam.length, 'EICAR test file');
  const who = (otx.adversaries || []).slice(0, 2).join(', '), desc = EICAR.has(r.hash.toLowerCase()) ? 'Harmless file for testing antivirus. Every scanner flags it on purpose.' : buildDescription(r), good = !fam.length && circl.known_good && !circl.missing ? circl.productName || circl.product || 'Known software' : '';
  const size = vt.size ?? md.size ?? kt.size ?? mb.fileSize ?? ms.size ?? null, type = vt.type || md.fileType || kt.fileType || mb.fileType || ha.type || ms.fileType || '';
  const seen = [vt.firstSeen, toUnixSeconds(kt.firstSeen), mb.firstSeen, tf.firstSeen, otx.firstSeen, ms.firstSeen].filter(t => typeof t === 'number' && t > 0);
  const tags = [...new Set([...(vt.tags || []).slice(0, 3), ...(mb.tags || []).slice(0, 3), ...(tf.tags || []).slice(0, 3)])].slice(0, 5);
  const h = r.hash;
  tr.innerHTML = `<td><span class="mono" title="${h}">${h.slice(0, 12)}…${h.slice(-6)}</span><small>${r.hashType}${vt.name ? ' · ' + esc(vt.name) : ''}</small></td><td>${verdict(r.status)}</td><td>${detC}</td>
    <td style="max-width:300px">${fam.length || good ? `<b>${esc(fam[0] || good)}</b>` : desc ? '' : dash()}${fam.length > 1 ? `<small>also ${esc(fam.slice(1, 3).join(', '))}</small>` : ''}${who ? `<small>Actor: ${esc(who)}</small>` : ''}${desc ? `<small>${esc(desc)}</small>` : ''}</td>
    <td>${hashSources(r)}</td><td>${type ? esc(type) : dash()}<small>${[size ? fmtSize(size) : '', seen.length ? 'first seen ' + fmtDate(Math.min(...seen)) : ''].filter(Boolean).join(' · ')}</small>${tags.length ? `<small>${esc(tags.join(', '))}</small>` : ''}</td>
    <td style="max-width:170px">${openIn([['VirusTotal', `https://www.virustotal.com/gui/file/${h}`], ['MalwareBazaar', `https://bazaar.abuse.ch/sample/${h}/`]])}<details><summary class="t-dim">More</summary>${openIn([['MetaDefender', `https://metadefender.com/results/hash/${h}`], ['Kaspersky', `https://opentip.kaspersky.com/${h}/`], ['ThreatFox', `https://threatfox.abuse.ch/browse.php?search=ioc:${h}`], ['OTX', `https://otx.alienvault.com/indicator/file/${h}`], ['CIRCL', `https://hashlookup.circl.lu/lookup/${r.hashType.toLowerCase()}/${h}`], ['Hybrid Analysis', `https://www.hybrid-analysis.com/search?query=${h}`], ['MalShare', `https://malshare.com/sample.php?action=detail&hash=${h}`]])}</details></td>`;
  return tr;
}

function refreshHashStats() {
  const c = { clean: 0, suspicious: 0, malicious: 0, error: 0, unknown: 0 };
  for (const r of HS.results) if (r.status in c) c[r.status]++;
  setNum('hClean', c.clean); setNum('hSus', c.suspicious); setNum('hMal', c.malicious); setNum('hErr', c.error + c.unknown); setNum('hTotal', HS.results.length);
}
function refreshHashProgress(done = false) {
  const pct = HS.total ? Math.round(HS.processed / HS.total * 100) : 0, left = (HS.vtQueue?.length || 0) + (HS.vtWorkers || 0);
  document.getElementById('hashProgressFill').style.width = pct + '%';
  const vt = HS.svc.vt && HS.vtDone + left > 0 ? ` · VirusTotal ${HS.vtDone} of ${HS.vtDone + left}${HS.vtQueue?.length ? `, about ${Math.ceil(HS.vtQueue.length / Math.max(1, vtKM.count()) * S.vtDelay / 60000)} min left` : ''}` : '';
  document.getElementById('hashProgressText').textContent = `${HS.processed} of ${HS.total} checked${vt}`;
  document.getElementById('hashEtaText').textContent = done ? 'Finished' : eta(HS);
  if (done) { renderHashRows(); refreshHashStats(); } else drawHashScan();
}
function refreshHashPagination(total) {
  const pages = Math.ceil(total / HS.pageSize);
  const s = HS.page * HS.pageSize;
  const e = Math.min(s + HS.pageSize, total);
  document.getElementById('hashPageInfo').textContent = total ? `Showing ${s+1}–${e} of ${total}` : 'No results';
  const ctrl = document.getElementById('hashPageBtns'); ctrl.innerHTML = '';
  if (pages <= 1) return;
  const btn = (label, pg, dis) => { const b = document.createElement('button'); b.className = 'btn btn-ghost btn-sm' + (pg === HS.page ? ' btn-primary' : ''); b.style.minWidth = '30px'; b.textContent = label; b.disabled = dis; b.onclick = () => { HS.page = pg; renderHashRows(); }; return b; };
  ctrl.appendChild(btn('«', 0, HS.page === 0));
  ctrl.appendChild(btn('‹', HS.page-1, HS.page === 0));
  const lo = Math.max(0, Math.min(HS.page-2, pages-5));
  for (let p = lo; p < Math.min(lo+5, pages); p++) ctrl.appendChild(btn(p+1, p));
  ctrl.appendChild(btn('›', HS.page+1, HS.page >= pages-1));
  ctrl.appendChild(btn('»', pages-1, HS.page >= pages-1));
}

function sortHashes(key) { if (HS.sortKey === key) HS.sortDir *= -1; else { HS.sortKey = key; HS.sortDir = 1; } HS.page = 0; renderHashRows(); }
function setHashFilter(f, el) { HS.filter = f; HS.page = 0; pick(el); renderHashRows(); }
function updateHashSearch() { HS.search = document.getElementById('hashSearchInput').value.trim().toLowerCase(); HS.page = 0; renderHashRows(); }

function handleHashUpload(ev) {
  const file = ev.target.files[0]; if (!file) return;
  const reader = new FileReader();
  reader.onload = e => {
    const found = parseHashes(e.target.result);
    document.getElementById('hashInput').value = [...new Set(found)].join('\n');
    updateHashCount();
    notify('success', `${found.length} hashes loaded`);
  };
  reader.readAsText(file);
  ev.target.value = '';
}
function updateHashCount() {
  const all = parseHashes(document.getElementById('hashInput').value);
  const badge = document.getElementById('hashCountBadge');
  if (!all.length) { badge.style.display = 'none'; return; }
  const unique = new Set(all).size;
  badge.textContent = all.length === unique ? `${all.length} hashes` : `${all.length} total · ${unique} unique`;
  badge.style.display = 'inline-flex';
}
function clearHashes() { if (HS.scanning) stopHashScan(); document.getElementById('hashInput').value = ''; HS.results = []; hide('hashProgressSection'); hide('hashResultsCard'); updateHashCount(); }

function loadHashSamples() {
  document.getElementById('hashInput').value = [
    '44d88612fea8a8f36de82e1278abb02f',
    '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
    'ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa',
    '027cc450ef5f8c5f653329641ec1fed91f694e0d229928963b30f6b0d7d3a745',
  ].join('\n');
  updateHashCount();
}
function copyVisibleHashes() { const v = getVisibleHashes(); copyText(v.map(r => r.hash).join('\n'), `${v.length} copied`); }

function exportHashCSV() {
  const cols = ['Hash','Type','Status','Detection','Detection_Source','Sources_Answered','MD_Detected','MD_Total','MD_Threat','KL_Zone','KL_Status','KL_Detections','CIRCL_KnownMalicious','VT_Malicious','VT_Suspicious','VT_Total','VT_ThreatLabel','VT_Community','VT_FileType','VT_Name','VT_FirstSeen','VT_Engines','Description','MB_Family','MB_FileName','MB_FileType','MB_FileSize','MB_FirstSeen','MB_Tags','MB_Delivery','TF_IoC_Count','TF_Family','TF_ThreatType','TF_Confidence','TF_FirstSeen','TF_Tags','TF_Reporter','OTX_PulseCount','OTX_MalwareFamilies','OTX_Adversaries','OTX_Tags','CIRCL_KnownGood','CIRCL_Product','CIRCL_Package','HA_Verdict','HA_Family','HA_Type','HA_ThreatScore','MS_FileName','MS_FileType','MS_Size'];
  const rows = HS.results.map(r => {
    const mb = r.mb || {}, tf = r.tf || {}, otx = r.otx || {}, circl = r.circl || {}, ms = r.malshare || {}, ha = r.ha || {};
    const det = calcDetection(r);
    const vt = vtOK(r) ? r.vt : {};
    return [
      r.hash, r.hashType, r.status, det ? `${det.flagged}/${det.total}` : '', det?.srcName ?? '', det ? `${det.cov.answered}/${det.cov.enabled}` : '',
      r.md?.detected ?? '', r.md?.total ?? '', r.md?.threatName ?? '', r.kt?.zone ?? '', r.kt?.status ?? '', (r.kt?.detections || []).join(';'), r.circl?.known_malicious ?? '',
      vt.mal ?? '', vt.sus ?? '', vt.tot ?? '', vt.label ?? '', vt.rep ?? '', vt.type ?? '', vt.name ?? '', vt.firstSeen ?? '',
      (vt.engines || []).map(e => `${e.engine}:${e.result || e.category}`).join(';'),
      buildDescription(r) ?? '',
      mb.family ?? '', mb.fileName ?? '', mb.fileType ?? '', mb.fileSize ?? '', mb.firstSeen ?? '', (mb.tags || []).join(';'), mb.delivery ?? '',
      tf.ioc_count ?? 0, tf.family ?? '', (tf.threatTypes || []).join(';'), tf.confidence ?? '', tf.firstSeen ?? '', (tf.tags || []).join(';'), tf.reporter ?? '',
      otx.pulse_count ?? 0, (otx.malwareFamilies || []).join(';'), (otx.adversaries || []).join(';'), (otx.tags || []).join(';'),
      circl.known_good ? 'yes' : 'no', circl.productName ?? '', circl.packageName ?? '',
      ha.verdict ?? '', ha.vxFamily ?? '', ha.type ?? '', ha.threatScore ?? '',
      ms.fileName ?? '', ms.fileType ?? '', ms.size ?? '',
    ].map(v => `"${String(v).replace(/"/g,'""')}"`).join(',');
  });
  dl('hash-scan.csv', [cols.join(','), ...rows].join('\r\n'), 'text/csv');
}
function exportHashJSON() { const out = HS.results.map(r => ({ ...r, description: buildDescription(r), detection: calcDetection(r) })); dl('hash-scan.json', JSON.stringify(out, null, 2), 'application/json'); }

function saveSettings() {
  S.concurrency = parseInt(document.getElementById('concurrency').value);
  S.vtDelay = parseInt(document.getElementById('vtDelay').value) || 15000;
  S.corsProxy = document.getElementById('corsProxy').value;
  S.svc.vt = document.getElementById('svcVT').checked;
  S.svc.abuse = document.getElementById('svcAbuse').checked;
  S.svc.talos = document.getElementById('svcTalos').checked;
  try { if (!AUTH.token) sessionStorage.setItem('ipscn_tabkeys', JSON.stringify(tabKeys)); } catch {}
  try { localStorage.setItem('ipscn', JSON.stringify({ concurrency: S.concurrency, vtDelay: S.vtDelay, corsProxy: S.corsProxy, svc: S.svc })); } catch {}
}
function saveHashSettings() {
  HS.concurrency = parseInt(document.getElementById('hashConcurrency').value);
  try { localStorage.setItem('hashscn', JSON.stringify({ concurrency: HS.concurrency, svc: HS.svc })); } catch {}
}
function loadSettings() {
  S.keys = tabKeys;
  try {
    const d = JSON.parse(localStorage.getItem('ipscn') || '{}');
    let tk = null; try { tk = JSON.parse(sessionStorage.getItem('ipscn_tabkeys') || 'null'); } catch {}
    // migrate: keys used to be saved in localStorage — move them to this tab only and wipe them from disk
    if (d.keys) { if (!tk) tk = d.keys; delete d.keys; localStorage.setItem('ipscn', JSON.stringify(d)); }
    tabKeys = shapeKeys(tk); S.keys = tabKeys;
    try { sessionStorage.setItem('ipscn_tabkeys', JSON.stringify(tabKeys)); } catch {}
    if (d.concurrency) { S.concurrency = d.concurrency; document.getElementById('concurrency').value = d.concurrency; }
    if (d.vtDelay) { S.vtDelay = d.vtDelay; document.getElementById('vtDelay').value = d.vtDelay; }
    S.corsProxy = d.corsProxy || 'https://ip-reputation-scanner-avl5.onrender.com';
    document.getElementById('corsProxy').value = S.corsProxy;
    if (d.svc) { S.svc = { ...S.svc, ...d.svc }; document.getElementById('svcVT').checked = S.svc.vt; document.getElementById('svcAbuse').checked = S.svc.abuse; document.getElementById('svcTalos').checked = S.svc.talos; updateSvcToggle('vt'); updateSvcToggle('abuse'); updateSvcToggle('talos'); }
  } catch {}
  try {
    const h = JSON.parse(localStorage.getItem('hashscn') || '{}');
    if (h.concurrency) { HS.concurrency = h.concurrency; document.getElementById('hashConcurrency').value = h.concurrency; }
    if (h.svc) { HS.svc = { ...HS.svc, ...h.svc }; document.getElementById('svcVTH').checked = HS.svc.vt !== false; document.getElementById('svcMD').checked = HS.svc.md !== false; document.getElementById('svcKT').checked = HS.svc.kt !== false; document.getElementById('svcMB').checked = HS.svc.mb; document.getElementById('svcTF').checked = HS.svc.tf; document.getElementById('svcOTX').checked = HS.svc.otx; document.getElementById('svcCIRCL').checked = HS.svc.circl; document.getElementById('svcHA').checked = HS.svc.ha; document.getElementById('svcMS').checked = HS.svc.ms; updateHashSvcToggle(); }
  } catch {}
}
function updateSvcToggle() { saveSettings(); if (S.results.length && !S.scanning) renderAllRows(); }
const HASH_BOX = { vt: 'svcVTH', md: 'svcMD', kt: 'svcKT', mb: 'svcMB', tf: 'svcTF', otx: 'svcOTX', circl: 'svcCIRCL', ha: 'svcHA', ms: 'svcMS' };
function updateHashSvcToggle() { for (const [k, id] of Object.entries(HASH_BOX)) HS.svc[k] = document.getElementById(id).checked; saveHashSettings(); }

let apiOpen = false;

function themeNow() { return document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark'; }

function setTheme(t, save) { document.documentElement.setAttribute('data-theme', t); if (save) try { localStorage.setItem('theme', t); } catch {} }
function toggleTheme() { setTheme(themeNow() === 'light' ? 'dark' : 'light', true); }
try { matchMedia('(prefers-color-scheme: light)').addEventListener('change', e => { if (!localStorage.getItem('theme')) setTheme(e.matches ? 'light' : 'dark'); }); } catch (e) {}

function show(id) { document.getElementById(id)?.classList.add('show'); }
function hide(id) { document.getElementById(id)?.classList.remove('show'); }
function notify(type, msg) {
  const el = document.createElement('div'); el.className = 'toast';
  el.innerHTML = `<svg class="i"><use href="#i-${type === 'success' ? 'check' : type === 'info' ? 'target' : 'warn'}"/></svg>`;
  const tx = document.createElement('span'); tx.textContent = String(msg); el.append(tx); // plain text: server or feed text can never become HTML
  const host = document.querySelector('dialog[open]') || document.body, box = document.getElementById('notifStack'); if (box.parentNode !== host) host.append(box); // stay above an open sheet
  box.append(el); setTimeout(() => el.remove(), type === 'error' ? 8000 : 4500);
}
function esc(s) { return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }

async function testProxy() {
  const base = proxyBase();
  notify('info', `Probing ${base || 'local proxy'}…`);
  try {
    const r = await fetch(`${base}/api/health`);
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const h = await r.json();
    const has = new Set(h.endpoints || []);
    const required = ['/api/vt','/api/md','/api/kt','/api/mb','/api/tf','/api/otx','/api/circl','/api/malshare','/api/ha'];
    const missing = required.filter(e => !has.has(e));
    if (missing.length) notify('error', `Build ${h.build}: MISSING ${missing.join(', ')}. Redeploy server.js.`);
    else if (!/vt-scoring|^hash-v([6-9]|\d\d)/.test(h.build || '')) notify('error', `Build ${h.build}: VirusTotal hash scoring needs the newer server.js — redeploy.`);
    else notify('success', `Proxy OK (build ${h.build}) — all hash endpoints + VT file scoring present`);
  } catch (e) { notify('error', `Proxy unreachable: ${e.message}`); }
}
