'use strict';
// Threat intel and threat hunting. Everything shown comes from the live feed; every query is built here in the browser (kql.js + hunts.js).
const $ = id => document.getElementById(id);
const DAY = 864e5, FEED_KEY = 'soc_feed_v3', HUNT_KEY = 'soc_hunt_v1';
const TI = { snap: null, adv: null, iocs: null, cfg: null, sub: null, pane: 'overview', hist: [], k: {}, cve: new Map(), actorsByCve: {}, more: {}, tk: 0 };

// ═════════ small helpers
const tiEsc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const tiUrl = u => (/^https?:\/\//i.test(u || '') ? tiEsc(u) : '#');
const ext = (u, text) => `<a href="${tiUrl(u)}" target="_blank" rel="noopener">${tiEsc(text)}</a>`;
const icon = n => `<svg class="i" aria-hidden="true"><use href="#i-${n}"/></svg>`;
const tiAgo = t => { const s = Math.max(0, (Date.now() - t) / 1000); return s < 90 ? 'just now' : s < 5400 ? `${Math.round(s / 60)} min ago` : s < 129600 ? `${Math.round(s / 3600)} h ago` : `${Math.round(s / 86400)} days ago`; };
const tiDate = t => (t ? new Date(t).toLocaleString([], { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' }) : '');
const tiDay = t => (t ? new Date(t).toLocaleDateString([], { day: '2-digit', month: 'short', year: 'numeric' }) : '');
const plural = (n, w, many) => `${Number(n || 0).toLocaleString()} ${n === 1 ? w : many || w + 's'}`;
const tiTerms = () => $('tiSearch').value.trim().toLowerCase().split(/\s+/).filter(Boolean);
const tiHas = (text, terms) => !terms.length || terms.every(t => String(text).toLowerCase().includes(t));
const isAu = c => /^(AU|NZ|Australia|New Zealand)$/i.test(c || '');
/** Write only when something changed: no flicker, no lost scroll position while the page refreshes itself. */
const put = (el, html) => { el = typeof el === 'string' ? $(el) : el; if (el._h !== html) { el._h = html; el.innerHTML = html; } };
const pill = (cls, text) => `<span class="pill ${cls}">${tiEsc(text)}</span>`;
const SEV = { Critical: 'p-bad', High: 'p-warn', Medium: '', Low: '', Info: '' };
const sevPill = s => pill(SEV[s] ?? '', s || 'Unknown');
const PRI = { P1: ['p-bad', 'Priority 1'], P2: ['p-warn', 'Priority 2'], P3: ['', 'Priority 3'] };
const priPill = p => (PRI[p] ? pill(...PRI[p]) : '');
const KIND = { apt: 'Nation-state', ransomware: 'Ransomware', crime: 'Cybercrime', malware: 'Malware' };
const cveChip = id => `<button class="chip" data-cve="${tiEsc(id)}">${tiEsc(id)}</button>`;
const actorChip = n => `<button class="chip" data-actor="${tiEsc(n)}">${tiEsc(n)}</button>`;
/** Hunts that are also a topic in the news, with the name of the topic. */
const TOPIC = { spray: 'Password spraying', 'mfa-fatigue': 'MFA fatigue', 'device-code': 'Device-code phishing', 'stolen-session': 'Session theft', 'oauth-consent': 'OAuth app abuse', 'app-credential': 'App secrets added by attackers', 'qr-code': 'QR code phishing', 'email-bomb': 'E-mail bombing',
  'teams-helpdesk': 'Fake help desk calls', clickfix: 'ClickFix', rmm: 'Remote-access tool abuse', 'cred-dump': 'Credential dumping', 'edr-tamper': 'Security tools switched off', 'vuln-driver': 'Vulnerable drivers', ransomware: 'Ransomware', exfil: 'Data theft', sideload: 'DLL side-loading',
  infostealer: 'Infostealers', 'dev-supply': 'Supply-chain packages', linux: 'Linux malware', webshell: 'Web shells', 'fg-admin': 'FortiGate attacks', 'fg-vpn': 'VPN attacks', 'dns-tunnel': 'DNS tunnelling', 'ai-malware': 'AI-driven malware', 'ai-agent': 'AI agent abuse', 'ai-injection': 'Prompt injection',
  'ai-exposed': 'Exposed AI servers', 'ai-phish': 'Fake AI apps', 'ai-keys': 'Leaked cloud and AI keys' };
/** What counts as a report. Social posts are quick but unchecked: shown when asked for. New NVD entries have their own tab: shown here when searched. */
const okSocial = i => $('tiSource').value === i.source || (i.type === 'social' ? $('tiSocial').checked : i.source !== 'NVD Critical (24h)' || tiTerms().length > 0 || !!$('tiPri').value);
const huntChip = id => { const h = HUNTS.BY_ID.get(id); return h ? `<button class="chip" data-hunt="${id}">${tiEsc(h.name)}</button>` : ''; };
const skeleton = '<div class="pad"><div class="sk"></div><div class="sk"></div><div class="sk"></div><div class="sk"></div><div class="sk"></div></div>';
/** Shorten at the end of a word. */
const cut = (s, n) => (String(s).length <= n ? String(s) : String(s).slice(0, n + 1).replace(/[\s,;:–-]+\S*$/, '') + '…');
const emptyRow = (n, text) => `<tr><td colspan="${n}" class="empty">${text}</td></tr>`;

async function tiApi(path, opts = {}) {
  const headers = { 'Content-Type': 'application/json' };
  if (AUTH.token) headers.Authorization = 'Bearer ' + AUTH.token;
  const r = await fetch(`${authBase()}${path}`, { signal: AbortSignal.timeout(110000), ...opts, headers });
  let d = {}; try { d = await r.json(); } catch {}
  if (!r.ok) throw new Error(d.error || `The server answered ${r.status}`);
  return d;
}

// ═════════ live feed: last copy at once, new copy as soon as the server has it, then every two minutes
function tiStart() {
  if (!TI.started) {
    TI.started = true;
    try { const c = JSON.parse(localStorage.getItem(FEED_KEY) || 'null'); if (c && c.items && Date.now() - c.generated < 3 * DAY) tiUse(c); } catch {}
    for (const id of ['tiNews', 'tiRec', 'tiTrend']) if (!TI.snap) put(id, skeleton);
    tiLoad(); tiConfig();
    setInterval(tiTick, 20000);
    document.addEventListener('visibilitychange', tiTick);
  } else tiTick();
  tiDraw();
}
function tiTick() {
  tiLive(); if (document.hidden || !(S.mode === 'intel' || S.mode === 'hunt')) return;
  if (Date.now() - (TI.asked || 0) > 120e3) tiLoad();
  if (TI.adv && Date.now() - TI.advAt > 10 * 60e3 && ['adv', 'ai', 'report'].includes(TI.pane)) tiLoadAdv();
  if (TI.iocs && Date.now() - TI.iocsAt > 5 * 60e3 && TI.pane === 'iocs') tiLoadIocs();
}
function tiLive() {
  const b = $('live'); b.style.visibility = S.mode === 'intel' || S.mode === 'hunt' ? '' : 'hidden'; // the scan pages do not use the feed
  const age = TI.snap ? Date.now() - TI.snap.generated : 0;
  b.className = 'live ' + (TI.err ? 'off' : !TI.snap ? 'wait' : age > 15 * 60e3 ? 'old' : '');
  $('tiUpdated').textContent = TI.err ? (TI.snap ? `No connection, copy from ${tiDate(TI.snap.generated)}` : 'Feed not reachable') : !TI.snap ? 'Loading' : age > 15 * 60e3 ? `Updating, copy from ${tiAgo(TI.snap.generated)}` : `Live, ${tiAgo(TI.snap.generated)}`;
}
function tiUse(d) {
  TI.snap = d; TI.cve = new Map(d.cves.map(c => [c.cve, c])); TI.actorsByCve = {};
  for (const a of d.actors || []) for (const c of a.cves || []) (TI.actorsByCve[c] = TI.actorsByCve[c] || []).push(a.name);
  TI.recs = HUNTS.recommend(d.items.filter(i => i.type === 'news' || i.type === 'research'), { max: 12 });
  const sel = $('tiSource'), cur = sel.value;
  put(sel, '<option value="">All sources</option>' + d.sources.map(s => `<option>${tiEsc(s.name)}</option>`).join('')); sel.value = cur;
}
async function tiLoad(force) {
  if (TI.loading) return; TI.loading = true; TI.asked = Date.now();
  try {
    const d = await tiApi('/api/intel/feed' + (force ? `?t=${Math.floor(Date.now() / 60000)}` : ''));
    TI.err = '';
    if (!TI.snap || d.generated > TI.snap.generated) { tiUse(d); tiDraw(); try { localStorage.setItem(FEED_KEY, JSON.stringify(d)); } catch {} }
    if (!TI.ahead) { TI.ahead = true; setTimeout(() => { tiLoadAdv(); tiLoadIocs(); }, 1500); } // the next tabs are ready before they are opened
    // the first answer can be an older copy from the edge while the server builds a new one: ask again shortly
    if (Date.now() - d.generated > 150e3 && (TI.again = (TI.again || 0) + 1) <= 5) setTimeout(() => tiLoad(), 6000); else TI.again = 0;
  } catch (e) { TI.err = e.message; if (!TI.snap) put('tiNews', `<div class="empty">The feed did not load: ${tiEsc(e.message)}<br><button class="btn btn-sm" style="margin-top:10px" onclick="tiLoad(true)">Try again</button></div>`); }
  finally { TI.loading = false; tiLive(); }
}
async function tiConfig() {
  try { TI.cfg = await tiApi('/api/intel/config'); } catch { TI.cfg = {}; }
  TI.sub = null; if (AUTH.token) { try { TI.sub = (await tiApi('/api/intel/subscription')).subscribed; } catch {} }
  const b = $('tiSubBtn'); b.classList.toggle('on', !!TI.sub); b.lastElementChild.textContent = TI.sub ? 'E-mail alerts are on' : 'Email me alerts';
}
async function tiToggleSub() {
  if (!AUTH.token) { openAPIPanel(); return notify('info', 'Sign in with your work e-mail to get alerts'); }
  if (TI.sub && !confirm('Stop the e-mail alerts?')) return;
  const b = $('tiSubBtn'); b.disabled = true;
  try { const r = await tiApi('/api/intel/subscribe', { method: 'POST', body: JSON.stringify({ on: !TI.sub }) }); notify('success', r.subscribed ? `Alerts are on. A confirmation was sent to ${r.email}` : 'Alerts are off'); }
  catch (e) { notify('error', e.message); } finally { b.disabled = false; tiConfig(); }
}

// ═════════ which view is open (#intel/cves, #hunt/library, #ip, #hash; from e-mails: #cve/CVE-2026-1234, #attack/<id>)
const PANES = { overview: 'tiPaneOverview', cves: 'tiPaneCves', adv: 'tiPaneAdv', actors: 'tiPaneActors', iocs: 'tiPaneIocs', ai: 'tiPaneAi', report: 'tiPaneReport' };
const HPANES = { now: 'huNow', library: 'huLibrary', paste: 'huPaste', lists: 'huLists' };
function route() {
  const [m, sub, id] = location.hash.replace(/^#/, '').split('/');
  if (m === 'cve' && /^CVE-\d{4}-\d{4,7}$/i.test(sub || '')) { switchMode('intel'); tiPane('cves'); return go('cve', sub.toUpperCase()); }
  if (m === 'attack' && sub) { switchMode('intel'); tiPane('iocs'); return go('attack', decodeURIComponent(sub)); }
  if (m === 'hunt') { HU.pane = HPANES[sub] ? sub : HU.pane; return switchMode('hunt'); }
  if (m === 'ip' || m === 'hash') return switchMode(m);
  TI.pane = PANES[sub] ? sub : sub === 'watcher' ? 'overview' : m === 'intel' && !sub ? 'overview' : TI.pane;
  switchMode('intel');
}
function tiPane(name) { if (location.hash !== `#intel/${name}`) location.hash = `intel/${name}`; else { TI.pane = name; tiDraw(); } }
function tabs(attr, cur) { document.querySelectorAll(`[${attr}]`).forEach(b => { const on = b.getAttribute(attr) === cur; b.setAttribute('aria-selected', on); b.tabIndex = on ? 0 : -1; if (on && b.offsetParent) b.parentNode.scrollLeft = Math.max(0, b.offsetLeft - 60); }); }
function tiDraw() {
  if (S.mode === 'hunt') return huDraw();
  if (S.mode !== 'intel') return;
  tabs('data-pane', TI.pane);
  for (const [k, id] of Object.entries(PANES)) $(id).classList.toggle('hidden', k !== TI.pane);
  $('tiFilters').classList.toggle('hidden', TI.pane === 'report');
  $('tiSource').classList.toggle('hidden', !['overview', 'cves'].includes(TI.pane)); $('tiPri').classList.toggle('hidden', !['overview', 'cves'].includes(TI.pane));
  if (['adv', 'ai', 'report'].includes(TI.pane)) tiLoadAdv();
  if (TI.pane === 'iocs') tiLoadIocs();
  if (TI.pane === 'report') return tiRepShow();
  if (TI.snap) { counts(); ({ overview: drawOverview, cves: drawCves, adv: tiRenderAdv, actors: drawActors, iocs: drawIocs, ai: drawAi })[TI.pane](); }
  else for (const id of ['tiCves', 'tiActors']) put(id, emptyRow(7, 'Loading the live feed'));
}
function counts() {
  const s = TI.snap, set = (id, n) => { $(id).textContent = n == null ? '' : n.toLocaleString(); };
  set('tiCnt_cves', s.cves.length); set('tiCnt_actors', s.actors.length); set('tiCnt_ai', s.items.filter(i => (i.ai || []).length && okSocial(i)).length + s.cves.filter(c => (c.ai || []).length).length);
  set('tiCnt_adv', TI.adv ? tiAdvFilter(TI.adv.items, tiAdvQuery()).length : null); set('tiCnt_iocs', TI.iocs ? TI.iocs.attacks.length : null);
}
const priOk = (c, pri) => !pri || (pri === 'KEV' ? c.kev || c.exploitation === 'active' : pri === 'AI' ? (c.ai || []).length : pri === 'AU' ? c.au : c.priority === pri);
function shownItems() {
  const terms = tiTerms(), src = $('tiSource').value, pri = $('tiPri').value;
  return TI.snap.items.filter(i => okSocial(i) && (!src || i.source === src) && tiHas(`${i.title} ${i.summary} ${i.source} ${(i.cves || []).join(' ')} ${(i.actorNames || []).join(' ')} ${(i.ai || []).join(' ')}`, terms)
    && (!pri || (pri === 'AI' ? (i.ai || []).length : pri === 'AU' ? i.au : (i.cves || []).some(id => TI.cve.has(id) && priOk(TI.cve.get(id), pri)))));
}

// ═════════ overview
const itemRow = i => `<div class="it" data-item="${tiEsc(i.id)}"><button class="lnk">${tiEsc(i.title)}</button>
  <div class="m">${tiEsc(i.source)} · ${tiAgo(i.published)}${i.au ? ' · Australia' : ''}${(i.ai || []).length ? ` · ${tiEsc(i.ai[0])}` : ''}${i.iocCount ? ` · <b>${plural(i.iocCount, 'IOC')}</b>` : ''}</div>
  ${(i.actorNames || []).length || (i.cves || []).length ? `<div class="chips">${(i.actorNames || []).slice(0, 3).map(actorChip).join('')}${(i.cves || []).slice(0, 4).map(cveChip).join('')}${(i.cves || []).length > 4 ? `<span class="muted">+${i.cves.length - 4}</span>` : ''}</div>` : ''}</div>`;
function drawOverview() {
  const s = TI.snap, now = Date.now(), items = shownItems(), age = t => now - t;
  const n24 = s.items.filter(i => okSocial(i) && age(i.published) < DAY), hot = s.cves.filter(c => c.kev || c.exploitation === 'active'), kevNew = s.cves.filter(c => c.kevDate && age(Date.parse(c.kevDate)) < 7 * DAY).length;
  const p1 = s.cves.filter(c => c.priority === 'P1'), p1New = p1.filter(c => age(c.firstSeen) < DAY).length, ok = s.sources.filter(x => x.ok).length;
  const vic = s.attacks.filter(a => age(a.published) < DAY).length, before = s.attacks.filter(a => age(a.published) >= DAY && age(a.published) < 2 * DAY).length, covers = s.attacks.some(a => age(a.published) > 2 * DAY);
  const tile = (label, n, sub, attr) => `<button class="tile" ${attr}><span>${label}</span><b>${n.toLocaleString()}</b><small>${sub}</small></button>`;
  put('tiStats', tile('New reports, 24 hours', n24.length, `from ${plural(new Set(n24.map(i => i.source)).size, 'source')}`, 'data-go="intel/overview"')
    + tile('Priority 1 CVEs', p1.length, p1New ? `${p1New} new in 24 hours` : 'none new in 24 hours', 'data-go="intel/cves" data-pri="P1"')
    + tile('Exploited CVEs in the news', hot.length, kevNew ? `${kevNew} added to CISA KEV this week` : 'no new CISA KEV entry this week', 'data-go="intel/cves" data-pri="KEV"')
    + tile('Ransomware victims, 24 hours', vic, covers ? `${before} the day before` : 'from leak sites', 'data-go="intel/actors"'));
  const off = s.sources.filter(x => !x.ok).map(x => x.name);
  put('tiNote', tiEsc(`What attackers are doing now, from ${plural(ok, 'live source')}.${off.length ? ` Not answering: ${off.slice(0, 3).join(', ')}${off.length > 3 ? ` and ${off.length - 3} more` : ''}.` : ''}`));
  const n = TI.more.news || 30;
  $('tiNewsCount').textContent = plural(items.length, 'report');
  put('tiNews', items.slice(0, n).map(itemRow).join('') + (items.length > n ? `<button class="more" data-more="news">Show ${Math.min(60, items.length - n)} more</button>` : '') || '<div class="empty">No report matches. Clear the search or the filters.</div>');
  put('tiRec', TI.recs.slice(0, 5).map(r => `<div class="it flex"><div style="min-width:0;flex:1"><button class="lnk" data-hunt="${r.hunt.id}">${tiEsc(r.hunt.name)}</button><div class="m">${plural(r.count, 'report')} this week · ${tiEsc(r.hunt.tactic)}</div></div><button class="btn btn-sm" data-hunt="${r.hunt.id}">Hunt</button></div>`).join('') || '<div class="empty">Nothing stands out this week.</div>');
  put('tiTrend', trends(s).map(t => `<div class="it flex"><div style="min-width:0;flex:1"><button class="lnk" ${t.attr}>${tiEsc(t.name)}</button><div class="m">${t.type} · ${plural(t.src, 'source')}</div></div>${t.move ? pill(t.move === 'New' ? 'p-bad' : 'p-warn', t.move) : ''}<b class="num">${t.n}</b></div>`).join('') || '<div class="empty">No topic has two reports yet.</div>');
  const w = s.watcher, words = ((w && w.words) || []).filter(x => x.m24 > 0).sort((a, b) => b.m24 - a.m24).slice(0, 10); $('tiWatcherCard').classList.toggle('hidden', !words.length);
  if (words.length) { $('tiWatcherAt').textContent = tiAgo(w.pushedAt); put('tiWatcher', words.map(x => `<div class="it flex"><button class="lnk" style="flex:1" data-actor="${tiEsc(x.name)}">${tiEsc(x.name)}</button><span class="muted">${plural(x.m24, 'mention')} in 24 h</span></div>`).join('')); }
}
/** Topics by number of reports in the last 48 hours. "Up" compares the share of reports, not the count: sources only keep their latest articles, so older days always look quieter. */
function trends(s) {
  const now = Date.now(), t = new Map(), tot = [0, 0];
  for (const i of s.items) {
    if ((i.type !== 'news' && i.type !== 'research') || now - i.published > 7 * DAY) continue; const old = now - i.published > 2 * DAY ? 1 : 0; tot[old]++;
    const keys = [...(i.actorNames || []).map(n => ['a', n]), ...(i.hunts || []).filter(h => TOPIC[h]).map(h => ['h', h]), ...new Set((i.cves || []).map(c => TI.cve.get(c)).filter(c => c && c.product).map(c => (c.product.length > 34 ? c.vendor : c.product)))].map(k => (Array.isArray(k) ? k : ['p', k]));
    for (const [k, v] of keys) { const x = t.get(k + v) || { k, v, n: [0, 0], src: new Set() }; x.n[old]++; if (!old) x.src.add(i.source); t.set(k + v, x); }
  }
  return [...t.values()].filter(x => x.n[0] >= 2).sort((a, b) => b.src.size - a.src.size || b.n[0] - a.n[0]).slice(0, 9).map(x => {
    const share = x.n[0] / Math.max(1, tot[0]), was = x.n[1] / Math.max(1, tot[1]);
    return { name: x.k === 'h' ? TOPIC[x.v] : x.v, type: { a: 'Actor or malware', h: 'Technique', p: 'Product' }[x.k], n: x.n[0], src: x.src.size, move: tot[1] < 20 ? '' : !x.n[1] ? 'New' : x.n[0] >= 3 && share > was * 1.5 ? 'Up' : '',
      attr: x.k === 'a' ? `data-actor="${tiEsc(x.v)}"` : x.k === 'h' ? `data-hunt="${tiEsc(x.v)}"` : `data-find="${tiEsc(x.v)}"` };
  });
}

// ═════════ CVEs
const signals = c => [c.kev || c.exploitation === 'active' ? pill('p-bad', 'Exploited') : '', /known/i.test(c.ransomware || '') && !/unknown/i.test(c.ransomware) ? pill('p-bad', 'Ransomware') : '', (c.pocs || []).length ? pill('p-warn', 'Public exploit') : '', c.au ? pill('', 'Australia') : '', (c.ai || []).length ? pill('', 'AI') : ''].filter(Boolean).join(' ');
const pct = x => (x == null ? '–' : x < 0.001 ? '<0.1%' : `${(x * 100).toFixed(1)}%`);
function drawCves() {
  const s = TI.snap, terms = tiTerms(), src = $('tiSource').value, pri = $('tiPri').value, sort = $('tiCveSort').value;
  let l = s.cves.filter(c => priOk(c, pri) && (!src || (c.sources || []).includes(src)) && tiHas(`${c.cve} ${c.vendor || ''} ${c.product || ''} ${c.description || ''} ${c.cwe || ''} ${(TI.actorsByCve[c.cve] || []).join(' ')}`, terms));
  if (sort === 'new') l = l.slice().sort((a, b) => b.firstSeen - a.firstSeen);
  if (sort === 'kev') l = l.filter(c => c.kev).sort((a, b) => String(b.kevDate).localeCompare(String(a.kevDate)));
  put('tiCves', l.map(c => `<tr data-cve="${tiEsc(c.cve)}"><td>${priPill(c.priority)}</td><td><button class="lnk">${tiEsc(c.product || c.vendor || c.cve)}</button><small><span class="mono">${tiEsc(c.cve)}</span>${c.vendor && c.product && !c.product.toLowerCase().includes(c.vendor.toLowerCase()) ? ` · ${tiEsc(c.vendor)}` : ''}</small></td>
    <td class="num">${c.cvss ?? '–'}</td><td class="num">${pct(c.epss)}</td><td class="sig">${signals(c) || '<span class="muted">–</span>'}</td><td class="hide-s">${(TI.actorsByCve[c.cve] || []).slice(0, 2).map(tiEsc).join(', ') || '<span class="muted">–</span>'}</td><td class="num muted">${sort === 'kev' ? tiEsc(c.kevDate || '') : tiAgo(c.firstSeen)}</td></tr>`).join('')
    || emptyRow(7, terms.length && /^cve-\d{4}-\d{4,7}$/i.test(terms[0]) ? `Not in the news feed. <button class="btn btn-sm" data-cve="${tiEsc(terms[0].toUpperCase())}">Look up ${tiEsc(terms[0].toUpperCase())}</button>` : 'No CVE matches. Clear the search or the filters.'));
}

// ═════════ actors
function drawActors() {
  const s = TI.snap, terms = tiTerms(), kind = $('tiActKind').value;
  let l = s.actors.filter(a => (!kind || a.kind === kind) && tiHas(`${a.name} ${KIND[a.kind] || a.kind} ${a.origin} ${a.cves.join(' ')} ${(a.recentVictims || []).map(v => `${v.victim} ${v.country}`).join(' ')}`, terms));
  if ($('tiActSort').value !== 'score') l = l.slice().sort((x, y) => (y.last || 0) - (x.last || 0));
  put('tiActors', l.map(a => `<tr data-actor="${tiEsc(a.name)}"><td><button class="lnk">${tiEsc(a.name)}</button>${a.origin ? `<small>${tiEsc(a.origin)}</small>` : ''}</td><td>${tiEsc(KIND[a.kind] || a.kind)}</td><td class="num">${a.mentions || '–'}</td><td class="num">${a.victims7d || '–'}</td><td class="hide-s">${a.cves.slice(0, 2).map(cveChip).join('')}${a.cves.length > 2 ? `<span class="muted">+${a.cves.length - 2}</span>` : ''}</td><td class="num muted">${a.last ? tiAgo(a.last) : ''}</td></tr>`).join('') || emptyRow(6, 'No actor matches.'));
  const v = s.attacks.filter(a => tiHas(`${a.group} ${a.victim} ${a.country}`, terms)).sort((x, y) => y.published - x.published), n = TI.more.vic || 40;
  $('tiAttCount').textContent = `${plural(v.length, 'victim')}, newest first`;
  put('tiAttacks', v.slice(0, n).map(a => `<div class="it"><b>${tiEsc(a.victim)}</b><div class="m"><button class="lnk" data-actor="${tiEsc(a.group)}">${tiEsc(a.group)}</button>${a.country ? ` · ${tiEsc(a.country)}` : ''} · ${tiAgo(a.published)}</div></div>`).join('') + (v.length > n ? '<button class="more" data-more="vic">Show more</button>' : '') || '<div class="empty">No victim matches.</div>');
}

// ═════════ attacks and IOCs
const TYPE_NAME = { ipv4: 'IP', ipv6: 'IPv6', domain: 'Domain', url: 'URL', sha256: 'SHA256', sha1: 'SHA1', md5: 'MD5' };
const IOC_NAME = { ips: 'IP addresses', ip6: 'IPv6 addresses', cidrs: 'IP ranges', domains: 'Domains', urls: 'URLs', emails: 'E-mail addresses', sha256: 'SHA256', sha1: 'SHA1', md5: 'MD5', userAgents: 'User agents and markers' };
const IOC_ONE = { ips: 'IP address', ip6: 'IPv6 address', cidrs: 'IP range', domains: 'domain', urls: 'URL', emails: 'e-mail address', sha256: 'SHA256 hash', sha1: 'SHA1 hash', md5: 'MD5 hash', userAgents: 'user agent' };
const iocCount = (k, n) => plural(n, IOC_ONE[k] || k, (IOC_ONE[k] || k) + (/s[sh]$/.test(IOC_ONE[k]) ? 'es' : 's'));
const csvUrl = (days, type) => `${authBase()}/api/intel/iocs.csv?days=${days}${type ? `&type=${type}` : ''}`;
async function tiLoadIocs(force) {
  if (TI.iocsBusy || (TI.iocs && !force && Date.now() - TI.iocsAt < 120e3)) return; TI.iocsBusy = true;
  try { TI.iocs = await tiApi('/api/intel/iocs'); TI.iocsAt = Date.now(); if (TI.snap && S.mode === 'intel') { counts(); if (TI.pane === 'iocs') drawIocs(); } if (S.mode === 'hunt') huDraw(); }
  catch (e) { if (!TI.iocs) put('tiIocs', `<div class="card empty">${tiEsc(e.message)}</div>`); } finally { TI.iocsBusy = false; }
}
function drawIocs() {
  const d = TI.iocs; if (!d) return put('tiIocs', `<div class="card">${skeleton}</div>`);
  const terms = tiTerms(), rows = d.recent.filter(e => tiHas(`${e.v} ${e.t} ${e.threat} ${e.src}`, terms)), refs = new Set(terms.length ? rows.map(e => e.ref) : []), n = TI.more.ioc || 60;
  const att = d.attacks.filter(a => refs.has(a.link) || tiHas(`${a.title} ${a.summary} ${a.source} ${a.actors.join(' ')} ${a.cves.join(' ')} ${(a.story || []).join(' ')} ${a.ai.join(' ')}`, terms));
  put('tiIocs', `<div class="card"><div class="card-h"><h2>Attacks with published IOCs</h2><span class="muted">${plural(att.length, 'attack')}, kept for 90 days</span></div><div class="list">${att.map(a => `<div class="it" data-attack="${tiEsc(a.id)}"><button class="lnk">${tiEsc(a.title)}</button><div class="m">${tiEsc(a.source)} · ${tiDay(a.published)} · <b>${plural(a.iocCount, 'IOC')}</b>${a.pinned ? ' · tracked' : ''}${a.au ? ' · Australia' : ''}</div>
      ${(a.summary || (a.story || [])[0]) ? `<p>${tiEsc(cut(a.summary || a.story[0], 230))}</p>` : ''}${a.actors.length || a.cves.length ? `<div class="chips">${a.actors.slice(0, 4).map(actorChip).join('')}${a.cves.slice(0, 4).map(cveChip).join('')}</div>` : ''}</div>`).join('') || '<div class="empty">No attack matches.</div>'}</div></div>
    <div class="card"><div class="card-h"><h2>All IOCs</h2><span class="muted">${plural(d.total, 'IOC')}, ${d.last24h} new in 24 hours</span><span class="right"><a class="btn btn-sm" href="${csvUrl(7)}">CSV, 7 days</a><a class="btn btn-sm" href="${csvUrl(30)}">30 days</a><a class="btn btn-sm btn-primary" href="#hunt/lists">${icon('target')}Hunt with this list</a></span></div>
    <div class="table-wrap"><table><thead><tr><th>Indicator</th><th>Type</th><th>Reported in</th><th class="num">First seen</th></tr></thead><tbody>${rows.slice(0, n).map(e => `<tr><td class="mono clip" title="${tiEsc(e.v)}">${tiEsc(e.v)}</td><td>${TYPE_NAME[e.t] || tiEsc(e.t)}</td><td>${ext(e.ref, e.threat)}<small>${tiEsc(e.src)}</small></td><td class="num muted">${tiAgo(e.first)}</td></tr>`).join('') || emptyRow(4, 'No IOC matches.')}</tbody></table></div>${rows.length > n ? '<button class="btn btn-ghost more" style="width:100%" data-more="ioc">Show more</button>' : ''}</div>`);
}

// ═════════ AI threats
function drawAi() {
  const s = TI.snap, terms = tiTerms(), sel = $('tiAiCat'), cat = sel.value, all = s.items.filter(i => (i.ai || []).length && okSocial(i)), n = {};
  for (const i of all) for (const t of i.ai) n[t] = (n[t] || 0) + 1;
  put(sel, '<option value="">All AI attack types</option>' + Object.entries(n).sort((a, b) => b[1] - a[1]).map(([t, c]) => `<option value="${tiEsc(t)}">${tiEsc(t)} (${c})</option>`).join('')); sel.value = cat;
  const fits = (x, text) => (!cat || (x.ai || []).includes(cat)) && tiHas(text, terms);
  const items = all.filter(i => fits(i, `${i.title} ${i.summary} ${i.source} ${i.ai.join(' ')}`)), cves = s.cves.filter(c => (c.ai || []).length && fits(c, `${c.cve} ${c.vendor} ${c.product} ${c.description}`));
  const cur = (s.curated || []).filter(a => a.kind === 'ai' && fits(a, `${a.title} ${a.summary}`)), adv = TI.adv ? TI.adv.items.filter(a => a.ai && tiHas(tiAdvText(a), terms)).sort(tiAdvOrder).slice(0, 40) : null, k = TI.more.ai || 25;
  put('tiAi', `${cur.length ? `<div class="card"><div class="card-h"><h2>Tracked campaigns</h2></div><div class="list">${cur.map(a => `<div class="it" data-attack="${tiEsc(a.id)}"><button class="lnk">${tiEsc(a.title)}</button><div class="m">${tiDay(a.published)} · <b>${plural(a.iocCount, 'IOC')}</b></div><p>${tiEsc(a.summary)}</p></div>`).join('')}</div></div>` : ''}
    <div class="split" style="margin-top:16px"><div class="card"><div class="card-h"><h2>AI attacks in the news</h2><span class="muted">${plural(items.length, 'report')}</span></div><div class="list">${items.slice(0, k).map(itemRow).join('') || '<div class="empty">No report matches.</div>'}${items.length > k ? '<button class="more" data-more="ai">Show more</button>' : ''}</div></div>
    <div class="stack"><div class="card"><div class="card-h"><h2>Flaws in AI products</h2><span class="muted">${plural(cves.length, 'CVE')}</span></div><div class="list">${cves.map(c => `<div class="it" data-cve="${tiEsc(c.cve)}" style="cursor:pointer"><button class="lnk">${tiEsc(c.product || c.vendor || c.cve)}</button><div class="m">${tiEsc(c.cve)} · CVSS ${c.cvss ?? 'n/a'}${c.kev ? ' · exploited' : ''}</div></div>`).join('') || '<div class="empty">None in the news now.</div>'}</div></div>
    <div class="card"><div class="card-h"><h2>AI advisories</h2><span class="muted">last 45 days</span></div><div class="list">${adv ? adv.map(a => `<div class="it flex" data-adv="${tiEsc(a.id)}" style="cursor:pointer"><div style="flex:1;min-width:0"><button class="lnk">${tiEsc(a.product)}</button><div class="m">${tiEsc(a.vulnerability)}</div></div>${sevPill(a.severity)}</div>`).join('') || '<div class="empty">None in the last 45 days.</div>' : skeleton}</div></div></div></div>`);
}

// ═════════ details sheet, with a way back
function sheet(html, keep) { const d = $('tiModal'), b = $('tiModalBody'); b.innerHTML = html; if (!keep) b.scrollTop = 0; $('sheetBack').style.visibility = TI.hist.length > 1 ? '' : 'hidden'; if (!d.open) d.showModal(); drawAllK(b); }
function tiModal(html) { TI.hist = []; TI.tk++; sheet(html); }
function tiClose() { $('tiModal').close(); }
const VIEWS = {};
function go(kind, id) { const top = TI.hist.at(-1); if (!top || top[0] !== kind || top[1] !== id) TI.hist.push([kind, id]); TI.tk++; VIEWS[kind](id, TI.tk); }
function tiBack() { TI.hist.pop(); const v = TI.hist.at(-1); if (!v) return tiClose(); TI.tk++; VIEWS[v[0]](v[1], TI.tk); }
const facts = list => `<dl class="facts">${list.filter(x => x && x[1] !== '' && x[1] != null).map(([k, v]) => `<div><dt>${k}</dt><dd>${v}</dd></div>`).join('')}</dl>`;
const reports = (list, title = 'Reports') => (list.length ? `<h3>${title}</h3><ul>${list.slice(0, 12).map(i => `<li>${ext(i.link, i.title)} <span class="muted">${tiEsc(i.source)}, ${tiAgo(i.published)}</span></li>`).join('')}</ul>` : '');
function iocBlocks(iocs, name) {
  const l = Object.entries(iocs || {}).filter(([, v]) => Array.isArray(v) && v.length); if (!l.length) return '';
  TI.shown = { iocs, name };
  return `<h3>IOCs</h3><div class="row" style="margin-top:0"><button class="btn btn-sm" data-ioc="*">${icon('copy')}Copy all</button><button class="btn btn-sm" data-ioccsv>${icon('down')}CSV</button><button class="btn btn-sm" data-iocscan>Check reputation</button></div>
    ${l.map(([k, v]) => `<div class="ioc-h">${IOC_NAME[k] || tiEsc(k)} <span class="muted">${v.length}</span><button class="btn btn-ghost btn-sm right" data-ioc="${tiEsc(k)}">Copy</button></div><div class="ioc mono">${v.map(tiEsc).join('\n')}</div>`).join('')}`;
}
VIEWS.cve = async (id, tk) => {
  const draw = (c, state) => {
    const news = (TI.snap ? TI.snap.items : []).filter(i => (i.cves || []).includes(id)), who = TI.actorsByCve[id] || [];
    sheet(`<h2 class="t">${tiEsc(c.product || c.vendor || id)}</h2><p><span class="mono">${tiEsc(id)}</span> ${priPill(c.priority)} ${signals(c)}</p>${state ? `<div class="note ${state.err ? 'err' : ''}">${tiEsc(state.err || state.wait)}</div>` : ''}
      ${facts([['Vendor', tiEsc(c.vendor || '')], ['CVSS', c.cvss ?? 'n/a'], ['Chance of exploitation (EPSS)', pct(c.epss)], ['Weakness', tiEsc(c.cwe || '')], ['In CISA KEV since', tiEsc(c.kevDate || '')]])}
      ${c.description ? `<p>${tiEsc(c.description)}</p>` : ''}${c.kevAction ? `<p><b>What to do:</b> ${tiEsc(c.kevAction)}</p>` : ''}${who.length ? `<h3>Reported with</h3><div>${who.map(actorChip).join('')}</div>` : ''}
      <h3>Hunt for it in Sentinel</h3>${kqlBox(opt => HUNTS.cveKql(c, opt))}${reports(news)}
      <h3>References</h3><p>${ext(`https://nvd.nist.gov/vuln/detail/${id}`, 'NVD')} · ${ext(`https://www.cve.org/CVERecord?id=${id}`, 'CVE.org')}${(c.pocs || []).slice(0, 5).map((p, n) => ` · ${ext(p.url, `Public exploit ${n + 1}`)} <span class="muted">(${plural(p.stars, 'star')})</span>`).join('')}</p>${aiBox({ cve: id, title: id, links: news.filter(i => i.type === 'news' || i.type === 'research').slice(0, 3).map(i => i.link) })}`, !!state === false && TI.hist.at(-1)?.[1] === id && $('tiModal').open);
  };
  const known = TI.cve.get(id); draw(known || { cve: id }, known ? null : { wait: 'Looking up this CVE' });
  if (!known) { try { const c = await tiApi(`/api/intel/cve?id=${encodeURIComponent(id)}`); TI.cve.set(id, c); if (tk === TI.tk) draw(c); } catch (e) { if (tk === TI.tk) draw({ cve: id }, { err: e.message }); } }
};
VIEWS.item = async (id, tk) => {
  const it = TI.snap.items.find(x => x.id === id); if (!it) return;
  const draw = (x, wait) => { const story = { ...it, iocs: x.iocs || it.iocs, cves: [...new Set([...(it.cves || []), ...(x.cves || [])])], hunts: [...new Set([...(x.hunts || []), ...(it.hunts || [])])] }, any = HUNTS.storyKql(story, {}, TI.cve);
    sheet(`<h2 class="t">${tiEsc(it.title)}</h2><p class="muted">${tiEsc(it.source)} · ${tiDate(it.published)}${it.au ? ' · Australia' : ''}</p><div class="row"><a class="btn btn-sm" href="${tiUrl(it.link)}" target="_blank" rel="noopener">${icon('ext')}Open the report</a>${it.hn ? `<a class="btn btn-sm" href="${tiUrl(it.hn)}" target="_blank" rel="noopener">Discussion</a>` : ''}</div>
      ${it.summary ? `<p style="margin-top:14px">${tiEsc(it.summary)}</p>` : ''}${story.cves.length || (it.actorNames || []).length ? `<div class="chips">${(it.actorNames || []).map(actorChip).join('')}${story.cves.slice(0, 20).map(cveChip).join('')}</div>` : ''}
      ${story.hunts.length ? `<h3>Behaviour it describes</h3><div>${story.hunts.map(huntChip).join('')}</div>` : ''}<h3>Hunt for it in Sentinel</h3>${any ? kqlBox(opt => HUNTS.storyKql(story, opt, TI.cve)) : `<p class="muted">${wait ? 'Reading the full report for IOCs.' : 'This report has no IOC, CVE or known technique to hunt for.'}</p>`}
      ${iocBlocks(story.iocs, it.title) || (wait || !any ? '' : '<p class="muted" style="margin-top:14px">The report publishes no IOCs.</p>')}${aiBox({ link: it.link, title: it.title, cve: story.cves[0] })}`, !wait); };
  draw(it, true);
  try { const a = await tiApi(`/api/intel/article?url=${encodeURIComponent(it.link)}&title=${encodeURIComponent(it.title)}`); if (tk === TI.tk) draw(a.iocCount >= (it.iocCount || 0) ? a : { cves: a.cves, hunts: a.hunts }, false); } catch { if (tk === TI.tk) draw(it, false); }
};
VIEWS.actor = async (word, tk) => {
  if (/^CVE-\d{4}-\d{4,7}$/i.test(word)) { TI.hist.pop(); return go('cve', word.toUpperCase()); }
  const s = TI.snap, a = s.actors.find(x => x.name.toLowerCase() === word.toLowerCase()), name = a ? a.name : word, vic = s.attacks.filter(v => v.group.toLowerCase() === word.toLowerCase()).slice(0, 12);
  const news = a ? s.items.filter(i => a.items.includes(i.id)) : s.items.filter(i => tiHas(`${i.title} ${i.summary}`, [word.toLowerCase()]));
  const draw = (meta, wait) => sheet(`<h2 class="t">${tiEsc(name)}</h2><p class="muted">${a ? tiEsc([KIND[a.kind] || a.kind, a.origin].filter(Boolean).join(', ')) : 'Keyword'}</p>
      ${a ? facts([['Reports in the feed', a.mentions || 0], ['Leak-site victims, 7 days', a.victims7d || 0], ['Published IOCs', a.iocCount || 0], ['Last seen', a.last ? tiAgo(a.last) : '']]) : ''}${a && a.cves.length ? `<h3>CVEs reported with it</h3><div>${a.cves.slice(0, 40).map(cveChip).join('')}</div>` : ''}
      <h3>Hunt for it in Sentinel</h3><p class="muted">Alerts and incidents that name it, antivirus hits, its IOCs and CVEs, and your own threat intelligence table.</p>${kqlBox(opt => HUNTS.actorKql(name, meta, opt))}
      ${vic.length ? `<h3>Latest victims</h3><ul>${vic.map(v => `<li>${tiEsc(v.victim)} <span class="muted">${tiEsc(v.country)} ${tiAgo(v.published)}</span></li>`).join('')}</ul>` : ''}${reports(news)}${aiBox({ title: name, cve: a && a.cves[0], links: news.slice(0, 3).map(i => i.link) })}`, !wait);
  const own = { ...(a ? { kind: a.kind, origin: a.origin, cves: a.cves } : {}), iocs: HUNTS.mergeIocLists(news) }; draw(own, true); // from the feed at once, then with everything the server knows
  try { const m = (await tiApi(`/api/intel/keyword?w=${encodeURIComponent(name)}`)).meta; if (m && tk === TI.tk) draw({ ...own, ...m }, false); } catch {}
};
VIEWS.attack = async (id, tk) => {
  sheet(skeleton); let r; try { r = await tiApi(`/api/intel/attack?id=${encodeURIComponent(id)}`); } catch (e) { return tk === TI.tk && sheet(`<div class="note err">${tiEsc(e.message)}</div>`); }
  if (tk !== TI.tk) return; const li = (t, l) => ((l || []).length ? `<h3>${t}</h3><ul>${l.map(x => `<li>${tiEsc(x)}</li>`).join('')}</ul>` : '');
  sheet(`<h2 class="t">${tiEsc(r.title)}</h2><p class="muted">${tiEsc(r.source)} · ${tiDay(r.published)}${r.au ? ' · Australia' : ''}</p><div class="row"><a class="btn btn-sm" href="${tiUrl(r.link)}" target="_blank" rel="noopener">${icon('ext')}Open the report</a>${(r.refs || []).filter(u => u !== r.link).slice(0, 3).map((u, n) => `<a class="btn btn-sm" href="${tiUrl(u)}" target="_blank" rel="noopener">Reference ${n + 1}</a>`).join('')}</div>
    ${r.summary ? `<p style="margin-top:14px">${tiEsc(r.summary)}</p>` : ''}${(r.actors || []).length || (r.cves || []).length ? `<div class="chips">${(r.actors || []).map(actorChip).join('')}${(r.cves || []).map(cveChip).join('')}</div>` : ''}${li('What happened', r.story)}${li('What to do', r.recommendations)}${(r.ttps || []).length ? `<h3>ATT&amp;CK techniques</h3><p>${r.ttps.map(tiEsc).join(', ')}</p>` : ''}
    <h3>Hunt for it in Sentinel</h3>${kqlBox(opt => HUNTS.storyKql(r, opt, TI.cve))}${iocBlocks(r.iocs, r.title)}${aiBox({ links: [r.link].filter(Boolean), title: r.title, cve: (r.cves || [])[0] })}`);
};
VIEWS.hunt = id => {
  const h = HUNTS.BY_ID.get(id), rec = (TI.recs || []).find(r => r.hunt.id === id);
  sheet(`<h2 class="t">${tiEsc(h.name)}</h2><p class="muted">${tiEsc(h.group)} · ${tiEsc(h.tactic)}</p><p style="margin-top:12px">${tiEsc(h.why)}</p><p><b>Usual false positive:</b> ${tiEsc(h.fp)}</p><p>${techLinks(h)}</p>
    <h3>Query</h3>${kqlBox(opt => HUNTS.huntKql([id], opt))}<div class="row"><button class="btn btn-sm" data-pickhunt="${id}">${HU.ids.includes(id) ? 'Remove from my query' : `${icon('plus')}Add to my query`}</button><a class="btn btn-sm btn-ghost" href="#hunt/library">Open the hunt library</a></div>
    <p class="muted" style="margin-top:12px">Reads ${h.tables.map(tiEsc).join(', ')}. Tables you do not have are skipped.</p>${rec ? reports(rec.why, 'Why now') : ''}`);
};
VIEWS.all = () => { const s = TI.snap, n = s.cves.filter(c => c.priority !== 'P3').length; sheet(`<h2 class="t">Hunt everything trending</h2><p>Every IOC in the current feed and ${plural(n, 'priority 1 and 2 CVE')}, across all your log sources, in one query.</p>${kqlBox(opt => HUNTS.huntAllKql(s.items, s.cves, opt))}`); };
VIEWS.ai = () => sheet(`<h2 class="t">Hunt AI attacks</h2><p>Malware that calls AI services, AI agents running risky commands, prompt injection against your web apps, AI-brand phishing and leaked AI keys.</p>${kqlBox(opt => HUNTS.aiKql(opt))}`);
VIEWS.sources = () => {
  const s = TI.snap; if (!s) return sheet('<div class="empty">The feed is still loading.</div>');
  sheet(`<h2 class="t">Sources</h2><p class="muted">Last built ${tiDate(s.generated)} in ${(s.ms / 1000).toFixed(1)} seconds. This page asks for news every two minutes.</p><div class="row"><button class="btn btn-sm" onclick="tiLoad(true).then(()=>go('sources'))">${icon('refresh')}Refresh now</button></div>
    <div class="table-wrap" style="margin-top:12px"><table><thead><tr><th>Source</th><th>Status</th><th class="num">Items</th></tr></thead><tbody>${s.sources.map(x => `<tr><td>${tiEsc(x.name)}</td><td>${x.stale ? pill('p-warn', 'Last good copy') : x.ok ? pill('p-good', 'Live') : `${pill('p-bad', 'No answer')} <small>${tiEsc(x.error)}</small>`}</td><td class="num">${x.count ?? '–'}</td></tr>`).join('')}</tbody></table></div>
    ${TI.adv ? `<h3>Security advisories</h3><p>${TI.adv.sources.map(x => `${tiEsc(x.name)} ${x.ok ? x.count : '<span class="bad">no answer</span>'}`).join(' · ')}</p>` : ''}`);
};
const tiShowHuntAll = () => TI.snap && go('all'), tiShowAiHunt = () => go('ai'), tiShowSources = () => go('sources'), tiOpenCve = id => go('cve', id);
const techLinks = h => h.techs.map(t => `<a class="chip" href="https://attack.mitre.org/techniques/${t.replace('.', '/')}/" target="_blank" rel="noopener">${t}</a>`).join('');

// ═════════ query box: hunt or alert rule, length check, copy
const KW = 'let|union|where|extend|project|project-away|project-rename|summarize|by|join|kind|on|lookup|sort|order|top|take|limit|distinct|mv-expand|mv-apply|parse|evaluate|render|invoke|materialize|externaldata|datatable|with|isfuzzy|and|or|not|in|has|has_any|has_all|contains|startswith|endswith|between|matches|regex|asc|desc|has_cs|hasprefix';
const HL = new RegExp(`(\\/\\/[^\\n]*)|(@"(?:[^"]|"")*"|"(?:\\\\.|[^"\\\\\\n])*"|'(?:\\\\.|[^'\\\\\\n])*')|(?<![\\w-])(${KW})(?![\\w-])|\\b(\\d+(?:\\.\\d+)?[dhms]?)\\b`, 'g');
function hl(t) {
  if (t.length > 90000) return tiEsc(t); // a very long list of IOCs: plain text is faster
  let out = '', i = 0; for (const m of t.matchAll(HL)) { out += tiEsc(t.slice(i, m.index)) + `<span class="h${m[1] ? 'c' : m[2] ? 's' : m[3] ? 'k' : 'n'}">${tiEsc(m[0])}</span>`; i = m.index + m[0].length; }
  return out + tiEsc(t.slice(i));
}
const words = t => String(t || '').split(/[\s,;]+/).map(x => x.trim()).filter(Boolean);
/** The settings on the Threat hunting page apply to every query on the site. */
const huOpt = mode => ({ rule: mode === 'rule', lookback: mode === 'rule' ? '1h' : HU.look, tables: HU.tables.length ? HU.tables : undefined, exclude: { ips: words(HU.ex.ips), hosts: words(HU.ex.hosts), accounts: words(HU.ex.accounts) } });
function kqlBox(build, side) { const id = `k${++kqlBox.n}`; TI.k[id] = build; return `<div class="kql" data-k="${id}">${side ? '' : '<div class="kql-h"></div>'}<pre tabindex="0" aria-label="Query"></pre><div class="kql-n"></div></div>`; }
kqlBox.n = 0;
const tiKqlBlock = kql => kqlBox(opt => (opt.rule ? kql.replace(/let lookback = \d+[dhm];/, 'let lookback = 1h;') : kql));
const LOOK = { '1d': '1 day', '3d': '3 days', '7d': '7 days', '14d': '14 days', '30d': '30 days' };
function drawK(box) {
  const id = box.dataset.k, h = box.querySelector('.kql-h'), n = box.querySelector('.kql-n'); let t = '', err = '';
  try { t = TI.k[id](huOpt(HU.mode)) || ''; } catch (e) { err = e.message; }
  box._kql = t; const over = HU.mode === 'rule' && t.length > KQL.RULE_LIMIT;
  if (h) h.innerHTML = `${modeSwitch()}<span class="right"><button class="btn btn-sm btn-primary" data-kcopy ${t ? '' : 'disabled'}>${icon('copy')}Copy KQL</button></span>`;
  box.querySelector('pre').innerHTML = t ? hl(t) : `<span class="hc">${err ? tiEsc(err) : HU.mode === 'rule' ? '// These checks only work as a hunt: they need more than an hour of history.' : '// Nothing to look for with the tables you chose.'}</span>`;
  n.className = `kql-n ${over ? 'over' : ''}`;
  n.innerHTML = !t ? '' : over ? `<b>${t.length.toLocaleString()} characters: too long for one alert rule.</b> Sentinel allows ${KQL.RULE_LIMIT.toLocaleString()}. Choose only the tables you have, or save the query as a function in Logs and call that from the rule.`
    : HU.mode === 'rule' ? `${t.length.toLocaleString()} of ${KQL.RULE_LIMIT.toLocaleString()} characters. Analytics, Create, Scheduled: run every hour, look back 1 hour. Map Host, Account and IP, and take the severity from the Severity column.`
    : `Paste it in Sentinel, Logs. Covers ${LOOK[HU.look]}. The most serious results come first.${HU.tables.length ? ` Limited to ${plural(HU.tables.length, 'table')}.` : ''}`;
}
const modeSwitch = () => `<div class="seg" role="group" aria-label="Type of query"><button data-kmode="hunt" class="${HU.mode === 'hunt' ? 'on' : ''}">Hunt</button><button data-kmode="rule" class="${HU.mode === 'rule' ? 'on' : ''}">Alert rule</button></div>`;
const drawAllK = (root = document) => root.querySelectorAll('[data-k]').forEach(drawK);
/** AI-written rules: only shown when the server has a key. */
function aiBox(p) { if (!TI.cfg || !TI.cfg.ai) return ''; TI.ai = p; return `<h3>Rule written by AI</h3>${AUTH.token ? '<button class="btn btn-sm" id="tiAiBtn" onclick="tiAi()">Write a rule for this case</button>' : '<p class="muted">Sign in to use it.</p>'}<div id="tiAiOut"></div>`; }
async function tiAi() {
  const b = $('tiAiBtn'), out = $('tiAiOut'); b.disabled = true; b.textContent = 'Writing, this takes up to a minute';
  try {
    const r = await tiApi('/api/intel/ai', { method: 'POST', body: JSON.stringify(TI.ai) });
    out.innerHTML = `<p style="margin-top:12px"><b>${tiEsc(r.title)}</b> ${sevPill(r.severity)}</p><p>${tiEsc(r.summary)}</p><ul>${(r.what_it_detects || []).map(x => `<li>${tiEsc(x)}</li>`).join('')}</ul>${tiKqlBlock(r.query)}<p><b>False positives:</b> ${tiEsc(r.false_positives)}</p><p><b>Tuning:</b> ${tiEsc(r.tuning)}</p><p class="muted">Written by AI. Run it in Logs and read it before you make a rule.</p>`; drawAllK(out);
  } catch (e) { out.innerHTML = `<div class="note err">${tiEsc(e.message)}</div>`; } finally { b.disabled = false; b.textContent = 'Write a rule for this case'; }
}

// ═════════ threat hunting page
const HU = { ids: [], look: '7d', mode: 'hunt', tables: [], ex: { ips: '', hosts: '', accounts: '' }, pane: 'now' };
try { const h = JSON.parse(localStorage.getItem(HUNT_KEY) || '{}'); Object.assign(HU, h, { ids: (h.ids || []).filter(id => HUNTS.BY_ID.has(id)), tables: (h.tables || []).filter(t => HUNTS.TABLES.includes(t)), look: LOOK[h.look] ? h.look : '7d', mode: h.mode === 'rule' ? 'rule' : 'hunt', ex: { ips: '', hosts: '', accounts: '', ...(h.ex || {}) }, pane: 'now' }); } catch {}
const huSave = () => { try { localStorage.setItem(HUNT_KEY, JSON.stringify({ ids: HU.ids, look: HU.look, mode: HU.mode, tables: HU.tables, ex: HU.ex })); } catch {} };
const huRow = (h, extra = '') => `<div class="hu ${HU.ids.includes(h.id) ? 'on' : ''}"><input type="checkbox" id="hu_${h.id}" data-hu="${h.id}" ${HU.ids.includes(h.id) ? 'checked' : ''}><div><label for="hu_${h.id}">${tiEsc(h.name)}</label><p>${tiEsc(h.why)}</p>${extra}
  <details><summary>Details</summary><p><b>Usual false positive:</b> ${tiEsc(h.fp)}</p><p class="m">Reads ${h.tables.map(tiEsc).join(', ')}</p><div class="chips">${techLinks(h)}</div><button class="btn btn-sm" style="margin-top:8px" data-hunt="${h.id}">See this query alone</button></details></div></div>`;
function huDraw() {
  tabs('data-hpane', HU.pane); for (const [k, id] of Object.entries(HPANES)) $(id).classList.toggle('hidden', k !== HU.pane);
  $('huCnt').textContent = HUNTS.HUNTS.length;
  if (HU.pane === 'now') put('huRec', !TI.snap ? skeleton : TI.recs.map(r => huRow(r.hunt, `<div class="m">${plural(r.count, 'report')} this week, for example ${r.why.slice(0, 2).map(w => ext(w.link, w.title)).join(' and ')}</div>`)).join('') || '<div class="empty">Nothing stands out this week. Use the library.</div>');
  if (HU.pane === 'library') huLibrary();
  if (HU.pane === 'lists') { tiLoadIocs(); huLists(); }
  huQuery();
}
/** Search: the words on the page, the hunt's own news keywords and other common names first; the query text only when that finds nothing. */
const ALSO = { 'new-country': 'impossible travel atypical', 'web-exploit': 'xss sqli rce log4j', ransomware: 'wiper encryptor', 'mailbox-rules': 'forwarding bec', 'risky-attachment': 'lnk iso macro', 'privileged-role': 'privilege escalation', 'azure-control': 'cloud', 'edr-tamper': 'defender disabled', 'stolen-session': 'aitm cookie theft', beacon: 'c2 command and control', 'web-scan': 'nmap sqlmap reconnaissance' };
function huFind(l, terms) {
  if (!terms.length) return l;
  const text = h => `${h.name} ${h.why} ${h.tactic} ${h.group} ${h.techs.join(' ')} ${h.tables.join(' ')} ${h.id} ${ALSO[h.id] || ''}`.toLowerCase(), all = terms.join(' ');
  const hit = l.filter(h => { const s = text(h); return terms.every(t => s.includes(t)) || (all.length > 2 && h.tags.test(all)); });
  return hit.length ? hit : l.filter(h => { const s = HUNTS.huntKql([h.id]).toLowerCase(); return terms.every(t => s.includes(t)); });
}
function huLibrary() {
  const same = p => p.ids.length === HU.ids.length && p.ids.every(id => HU.ids.includes(id)), g = $('huGroup'), t = $('huTactic');
  put('huPacks', HUNTS.PACKS.map(p => `<button class="btn btn-sm ${same(p) ? 'on' : ''}" data-pack="${p.id}" title="${tiEsc(p.why)}">${tiEsc(p.name)} <span class="muted">${p.ids.length}</span></button>`).join(''));
  if (g.length < 2) { const add = (el, l) => { for (const x of [...new Set(l)]) el.add(new Option(x, x)); }; add(g, HUNTS.HUNTS.map(h => h.group)); add(t, HUNTS.HUNTS.map(h => h.tactic)); }
  const terms = $('huSearch').value.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const l = huFind(HUNTS.HUNTS.filter(h => (!g.value || h.group === g.value) && (!t.value || h.tactic === t.value)), terms), by = Map.groupBy ? Map.groupBy(l, h => h.group) : l.reduce((m, h) => m.set(h.group, [...(m.get(h.group) || []), h]), new Map());
  const open = new Set([...document.querySelectorAll('#huList details[open]')].map(d => d.closest('.hu').querySelector('input').dataset.hu));
  put('huList', [...by].map(([name, hs]) => `<h2 class="grp">${tiEsc(name)} <span class="muted" style="font-weight:450">${hs.length}</span></h2><div class="card">${hs.map(h => huRow(h)).join('')}</div>`).join('') || '<div class="card empty">No hunt matches. Try another word.</div>');
  for (const id of open) { const d = $('hu_' + id)?.closest('.hu').querySelector('details'); if (d) d.open = true; }
}
function huQuery() {
  const own = HU.pane === 'paste' || HU.pane === 'lists'; // these tabs show their own query: only the settings are needed beside them
  const box = $('huQuery'), keep = [...box.querySelectorAll('details')].map(d => d.open), top = box.scrollTop, n = own ? 0 : HU.ids.length;
  if (document.activeElement && box.contains(document.activeElement) && /TEXTAREA/.test(document.activeElement.tagName)) return drawAllK(box);
  const ex = Object.values(HU.ex).reduce((a, v) => a + words(v).length, 0);
  box.innerHTML = `${own ? '' : `<div class="sec"><div class="row" style="margin:0 0 10px"><h2>Your query</h2>${n ? '<button class="btn btn-ghost btn-sm right" data-huclear>Clear</button>' : ''}</div>
      ${n ? `<div class="sel">${HU.ids.slice(0, 12).map(id => `<button class="chip" data-hudrop="${id}" title="Remove">${tiEsc(HUNTS.BY_ID.get(id).name)}${icon('x')}</button>`).join('')}${n > 12 ? `<span class="muted">and ${n - 12} more</span>` : ''}</div>` : `<p class="muted">Tick one or more hunts, or pick a ready-made set in the library.</p>${TI.recs && TI.recs.length > 2 ? '<button class="btn btn-sm" style="margin-top:10px" data-hutop>Use the first three</button>' : ''}`}</div>`}
    ${n ? `<div class="sec"><div class="row" style="margin:0">${modeSwitch()}${HU.mode === 'hunt' ? `<select id="huLook" aria-label="Period" class="right" style="display:block">${Object.entries(LOOK).map(([k, v]) => `<option value="${k}" ${k === HU.look ? 'selected' : ''}>Last ${v}</option>`).join('')}</select>` : ''}</div><button class="btn btn-primary" style="width:100%;margin-top:12px" data-kcopy="side">${icon('copy')}Copy KQL</button></div>${kqlBox(opt => HUNTS.huntKql(HU.ids, opt), true)}` : ''}
    <div class="sec"><h3>Fit it to your workspace</h3>
      <details><summary>Only tables I have${HU.tables.length ? `: ${HU.tables.length} chosen` : ''}</summary><p class="muted" style="margin-top:8px">Makes every query shorter. Not sure which you have? <button class="lnk" data-tables style="color:var(--accent-ink)">Copy a query that lists them</button>, then paste the result here.</p>
        <label class="f"><textarea id="huTabPaste" rows="2" placeholder="Paste table names" aria-label="Paste table names"></textarea></label><div class="tbls">${HUNTS.TABLES.map(t => `<label class="chk"><input type="checkbox" data-hutab="${t}" ${HU.tables.includes(t) ? 'checked' : ''}>${t}</label>`).join('')}</div>${HU.tables.length ? '<button class="btn btn-sm" style="margin-top:8px" data-huall>Use all tables</button>' : ''}</details>
      <details><summary>Leave out known-good${ex ? `: ${plural(ex, 'entry', 'entries')}` : ''}</summary>${[['ips', 'IP addresses or ranges'], ['hosts', 'Host names'], ['accounts', 'Accounts']].map(([k, t]) => `<label class="f">${t}<textarea rows="2" data-huex="${k}" placeholder="One per line">${tiEsc(HU.ex[k])}</textarea></label>`).join('')}</details>
      <p class="muted" style="margin-top:10px">Used for every query on this site. Saved in this browser only.</p></div>`;
  box.querySelectorAll('details').forEach((d, i) => { d.open = !!keep[i]; }); drawAllK(box); box.scrollTop = top;
}
function huChange() { huSave(); if (S.mode === 'hunt') huDraw(); if ($('tiModal').open) drawAllK($('tiModalBody')); drawAllK($('huFound')); drawAllK($('huListBox')); }
function huPaste() {
  const text = $('huText').value, box = $('huFound'); if (!text.trim()) return put(box, '');
  const iocs = KQL.extractIocs(text, '', { loose: true, max: 3000 }), cves = KQL.extractCves(text), prose = text.length > 400 && (text.match(/[a-z]{4,} [a-z]{2,} [a-z]{4,}/gi) || []).length > 8, hunts = prose ? HUNTS.matchHunts(text.split('\n')[0].slice(0, 200), text.slice(0, 1500), text) : [];
  const l = Object.entries(iocs).filter(([, v]) => v.length), n = l.reduce((a, [, v]) => a + v.length, 0), ign = iocs.ignored || [];
  if (!n && !cves.length && !hunts.length) return put(box, `<div class="note" style="margin-top:14px">Nothing to hunt for yet. ${ign.length ? `${plural(ign.length, 'entry was', 'entries were')} left out, for example ${tiEsc(ign[0].v)}: ${tiEsc(ign[0].why)}.` : 'Paste IPs, domains, URLs, hashes or CVE numbers.'}</div>`);
  const story = { title: 'Pasted indicators', source: '', iocs, cves, hunts };
  box._h = null; put(box, `<h3 style="margin:18px 0 6px">Found ${[...l.map(([k, v]) => iocCount(k, v.length)), cves.length ? plural(cves.length, 'CVE') : ''].filter(Boolean).join(', ')}</h3>${hunts.length ? `<p class="muted">The text also describes behaviour, so the query looks for it too:</p><div class="chips">${hunts.slice(0, 4).map(huntChip).join('')}</div>` : ''}
    ${ign.length ? `<details><summary>${plural(ign.length, 'entry was', 'entries were')} left out</summary><ul style="padding-left:18px">${ign.slice(0, 40).map(x => `<li><span class="mono">${tiEsc(x.v)}</span> <span class="muted">${tiEsc(x.why)}</span></li>`).join('')}</ul></details>` : ''}${kqlBox(opt => HUNTS.storyKql(story, opt, TI.cve))}${iocBlocks(iocs, 'Pasted indicators')}`); drawAllK(box);
}
function huLists() {
  const d = TI.iocs, list = d ? d.watchlist : 'TI_IOC', live = `${TEAM_API}/api/intel/iocs.csv?days=30`, box = $('huListBox'), key = `${d ? d.total : 0}`; if (box._key === key) return; box._key = key;
  box.innerHTML = `<div class="card pad"><h2>Live list, nothing to upload</h2><p class="muted" style="margin-top:4px">The query reads the newest ${d ? d.total.toLocaleString() + ' ' : ''}IOCs from this site each time it runs, so it is never out of date. Try it once in Logs first: some workspaces do not allow outside lists.</p>${kqlBox(opt => KQL.listKql({ url: live, title: 'LIVE IOC LIST – newest published indicators', notes: ['Reads the list from the web each time it runs.'], opt }))}</div>
    <div class="card pad"><h2>Sentinel watchlist</h2><p class="muted" style="margin-top:4px">Use this if outside lists are blocked. Download the CSV, then in Sentinel: Watchlist, New, name <b>${tiEsc(list)}</b>, search key <b>IndicatorValue</b>. Upload a new file when you want newer IOCs.</p><div class="row"><a class="btn btn-sm btn-primary" href="${csvUrl(30)}">${icon('down')}CSV, 30 days</a><a class="btn btn-sm" href="${csvUrl(7)}">7 days</a><a class="btn btn-sm" href="${csvUrl(90)}">90 days</a><a class="btn btn-sm" href="${csvUrl(30, 'ipv4')}">Only IPs</a><a class="btn btn-sm" href="${csvUrl(30, 'domain')}">Only domains</a><a class="btn btn-sm" href="${csvUrl(30, 'sha256')}">Only SHA256</a></div>${kqlBox(opt => KQL.listKql({ watchlist: list, title: `WATCHLIST – ${list}`, notes: ['Needs the watchlist from this page.'], opt }))}</div>`; drawAllK(box);
}
/** Scan results → one hunt: the flagged ones, or everything shown when nothing is flagged. */
VIEWS.scan = kind => {
  const rows = kind === 'ip' ? getVisible() : getVisibleHashes(), bad = rows.filter(r => r.status === 'malicious' || r.status === 'suspicious'), use = bad.length ? bad : rows, iocs = { ips: [], ip6: [], domains: [], sha256: [], sha1: [], md5: [] };
  for (const r of use) if (kind === 'hash') iocs[r.hashType.toLowerCase()].push(r.hash); else iocs[isDomain(r.ip) ? 'domains' : r.ip.includes(':') ? 'ip6' : 'ips'].push(r.ip);
  sheet(`<h2 class="t">Hunt scan results in Sentinel</h2><p>${bad.length ? `Did anything in your network touch ${use.length === 1 ? 'the flagged target' : `one of the ${use.length} flagged targets`}?` : `Nothing is flagged, so the query uses all ${plural(use.length, 'result')} shown.`} One query over firewall, endpoint, web, sign-in, e-mail and DNS logs.</p>${kqlBox(opt => KQL.iocKql(iocs, 'Scan results', opt))}`);
};
const huntScan = kind => ((kind === 'ip' ? getVisible() : getVisibleHashes()).length ? go('scan', kind) : notify('error', 'No results to hunt for'));

// ═════════ clicks, typing, keys
const NEXT = [['cve', 'cve'], ['actor', 'actor'], ['hunt', 'hunt'], ['adv', 'adv'], ['attack', 'attack'], ['item', 'item']];
document.addEventListener('click', e => {
  const t = e.target, on = sel => t.closest(sel); let x;
  if ((x = on('[data-pane]'))) return tiPane(x.dataset.pane);
  if ((x = on('[data-hpane]'))) { location.hash = `hunt/${x.dataset.hpane}`; return; }
  if ((x = on('[data-go]'))) { if (x.dataset.pri) $('tiPri').value = x.dataset.pri; if (x.dataset.go === 'intel/overview') return $('tiNews').scrollIntoView({ block: 'start' }); location.hash = x.dataset.go; return tiDraw(); }
  if ((x = on('[data-more]'))) { TI.more[x.dataset.more] = (TI.more[x.dataset.more] || 30) + 60; return tiDraw(); }
  if ((x = on('[data-find]'))) { $('tiSearch').value = x.dataset.find; $('tiPri').value = ''; $('tiSource').value = ''; return tiDraw(); }
  if ((x = on('[data-kmode]'))) { HU.mode = x.dataset.kmode; return huChange(); }
  if ((x = on('[data-kcopy]'))) { const box = x.dataset.kcopy === 'side' ? $('huQuery').querySelector('[data-k]') : x.closest('[data-k]'); return copyText(box._kql, `${HU.mode === 'rule' ? 'Alert rule' : 'Hunt'} copied, ${box._kql.length.toLocaleString()} characters`); }
  if ((x = on('[data-ioc]'))) { const i = TI.shown.iocs, l = x.dataset.ioc === '*' ? Object.values(i).filter(Array.isArray).flat() : i[x.dataset.ioc]; return copyText(l.join('\n'), `${plural(l.length, 'IOC')} copied`); }
  if (on('[data-ioccsv]')) return iocCsv(TI.shown);
  if (on('[data-iocscan]')) return iocScan(TI.shown.iocs);
  if ((x = on('[data-pack]'))) { const p = HUNTS.PACKS.find(q => q.id === x.dataset.pack), same = p.ids.length === HU.ids.length && p.ids.every(id => HU.ids.includes(id)); HU.ids = same ? [] : p.ids.slice(); return huChange(); }
  if (on('[data-hutop]')) { HU.ids = TI.recs.slice(0, 3).map(r => r.hunt.id); return huChange(); }
  if ((x = on('[data-hudrop]'))) { HU.ids = HU.ids.filter(id => id !== x.dataset.hudrop); return huChange(); }
  if (on('[data-huclear]')) { HU.ids = []; return huChange(); }
  if (on('[data-huall]')) { HU.tables = []; return huChange(); }
  if (on('[data-tables]')) return copyText(HUNTS.tablesKql(), 'Copied. Run it in Sentinel, Logs, then paste the table names here');
  if ((x = on('[data-pickhunt]'))) { const id = x.dataset.pickhunt; HU.ids = HU.ids.includes(id) ? HU.ids.filter(y => y !== id) : [...HU.ids, id]; huChange(); return go('hunt', id); }
  if ((x = on('th[data-sort]'))) return sortHead(x, 'sort', sortBy);
  if ((x = on('th[data-hsort]'))) return sortHead(x, 'hsort', sortHashes);
  if (t.closest('a, input, select, textarea, summary, [onclick]')) return;
  for (const [a, k] of NEXT) if ((x = on(`[data-${a}]`)) && !NEXT.some(([b]) => b !== a && t.closest(`[data-${b}]`) && x.contains(t.closest(`[data-${b}]`)) && x !== t.closest(`[data-${b}]`))) return go(k, x.dataset[a]);
});
function sortHead(th, key, fn) { fn(th.dataset[key]); const st = key === 'sort' ? S : HS; th.parentNode.querySelectorAll('th').forEach(h => h.removeAttribute('aria-sort')); th.setAttribute('aria-sort', st.sortDir > 0 ? 'ascending' : 'descending'); }
function iocCsv({ iocs, name }) {
  const T = { ips: 'ipv4', ip6: 'ipv6', domains: 'domain', urls: 'url', sha256: 'sha256', sha1: 'sha1', md5: 'md5' }, q = v => `"${String(v).replace(/"/g, '""').replace(/^([=+\-@])/, "'$1")}"`;
  dl('iocs.csv', ['IndicatorValue,IndicatorType,Threat', ...Object.entries(T).flatMap(([k, t]) => (iocs[k] || []).map(v => [q(v), t, q(name)].join(',')))].join('\r\n'), 'text/csv');
}
function iocScan(i) {
  const nets = [...(i.ips || []), ...(i.ip6 || []), ...(i.domains || [])], files = [...(i.sha256 || []), ...(i.sha1 || []), ...(i.md5 || [])]; if (!nets.length && !files.length) return notify('error', 'No IP, domain or file hash to check');
  tiClose(); if (nets.length) { $('ipInput').value = nets.join('\n'); updateIPCount(); } if (files.length) { $('hashInput').value = files.join('\n'); updateHashCount(); }
  location.hash = nets.length ? 'ip' : 'hash'; notify('info', nets.length && files.length ? `${nets.length} targets ready here, ${files.length} hashes ready under File hash` : 'Ready. Press the check button to start');
}
const later = (fn, ms) => { let t; return () => { clearTimeout(t); t = setTimeout(fn, ms); }; };
const lateDraw = later(() => { TI.more = {}; tiDraw(); }, 140), latePaste = later(huPaste, 220), lateLib = later(huLibrary, 120), lateK = later(() => { huSave(); drawAllK(); }, 350);
document.addEventListener('input', e => {
  const t = e.target;
  if (t.id === 'tiSearch') lateDraw(); else if (t.id === 'huText') latePaste(); else if (t.id === 'huSearch') lateLib();
  else if (t.dataset.huex) { HU.ex[t.dataset.huex] = t.value; lateK(); }
  else if (t.id === 'huTabPaste') { const w = new Set(words(t.value.replace(/["']/g, ' '))), f = HUNTS.TABLES.filter(x => w.has(x)); if (f.length) { HU.tables = f; t.blur(); huChange(); notify('success', `${plural(f.length, 'table')} chosen`); } }
});
document.addEventListener('change', e => {
  const t = e.target;
  if (['tiSocial', 'tiSource', 'tiPri', 'tiCveSort', 'tiActKind', 'tiActSort', 'tiAiCat'].includes(t.id) || t.dataset.advF !== undefined) return tiDraw();
  if (t.id === 'tiRepWin' || t.id === 'tiRepMed') return tiRenderReport();
  if (t.id === 'huGroup' || t.id === 'huTactic') return huLibrary();
  if (t.id === 'huLook') { HU.look = t.value; return huChange(); }
  if (t.dataset.hu) { HU.ids = t.checked ? [...HU.ids, t.dataset.hu] : HU.ids.filter(id => id !== t.dataset.hu); huChange(); $('hu_' + t.dataset.hu)?.focus({ preventScroll: true }); return; }
  if (t.dataset.hutab) { HU.tables = t.checked ? [...HU.tables, t.dataset.hutab] : HU.tables.filter(x => x !== t.dataset.hutab); huChange(); }
});
document.addEventListener('keydown', e => {
  const tab = e.target.closest && e.target.closest('.tab');
  if (tab && /^Arrow(Left|Right)$/.test(e.key)) { const l = [...tab.parentNode.children], n = l[(l.indexOf(tab) + (e.key === 'ArrowRight' ? 1 : l.length - 1)) % l.length]; n.click(); n.focus(); }
  if (e.key === '/' && !/INPUT|TEXTAREA|SELECT/.test(e.target.tagName) && !document.querySelector('dialog[open]')) { const s = S.mode === 'hunt' ? $('huSearch') : S.mode === 'intel' ? $('tiSearch') : null; if (s && s.offsetParent) { e.preventDefault(); s.focus(); } }
});
document.addEventListener('DOMContentLoaded', () => {
  for (const d of document.querySelectorAll('dialog')) { d.addEventListener('click', e => { if (e.target === d) d.close(); }); d.addEventListener('close', () => { if (d.id === 'tiModal') { TI.hist = []; TI.tk++; } document.body.append($('notifStack')); }); }
  loadSettings(); renderKeys(); updateIPCount(); updateHashCount(); rebuildKeyManagers();
  addEventListener('hashchange', route); route();
  authInit().then(() => { if (AUTH.token) tiConfig(); });
});
