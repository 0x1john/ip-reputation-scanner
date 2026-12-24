'use strict';
// Security advisories, and the daily report: advisories and incidents, attack surface findings, Cloudflare trends.
// ── Security advisories (PDF / e-mail)
const TI_SEVR = { Critical: 4, High: 3, Medium: 2, Low: 1, Info: 0 };
const tiAdvText = a => `${a.vendor} ${a.publisher} ${a.product} ${a.vulnerability} ${a.cves.join(' ')} ${a.title} ${a.summary} ${a.severity} ${a.attack}`;
const tiAdvOrder = (x, y) => (+!!y.exploited - +!!x.exploited) || (+!!y.au - +!!x.au) || ((TI_SEVR[y.severity] || 0) - (TI_SEVR[x.severity] || 0)) || ((y.cvss || 0) - (x.cvss || 0)) || (y.published - x.published);
function tiAdvQuery() {
  const v = id => document.getElementById(id), c = id => (v(id).checked ? '1' : '');
  const per = v('tiAdvDays').value, now = new Date(), iso = d => d.toISOString().slice(0, 10);
  const m = per[0] === 'm' ? +per.slice(1) : -1;
  const range = m >= 0 ? { from: iso(new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - m, 1))), to: iso(new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - m + 1, 0))), days: '45' } : { days: per };
  return { vendor: v('tiAdvVendor').value, sev: v('tiAdvSev').value, ...range, au: c('tiAdvAu'), kev: c('tiAdvKev'), ai: c('tiAdvAi'), oss: v('tiAdvOss').checked ? '1' : '0', q: tiTerms().join(' ') };
}
function tiAdvFilter(items, q) {
  const min = { critical: 4, high: 3, medium: 2, all: 0 }[q.sev] ?? 3, terms = q.q.split(/\s+/).filter(Boolean);
  const since = q.from ? Date.parse(q.from) : Date.now() - (+q.days || 30) * 864e5, until = q.to ? Date.parse(q.to) + 864e5 : Infinity;
  return items.filter(a => ((TI_SEVR[a.severity] || 0) >= min || (a.exploited && min <= 3)) && a.published >= since && a.published < until
    && (!q.vendor || a.vendor === q.vendor || a.publisher === q.vendor) && (q.vendor || q.oss !== '0' || a.publisher !== 'GitHub')
    && (!+q.au || a.au) && (!+q.kev || a.exploited) && (!+q.ai || a.ai) && tiHas(tiAdvText(a), terms));
}
async function tiLoadAdv(force) {
  if (TI.advLoading || (TI.adv && !force && Date.now() - TI.advAt < 5 * 60e3)) return;
  TI.advLoading = true; if (!TI.adv) put('tiAdv', emptyRow(7, 'Loading advisories'));
  try {
    TI.adv = await tiApi('/api/intel/advisories'); TI.advAt = Date.now();
    const sel = document.getElementById('tiAdvVendor'), cur = sel.value, n = {};
    TI.adv.items.forEach(a => { n[a.vendor] = (n[a.vendor] || 0) + 1; });
    const main = ['Fortinet', 'Microsoft', 'Cisco', 'Palo Alto Networks', 'Ivanti', 'Google', 'CISA ICS', 'ZDI', 'GitHub', 'CISA KEV'], count = p => TI.adv.items.filter(a => a.publisher === p || a.vendor === p).length;
    put(sel, `<option value="">All vendors</option><optgroup label="Publishers">${main.map(p => `<option value="${tiEsc(p)}">${tiEsc(p)} (${count(p)})</option>`).join('')}</optgroup><optgroup label="Other vendors">${Object.keys(n).filter(v => !main.includes(v) && v !== 'Open source').sort().map(v => `<option value="${tiEsc(v)}">${tiEsc(v)} (${n[v]})</option>`).join('')}</optgroup>`); sel.value = cur;
    tiDraw();
  } catch (e) { if (!TI.adv) put('tiAdv', emptyRow(7, `Advisories did not load: ${tiEsc(e.message)}`)); }
  finally { TI.advLoading = false; }
}
/** The table already says "Exploited", so the action does not repeat it. */
const tiAdvDo = a => String(a.action || '').replace(/^Actively exploited \(CISA KEV\) – ([a-z])/, (m, c) => c.toUpperCase());
function tiRenderAdv() {
  const d = TI.adv; if (!d) return;
  const q = tiAdvQuery(), rows = tiAdvFilter(d.items, q).sort(tiAdvOrder), au = d.au || { news: [], victims: [] }, n = TI.more.adv || 80; TI.advRows = rows;
  document.getElementById('tiAdvTitle').textContent = `${rows.length.toLocaleString()} advisories${rows.length > 150 ? ', the PDF has the first 150' : ''}`;
  put('tiAdvAuBox', au.victims.length || au.news.length ? `<details class="card-f" style="border-top:0;border-bottom:1px solid var(--line)"><summary>Australia: ${plural(d.items.filter(a => a.au).length, 'relevant advisory', 'relevant advisories')}, ${plural(au.victims.length, 'ransomware victim')}, ${plural(au.news.length, 'news story', 'news stories')} this week</summary>
    <ul style="padding-left:18px;margin:8px 0">${au.news.slice(0, 6).map(x => `<li>${ext(x.link, x.title)} <span class="muted">${tiEsc(x.source)}, ${tiAgo(x.published)}</span></li>`).join('')}</ul>${au.victims.slice(0, 12).map(v => `<button class="chip" data-actor="${tiEsc(v.group)}">${tiEsc(v.victim)}, ${tiEsc(v.group)}</button>`).join('')}</details>` : '');
  put('tiAdv', rows.slice(0, n).map(a => `<tr data-adv="${tiEsc(a.id)}"><td>${sevPill(a.severity)}${a.exploited ? `<small class="bad">Exploited</small>` : ''}</td><td><button class="lnk">${tiEsc(a.product || a.vendor)}</button><small>${tiEsc(a.vendor)}${a.au ? ' · Australia' : ''}</small></td><td>${tiEsc(a.vulnerability)}<small>${tiEsc(a.attack)}</small></td>
    <td class="mono hide-s">${a.cves.slice(0, 2).map(tiEsc).join('<br>') || tiEsc(a.ref)}${a.cves.length > 2 ? `<br><span class="muted">+${a.cves.length - 2}</span>` : ''}</td><td class="num">${a.cvss ?? '–'}</td><td class="hide-m" style="min-width:230px;max-width:320px">${tiEsc(tiAdvDo(a))}</td><td class="num muted">${tiDay(a.published)}</td></tr>`).join('')
    + (rows.length > n ? '<tr><td colspan="7" style="padding:0"><button class="btn btn-ghost" style="width:100%" data-more="adv">Show more</button></td></tr>' : '') || emptyRow(7, 'No advisory matches these filters.'));
  put('tiAdvSrc', `From ${d.sources.filter(x => x.ok).map(x => tiEsc(x.name)).join(', ')}.${d.sources.some(x => !x.ok) ? ` <span class="bad">Not answering: ${d.sources.filter(x => !x.ok).map(x => tiEsc(x.name)).join(', ')}.</span>` : ''} The Australian Cyber Security Centre blocks automatic reading, so check cyber.gov.au yourself.`);
}
function tiAdvParams(extra = {}) { return new URLSearchParams({ ...tiAdvQuery(), ...extra }).toString(); }
function tiAdvPdf(preview, ids) {
  if (!ids && !(TI.advRows || []).length) return notify('error', 'No advisories match – change the filters');
  const url = `${authBase()}/api/intel/advisory.pdf?${ids ? new URLSearchParams({ ids, ...(preview ? { inline: 1 } : {}) }) : tiAdvParams(preview ? { inline: 1 } : {})}`;
  if (preview) window.open(url, '_blank', 'noopener'); else location.href = url;
}
function tiAdvMailBox() {
  if (!AUTH.token) { openAPIPanel(); return notify('info', 'Sign in with your work e-mail first'); }
  tiModal(`<h2 class="t">Send this list by e-mail</h2><p>A PDF with ${plural((TI.advRows || []).length, 'advisory', 'advisories')} goes to ${tiEsc(AUTH.email)}.</p><label class="lbl" for="tiAdvTo" style="margin-top:16px">Also send to (team addresses, optional)</label><input id="tiAdvTo" style="width:100%" autocomplete="off"><div class="row"><button class="btn btn-primary" id="tiAdvMailBtn" onclick="tiAdvMail()">Send</button></div>`);
}
async function tiAdvMail(ids) {
  if (!AUTH.token) { tiClose(); openAPIPanel(); return notify('info', 'Sign in with your work e-mail first'); }
  const b = document.getElementById('tiAdvMailBtn'); if (b) b.disabled = true;
  try {
    const body = ids ? { ids: ids.join(',') } : tiAdvQuery(); body.to = document.getElementById('tiAdvTo')?.value || '';
    const r = await tiApi('/api/intel/advisory/mail', { method: 'POST', body: JSON.stringify(body) });
    if (!ids) tiClose(); notify('success', `Sent ${plural(r.rows, 'advisory', 'advisories')} to ${r.to.join(', ')}`);
  } catch (e) { notify('error', e.message); } finally { if (b) b.disabled = false; }
}
VIEWS.adv = async (id, tk) => {
  const a = TI.adv && TI.adv.items.find(x => x.id === id); if (!a) return; const pub = (TI.adv.publishers || {})[a.publisher] || {};
  const draw = (list, wait) => sheet(`<h2 class="t">${tiEsc(a.product || a.title)}</h2><p>${sevPill(a.severity)} ${a.exploited ? pill('p-bad', 'Exploited') : ''} ${a.au ? pill('', 'Australia') : ''}</p>
    ${facts([['Vendor', tiEsc(a.vendor)], ['CVSS', a.cvss ?? 'n/a'], ['Attack', tiEsc(a.attack)], ['Published', tiDay(a.published)], ['Reference', tiEsc(a.ref)]])}<p><b>${tiEsc(a.vulnerability)}</b></p><p>${tiEsc(a.summary || a.title)}</p><p><b>What to do:</b> ${tiEsc(a.action)}</p>
    <div class="row"><a class="btn btn-sm btn-primary" href="${tiUrl(a.url)}" target="_blank" rel="noopener">${icon('ext')}Vendor advisory</a><button class="btn btn-sm" onclick="tiAdvPdf(false,'${tiEsc(a.id)}')">${icon('down')}PDF</button><button class="btn btn-sm" onclick="tiAdvPdf(true,'${tiEsc(a.id)}')">Preview</button><button class="btn btn-sm" onclick="tiAdvMail(['${tiEsc(a.id)}'])">${icon('mail')}Email it to me</button>${pub.url ? `<a class="btn btn-sm btn-ghost" href="${tiUrl(pub.url)}" target="_blank" rel="noopener">${tiEsc(pub.name)}</a>` : ''}</div>
    ${a.cves.length ? `<h3>CVEs</h3><div>${a.cves.map(cveChip).join('')}</div><h3>Hunt for it in Sentinel</h3>${wait ? '<div class="note">Looking up the CVE</div>' : kqlBox(opt => (list.length === 1 ? HUNTS.cveKql(list[0], opt) : HUNTS.huntAllKql([], list.map(c => ({ ...c, priority: 'P1' })), opt, `ADVISORY – ${a.vendor} ${a.product || ''} (${list.length} CVEs)`)))}` : ''}${aiBox({ cve: a.cves[0], links: [], title: `${a.vendor} ${a.product} – ${a.vulnerability}` })}`, !wait);
  if (!a.cves.length) return draw([], false);
  const first = a.cves[0]; if (!TI.cve.has(first)) { draw([], true); try { TI.cve.set(first, await tiApi(`/api/intel/cve?id=${encodeURIComponent(first)}`)); } catch {} }
  if (tk === TI.tk) draw(a.cves.map(c => TI.cve.get(c) || { cve: c, vendor: a.vendor, product: a.product }), false);
};
// ═══════════════════════ DAILY REPORT: daily TI updates · ASM findings · Cloudflare attack trends ═══════════════════════
const TI_REP_SEV = { Critical: 4, High: 3, Medium: 2, Low: 1, Info: 0 };
const tiTs = t => typeof t === 'number' ? t : (Date.parse(t) || 0);
const tiN = n => Number(n || 0).toLocaleString();
function tiRepWindow() {
  const v = document.getElementById('tiRepWin').value, now = new Date();
  if (v !== 'biz') return { from: +now - (+v) * 3600e3, label: +v >= 48 ? `last ${+v / 24} days` : `last ${v} hours` };
  const d = new Date(now); d.setHours(17, 0, 0, 0);
  do { d.setDate(d.getDate() - 1); } while (d.getDay() === 0 || d.getDay() === 6);
  return { from: +d, label: `since ${d.toLocaleString([], { weekday: 'short', day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' })} (last business day COB)` };
}
function tiRepDue() {
  const now = new Date(), cob = new Date(now); cob.setHours(17, 0, 0, 0);
  if (now.getDay() === 0 || now.getDay() === 6) return 'Next report is due Monday at 17:00';
  const m = Math.round((cob - now) / 60000); return m > 0 ? `Due at 17:00, ${Math.floor(m / 60)} h ${m % 60} min left` : 'Was due today at 17:00';
}
function tiRepData() {
  const w = tiRepWindow(), med = document.getElementById('tiRepMed').checked;
  const adv = ((TI.adv && TI.adv.items) || []).filter(a => tiTs(a.published) >= w.from && (a.exploited || (TI_REP_SEV[a.severity] ?? 0) >= (med ? 2 : 3)))
    .sort((a, b) => (!!b.exploited - !!a.exploited) || ((TI_REP_SEV[b.severity] ?? 0) - (TI_REP_SEV[a.severity] ?? 0)) || ((b.cvss || 0) - (a.cvss || 0)));
  const news = ((TI.snap && TI.snap.items) || []).filter(i => i.au && tiTs(i.published) >= w.from).sort((a, b) => tiTs(b.published) - tiTs(a.published));
  const victims = ((TI.snap && TI.snap.attacks) || []).filter(a => /^(AU|NZ|Australia|New Zealand)$/i.test(a.country || '') && tiTs(a.published) >= w.from);
  return { w, adv, news, victims };
}
function tiRenderReport() {
  const el = document.getElementById('tiRepDaily'); if (!el || TI.pane !== 'report') return;
  document.getElementById('tiRepDue').textContent = tiRepDue();
  const { w, adv, news, victims } = tiRepData();
  const advHtml = !TI.adv ? skeleton : adv.length ? `<div class="table-wrap"><table class="click"><thead><tr><th>Severity</th><th>Product</th><th>Vulnerability</th><th class="hide-s">CVE</th><th class="num">CVSS</th><th class="hide-m">What to do</th></tr></thead><tbody>${adv.slice(0, 60).map(a => `<tr data-adv="${tiEsc(a.id)}"><td>${sevPill(a.severity)}${a.exploited ? '<small class="bad">Exploited</small>' : ''}</td><td><button class="lnk">${tiEsc(a.product || a.vendor)}</button><small>${tiEsc(a.vendor)}</small></td><td>${tiEsc(a.vulnerability)}</td><td class="mono hide-s">${a.cves.slice(0, 2).map(tiEsc).join('<br>') || tiEsc(a.ref)}${a.cves.length > 2 ? `<br><span class="muted">+${a.cves.length - 2}</span>` : ''}</td><td class="num">${a.cvss ?? '–'}</td><td class="hide-m">${tiEsc(a.action)}</td></tr>`).join('')}</tbody></table></div>${adv.length > 60 ? `<p class="muted">${adv.length - 60} more under Advisories.</p>` : ''}` : '<p class="muted">No new critical, high or exploited advisory in this period.</p>';
  const auHtml = !TI.snap ? skeleton : (news.length ? `<div class="list">${news.slice(0, 25).map(n => `<div class="it" data-item="${tiEsc(n.id)}" style="padding-left:0"><button class="lnk">${tiEsc(n.title)}</button><div class="m">${tiEsc(n.source)} · ${tiAgo(tiTs(n.published))}</div></div>`).join('')}</div>` : '<p class="muted">No Australian security story in this period.</p>')
    + (victims.length ? `<div class="rep-s">Australian and New Zealand ransomware victims</div>${victims.slice(0, 30).map(v => `<button class="chip" data-actor="${tiEsc(v.group)}" title="${tiEsc(tiDate(v.published))}">${tiEsc(v.victim)}, ${tiEsc(v.group)}</button>`).join('')}` : '');
  put(el, `<div class="rep-h"><h2>1. Daily threat intelligence</h2><span class="muted">${tiEsc(w.label)}</span></div><div class="rep-s">New security advisories <span class="count">${adv.length}</span></div>${advHtml}<div class="rep-s">Incidents in Australia <span class="count">${news.length + victims.length}</span></div>${auHtml}`);
}

// ── 2. ASM findings (team-shared, sign-in required)
const TI_ASM_FIELDS = [['id', 'ID'], ['found', 'Date found'], ['asset', 'Asset / hostname'], ['exposure', 'Exposure / vulnerability'], ['severity', 'Severity'], ['evidence', 'Evidence'],
  ['remediation', 'Recommended remediation'], ['owner', 'Owner'], ['due', 'Due date'], ['status', 'Status'], ['source', 'Source'], ['notes', 'Notes']];
const TI_ASM_STATUS = ['Open', 'In progress', 'Done', 'Accepted risk'];
const tiAsmOpen = f => f.status !== 'Done' && f.status !== 'Accepted risk';
async function tiLoadAsm(force) {
  if (!AUTH.token) { TI.asm = null; return tiRenderAsm(); }
  if (TI.asm && !force && Date.now() - TI.asmAt < 60e3) return tiRenderAsm();
  try { TI.asm = await tiApi('/api/intel/asm'); TI.asmAt = Date.now(); TI.asmErr = ''; } catch (e) { TI.asmErr = e.message; }
  tiRenderAsm();
}
function tiRenderAsm() {
  const el = document.getElementById('tiRepAsm'), head = '<div class="rep-h"><h2>2. Attack surface</h2>';
  if (!AUTH.token) return put(el, `${head}</div><p class="muted">These findings are private to your team. <button class="lnk" onclick="openAPIPanel()" style="color:var(--accent-ink)">Sign in</button> to see and edit them.</p>`);
  if (TI.asmErr) return put(el, `${head}</div><div class="note err">${tiEsc(TI.asmErr)}</div>`);
  if (!TI.asm) return put(el, `${head}</div>${skeleton}`);
  const sc = TI.asm.scan || {}, all = TI.asm.findings || [], showAll = !!(document.getElementById('tiAsmAll') || {}).checked, open = all.filter(tiAsmOpen), cnt = s => open.filter(f => f.severity === s).length;
  const rows = (showAll ? all : open).slice().sort((a, b) => (tiAsmOpen(b) - tiAsmOpen(a)) || ((TI_REP_SEV[b.severity] ?? 0) - (TI_REP_SEV[a.severity] ?? 0)) || String(a.id).localeCompare(String(b.id)));
  el._h = null; el.innerHTML = `${head}<span class="right"><button class="btn btn-sm" onclick="tiAsmImport()">Import</button><button class="btn btn-sm" onclick="tiAsmExport()">Export CSV</button><button class="btn btn-sm btn-primary" onclick="tiAsmEdit()">${icon('plus')}Add finding</button></span></div>
    <p class="muted">Started ${tiEsc(sc.started || 'not set')}, tool ${tiEsc(sc.tool || 'not set')}, scope ${tiEsc(sc.scope || 'not set')}${sc.notes ? `. ${tiEsc(sc.notes)}` : ''} <button class="lnk" onclick="tiAsmScanEdit()" style="color:var(--accent-ink)">Edit</button></p>
    <div class="stats"><span><b>${open.length}</b> open</span><span><b>${cnt('Critical')}</b> critical</span><span><b>${cnt('High')}</b> high</span><span><b>${cnt('Medium')}</b> medium</span><span><b>${cnt('Low') + cnt('Info')}</b> low or info</span><span><b>${all.length - open.length}</b> closed</span><label class="chk"><input type="checkbox" id="tiAsmAll" ${showAll ? 'checked' : ''} onchange="tiRenderAsm()">Show closed</label></div>
    ${rows.length ? `<div class="table-wrap"><table><thead><tr><th>Severity</th><th>Asset</th><th>Exposure</th><th>Status</th><th class="hide-s">Owner</th><th class="hide-s">Due</th><th></th></tr></thead><tbody>${rows.map(f => `<tr><td>${sevPill(f.severity)}</td><td>${tiEsc(f.asset)}<small class="mono">${tiEsc(f.id)}</small></td><td>${tiEsc(f.exposure)}${f.remediation ? `<small>Fix: ${tiEsc(f.remediation)}</small>` : ''}</td><td><select data-asm-status="${tiEsc(f.id)}" aria-label="Status of ${tiEsc(f.id)}">${TI_ASM_STATUS.map(s => `<option ${s === f.status ? 'selected' : ''}>${s}</option>`).join('')}</select></td><td class="hide-s">${tiEsc(f.owner)}</td><td class="nw hide-s">${tiEsc(f.due)}</td>
      <td class="nw"><button class="icon-btn" data-asm-edit="${tiEsc(f.id)}" aria-label="Edit ${tiEsc(f.id)}">${icon('edit')}</button><button class="icon-btn" data-asm-del="${tiEsc(f.id)}" aria-label="Delete ${tiEsc(f.id)}">${icon('trash')}</button></td></tr>`).join('')}</tbody></table></div>` : `<p class="muted">${all.length ? 'All findings are closed.' : 'No findings yet. Add one, or import the export of your scan tool (CSV, or rows pasted from Excel).'}</p>`}`;
}
async function tiAsmPost(body, okMsg) {
  try { TI.asm = await tiApi('/api/intel/asm', { method: 'POST', body: JSON.stringify(body) }); TI.asmAt = Date.now(); tiRenderAsm(); if (okMsg) notify('success', okMsg); return true; }
  catch (e) { notify('error', e.message); return false; }
}
function tiAsmEdit(id) {
  const f = (id && ((TI.asm && TI.asm.findings) || []).find(x => x.id === id)) || { found: new Date().toISOString().slice(0, 10), severity: 'Medium', status: 'Open', source: 'ASM scan' };
  const inp = (k, label, full, area) => `<label class="${full ? 'full' : ''}">${label}${area ? `<textarea id="tiAsmF_${k}">${tiEsc(f[k] || '')}</textarea>` : `<input id="tiAsmF_${k}" value="${tiEsc(f[k] || '')}" ${k === 'id' && id ? 'disabled' : ''}>`}</label>`;
  const sel = (k, label, opts) => `<label>${label}<select id="tiAsmF_${k}">${opts.map(o => `<option ${o === f[k] ? 'selected' : ''}>${o}</option>`).join('')}</select></label>`;
  TI.asmEditing = id || '';
  tiModal(`<h3>${id ? 'Edit finding ' + tiEsc(id) : 'Add ASM finding'}</h3><div class="form">
    ${inp('id', 'ID (blank = next ASM-###)')}${inp('found', 'Date found')}${inp('asset', 'Asset / hostname / IP', true)}${inp('exposure', 'Exposure / vulnerability', true)}
    ${sel('severity', 'Severity', ['Critical', 'High', 'Medium', 'Low', 'Info'])}${sel('status', 'Status', TI_ASM_STATUS)}
    ${inp('evidence', 'Evidence', true, true)}${inp('remediation', 'Recommended remediation', true, true)}${inp('owner', 'Owner')}${inp('due', 'Due date')}${inp('source', 'Source')}${inp('notes', 'Notes', true, true)}
    </div><div class="row"><button class="btn btn-primary btn-sm" onclick="tiAsmSave()">Save</button><button class="btn btn-ghost btn-sm" onclick="tiClose()">Cancel</button></div>`);
}
async function tiAsmSave() {
  const id = TI.asmEditing, f = {};
  TI_ASM_FIELDS.forEach(([k]) => { const e = document.getElementById('tiAsmF_' + k); f[k] = e ? e.value : ''; });
  if (id) f.id = id;
  if (await tiAsmPost({ op: 'upsert', finding: f }, id ? `Saved ${id}` : 'Finding added')) tiClose();
}
function tiAsmScanEdit() {
  const s = (TI.asm && TI.asm.scan) || {};
  const fri = new Date(); while (fri.getDay() !== 5) fri.setDate(fri.getDate() - 1);
  const friStr = `${fri.getFullYear()}-${String(fri.getMonth() + 1).padStart(2, '0')}-${String(fri.getDate()).padStart(2, '0')}`;
  tiModal(`<h3>ASM activity</h3><div class="form">
    <label>Started on<input id="tiAsmS_started" value="${tiEsc(s.started || friStr)}"></label>
    <label>Tool / provider<input id="tiAsmS_tool" value="${tiEsc(s.tool || '')}"></label>
    <label class="full">Scope (domains, IP ranges, apps)<textarea id="tiAsmS_scope">${tiEsc(s.scope || '')}</textarea></label>
    <label class="full">Notes<textarea id="tiAsmS_notes">${tiEsc(s.notes || '')}</textarea></label></div>
    <div class="row"><button class="btn btn-primary btn-sm" onclick="tiAsmScanSave()">Save</button><button class="btn btn-ghost btn-sm" onclick="tiClose()">Cancel</button></div>`);
}
async function tiAsmScanSave() {
  const scan = {}; ['started', 'tool', 'scope', 'notes'].forEach(k => { scan[k] = document.getElementById('tiAsmS_' + k).value; });
  if (await tiAsmPost({ op: 'scan', scan }, 'Scan details saved')) tiClose();
}
function tiCsvParse(text) {
  text = String(text || '').replace(/^﻿/, '');
  const first = text.split(/\r?\n/)[0] || '', delim = first.includes('\t') ? '\t' : ',';
  const rows = []; let row = [], cur = '', q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) { if (c === '"') { if (text[i + 1] === '"') { cur += '"'; i++; } else q = false; } else cur += c; }
    else if (c === '"' && cur === '') q = true;
    else if (c === delim) { row.push(cur); cur = ''; }
    else if (c === '\n' || c === '\r') { if (c === '\r' && text[i + 1] === '\n') i++; row.push(cur); rows.push(row); row = []; cur = ''; }
    else cur += c;
  }
  if (cur || row.length) { row.push(cur); rows.push(row); }
  return rows.filter(r => r.some(x => x.trim()));
}
const TI_ASM_MAP = [['id', /^(id|finding id|ref|reference)$/], ['due', /^due/], ['found', /^(date|found|first seen|discovered|detected)/],
  ['asset', /^(asset|host|hostname|ip|ip address|domain|target|url|fqdn|service)/], ['exposure', /^(exposure|vulnerab|finding|title|issue|name|summary)/],
  ['severity', /^(severity|risk|priority|rating)/], ['evidence', /^(evidence|detail|description|proof|observation)/], ['remediation', /^(remediat|recommend|fix|solution|mitigation)/],
  ['owner', /^(owner|assignee|assigned|team)/], ['status', /^(status|state)/], ['source', /^(source|tool|scanner)/], ['notes', /^(note|comment)/]];
function tiAsmRows(text) {
  const rows = tiCsvParse(text); if (rows.length < 2) return { list: [], cols: [] };
  const used = new Set(), idx = {};
  rows[0].forEach((h, i) => { const k = (TI_ASM_MAP.find(([key, re]) => !used.has(key) && re.test(h.trim().toLowerCase())) || [])[0]; if (k) { used.add(k); idx[k] = i; } });
  const list = rows.slice(1).map(r => { const f = {}; Object.entries(idx).forEach(([k, i]) => { f[k] = (r[i] || '').trim(); }); return f; }).filter(f => f.asset || f.exposure);
  return { list, cols: Object.keys(idx) };
}
function tiAsmImport() {
  tiModal(`<h3>Import ASM findings</h3><div class="muted">Choose the CSV exported by the ASM tool, or copy the rows in Excel (with the header row) and paste them here. Columns are matched by name: ID, Date found, Asset / hostname, Exposure / vulnerability, Severity / Risk, Evidence, Recommended remediation, Owner, Due date, Status, Source, Notes. Rows with an existing ID update that finding.</div>
    <input type="file" accept=".csv,.tsv,.txt" id="tiAsmFile" onchange="tiAsmFile(this)">
    <textarea id="tiAsmPaste" style="width:100%;min-height:160px;margin-top:8px" placeholder="Paste CSV or Excel rows here…" oninput="tiAsmPreview()"></textarea>
    <div class="muted" id="tiAsmPrev"></div>
    <label class="chk"><input type="checkbox" id="tiAsmReplace">Replace all existing findings (otherwise add / update)</label>
    <div class="row"><button class="btn btn-primary btn-sm" onclick="tiAsmDoImport()">Import</button><button class="btn btn-ghost btn-sm" onclick="tiClose()">Cancel</button></div>`);
}
function tiAsmFile(input) {
  const file = input.files && input.files[0]; if (!file) return;
  const r = new FileReader(); r.onload = () => { document.getElementById('tiAsmPaste').value = r.result; tiAsmPreview(); }; r.readAsText(file);
}
function tiAsmPreview() {
  const { list, cols } = tiAsmRows(document.getElementById('tiAsmPaste').value);
  document.getElementById('tiAsmPrev').innerHTML = list.length ? `<b>${list.length}</b> findings found · columns matched: ${cols.map(tiEsc).join(', ')}` : 'No rows recognised yet (needs a header row with at least an Asset or Exposure column).';
}
async function tiAsmDoImport() {
  const { list } = tiAsmRows(document.getElementById('tiAsmPaste').value);
  if (!list.length) return notify('error', 'Nothing to import');
  const replace = document.getElementById('tiAsmReplace').checked;
  if (replace && !confirm('Replace ALL existing ASM findings?')) return;
  if (await tiAsmPost({ op: 'import', findings: list, replace }, `Imported ${list.length} findings`)) tiClose();
}
function tiAsmExport() {
  const all = (TI.asm && TI.asm.findings) || [];
  const q = v => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const csv = [TI_ASM_FIELDS.map(([, l]) => q(l)).join(','), ...all.map(f => TI_ASM_FIELDS.map(([k]) => q(f[k])).join(','))].join('\r\n');
  const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob(['﻿' + csv], { type: 'text/csv' }));
  a.download = `ASM_findings_${new Date().toISOString().slice(0, 10)}.csv`; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}

// ── 3. Cloudflare external attack trends (sign-in required; CLOUDFLARE_API_TOKEN on Vercel)
async function tiLoadCf(force) {
  if (!AUTH.token) { TI.cf = null; return tiRenderCf(); }
  if (TI.cf && !force && Date.now() - TI.cfAt < 5 * 60e3) return tiRenderCf();
  const h = (document.getElementById('tiCfHours') || {}).value || 24;
  TI.cfErr = ''; if (force) { TI.cf = null; tiRenderCf(); }
  try { TI.cf = await tiApi('/api/intel/cloudflare?hours=' + h); TI.cfAt = Date.now(); } catch (e) { TI.cfErr = e.message; }
  tiRenderCf();
}
function tiTopBox(title, arr, share) {
  if (!arr || !arr.length) return '';
  return `<div><b>${tiEsc(title)}</b>${arr.slice(0, 8).map(x => `<div><span title="${tiEsc(x.key)}">${tiEsc(x.key || '(none)')}${x.country ? ` <span class="muted">${tiEsc(x.country)}</span>` : ''}</span><span class="num">${share ? (+x.value).toFixed(1) + '%' : tiN(x.count ?? x.value)}</span></div>`).join('')}</div>`;
}
function tiRenderCf() {
  const el = document.getElementById('tiRepCf'), hrs = (document.getElementById('tiCfHours') || {}).value || '24', d = TI.cf;
  const head = `<div class="rep-h"><h2>3. Cloudflare attack trends</h2>${AUTH.token && d && d.configured ? `<span class="right"><select id="tiCfHours" aria-label="Period" onchange="tiLoadCf(true)">${[24, 48, 72].map(h => `<option value="${h}" ${String(h) === String(hrs) ? 'selected' : ''}>Last ${h} hours</option>`).join('')}</select></span>` : ''}</div>`;
  const draw = html => { el._h = null; el.innerHTML = head + html; drawAllK(el); }, kql = d && d.kql ? `<details style="margin-top:12px"><summary>The same trends from your Sentinel logs</summary>${tiKqlBlock(d.kql)}</details>` : '';
  if (!AUTH.token) return draw('<p class="muted">Private to your team. <button class="lnk" onclick="openAPIPanel()" style="color:var(--accent-ink)">Sign in</button> to see it.</p>');
  if (TI.cfErr) return draw(`<div class="note err">${tiEsc(TI.cfErr)}</div>`);
  if (!d) return draw(skeleton);
  if (!d.configured) return draw(`<p>Cloudflare is not connected yet.</p><ul style="padding-left:18px"><li>In Cloudflare, create an API token with Zone Analytics read and Zone read.</li><li>Add it on Vercel as CLOUDFLARE_API_TOKEN and redeploy.</li></ul>${kql}`);
  const r = d.radar || {};
  draw(`<p class="muted">Updated ${tiEsc(tiDate(d.generated))}</p>${(d.zones || []).map(z => {
    const days = z.daily || [], max = Math.max(1, ...days.map(x => x.threats || 0));
    return `<div class="rep-s">${tiEsc(z.name)}</div><div class="stats"><span><b>${tiN(z.securityEvents)}</b> security events in ${tiEsc(String(d.hours))} h</span><span><b>${tiN(z.mitigated)}</b> stopped</span><span><b>${tiN(days.reduce((s, x) => s + (x.requests || 0), 0))}</b> requests in 7 days</span><span><b>${tiN(days.reduce((s, x) => s + (x.threats || 0), 0))}</b> threats in 7 days</span></div>
      ${(z.anomalies || []).map(a => `<div class="note warn">${tiEsc(a)}</div>`).join('') || '<p class="muted">Nothing unusual.</p>'}${days.length ? `<p class="muted" style="margin-top:10px">Threats per day, highest ${tiN(max)}</p><div class="cols" role="img" aria-label="Threats per day: ${days.map(x => `${tiEsc(String(x.date).slice(5))} ${tiN(x.threats)}`).join(', ')}">${days.map(x => `<div title="${tiEsc(x.date)}: ${tiN(x.threats)} threats, ${tiN(x.requests)} requests"><i style="height:${Math.round(72 * (x.threats || 0) / max)}px"></i>${tiEsc(String(x.date).slice(5))}</div>`).join('')}</div>` : ''}
      <div class="tops">${tiTopBox('Actions', z.actions)}${tiTopBox('Attack types and rules', z.rules)}${tiTopBox('Source countries', z.countries)}${tiTopBox('Source networks', z.asns)}${tiTopBox('Source IPs', z.ips)}${tiTopBox('Targeted paths', z.paths)}${tiTopBox('Targeted hosts', z.hosts)}</div>`;
  }).join('')}<div class="rep-s">Worldwide (Cloudflare Radar)</div><div class="tops">${tiTopBox('How attacks were stopped', r.l7Mitigation, true)}${tiTopBox('Where attacks come from', r.l7Origins, true)}${tiTopBox('Where attacks go', r.l7Targets, true)}${tiTopBox('DDoS methods', r.l3Vectors, true)}${tiTopBox('Attacks on Australia come from', r.auOrigins, true)}</div>${kql}`);
}

// ── tab plumbing, copy / print
function tiRepHunt() {
  const { adv, news, w } = tiRepData(), cves = [...new Set(adv.flatMap(a => a.cves || []))].map(c => TI.cve.get(c) || c), ips = TI.cf && TI.cf.configured ? [...new Set((TI.cf.zones || []).flatMap(z => (z.ips || []).map(x => x.key)))] : [], asm = ((TI.asm && TI.asm.findings) || []).filter(tiAsmOpen);
  if (!cves.length && !news.some(n => n.iocCount) && !ips.length && !asm.length) return notify('info', 'Nothing in this report to hunt for. Choose a longer period');
  tiModal(`<h2 class="t">Hunt this report</h2><p>${[plural(cves.length, 'CVE'), plural(news.filter(n => n.iocCount).length, 'story with IOCs', 'stories with IOCs'), ips.length ? plural(ips.length, 'attacker IP') + ' from Cloudflare' : '', asm.length ? plural(asm.length, 'open finding') : ''].filter(Boolean).join(', ')}, ${tiEsc(w.label)}. One query.</p>${kqlBox(opt => HUNTS.reportKql({ items: news, cves, ips, asm }, opt))}`);
}
function tiRepShow() { tiRenderReport(); tiLoadAsm(); tiLoadCf(); }
function tiAuthChanged() { TI.asm = null; TI.cf = null; TI.asmErr = TI.cfErr = ''; if (TI.pane === 'report' && S.mode === 'intel') { tiLoadAsm(true); tiLoadCf(true); } if (TI.started && (AUTH.token || TI.sub)) tiConfig(); }
function tiRepHtml() {
  const { w, adv, news, victims } = tiRepData();
  const T = 'style="border-collapse:collapse;width:100%;font-size:12px;margin:4px 0 10px"', th = 'style="border:1px solid #9aa;padding:4px 6px;background:#06222e;color:#fff;text-align:left"',
    td = 'style="border:1px solid #9aa;padding:4px 6px;vertical-align:top"', h2 = 'style="font-size:15px;margin:16px 0 4px;color:#06222e"', h3 = 'style="font-size:13px;margin:10px 0 4px"';
  const e = tiEsc, today = new Date().toLocaleDateString([], { weekday: 'long', day: '2-digit', month: 'long', year: 'numeric' });
  let h = `<h1 style="font-size:18px;margin:0 0 4px">Daily Threat Intelligence Report – ${e(today)}</h1><div style="color:#555;font-size:12px">Reporting window: ${e(w.label)}</div>`;
  h += `<h2 ${h2}>1. Daily Threat Intelligence Updates</h2><h3 ${h3}>Latest OEM Security Advisories (${adv.length})</h3>`;
  h += adv.length ? `<table ${T}><tr>${['#', 'Vendor / Product', 'Vulnerability', 'CVE(s)', 'CVSS', 'Severity', 'Recommended action', 'Published'].map(x => `<th ${th}>${x}</th>`).join('')}</tr>${adv.slice(0, 60).map((a, i) => `<tr><td ${td}>${i + 1}</td><td ${td}><b>${e(a.vendor)}</b><br>${e(a.product || '')}</td><td ${td}>${e(a.vulnerability)}</td><td ${td}>${e(a.cves.join(', ') || a.ref)}</td><td ${td}>${a.cvss ?? '—'}</td><td ${td}>${e(a.severity)}${a.exploited ? ' – <b style="color:#b91c1c">EXPLOITED</b>' : ''}</td><td ${td}>${e(a.action)}</td><td ${td}>${e(tiDay(a.published))}</td></tr>`).join('')}</table>` : '<p>No new critical / high or exploited OEM advisories in this window.</p>';
  h += `<h3 ${h3}>Cybersecurity Incidents in Australia (${news.length + victims.length})</h3>`;
  h += news.length ? `<ul>${news.slice(0, 25).map(n => `<li><a href="${tiUrl(n.link)}">${e(n.title)}</a> – ${e(n.source)}, ${e(tiDay(n.published))}${(n.cves || []).length ? ' (' + e(n.cves.slice(0, 4).join(', ')) + ')' : ''}</li>`).join('')}</ul>` : '<p>No Australian security stories in this window.</p>';
  if (victims.length) h += `<p><b>Australian / NZ ransomware leak-site victims:</b> ${victims.slice(0, 30).map(v => `${e(v.victim)} (${e(v.group)})`).join('; ')}</p>`;
  h += `<h2 ${h2}>2. Attack Surface Management (ASM) Report</h2>`;
  if (TI.asm) {
    const sc = TI.asm.scan || {}, open = (TI.asm.findings || []).filter(tiAsmOpen).sort((a, b) => (TI_REP_SEV[b.severity] ?? 0) - (TI_REP_SEV[a.severity] ?? 0));
    h += `<p>ASM activity started ${e(sc.started || '—')}${sc.tool ? ' using ' + e(sc.tool) : ''}${sc.scope ? ' · scope: ' + e(sc.scope) : ''}. Open findings: <b>${open.length}</b>.</p>`;
    if (open.length) h += `<table ${T}><tr>${['ID', 'Asset', 'Exposure / vulnerability', 'Severity', 'Recommended remediation', 'Owner', 'Due', 'Status'].map(x => `<th ${th}>${x}</th>`).join('')}</tr>${open.map(f => `<tr><td ${td}>${e(f.id)}</td><td ${td}>${e(f.asset)}</td><td ${td}>${e(f.exposure)}${f.evidence ? `<br><i>${e(f.evidence)}</i>` : ''}</td><td ${td}>${e(f.severity)}</td><td ${td}>${e(f.remediation)}</td><td ${td}>${e(f.owner)}</td><td ${td}>${e(f.due)}</td><td ${td}>${e(f.status)}</td></tr>`).join('')}</table>`;
  } else h += '<p>(Sign in to include ASM findings.)</p>';
  h += `<h2 ${h2}>3. Cloudflare External Attack Trends</h2>`;
  const cf = TI.cf;
  if (cf && cf.configured) {
    (cf.zones || []).forEach(z => {
      const top = (l, n = 5) => (l || []).slice(0, n).map(x => `${e(x.key)} (${tiN(x.count)})`).join(', ') || '—';
      h += `<h3 ${h3}>${e(z.name)}</h3><ul><li>Security events (last ${e(String(cf.hours))} h): <b>${tiN(z.securityEvents)}</b>, mitigated <b>${tiN(z.mitigated)}</b></li>
        <li>Threats per day: ${(z.daily || []).map(x => `${e(String(x.date).slice(5))}: ${tiN(x.threats)}`).join(' · ') || '—'}</li>
        <li>Top attack types / rules: ${top(z.rules)}</li><li>Top source countries: ${top(z.countries)}</li><li>Top source ASNs: ${top(z.asns)}</li>
        <li>Top source IPs: ${top(z.ips)}</li><li>Most targeted paths: ${top(z.paths)}</li>
        <li>Anomalies: ${(z.anomalies || []).length ? z.anomalies.map(e).join('; ') : 'none significant'}</li></ul>`;
    });
  } else h += `<p>${cf && !cf.configured ? 'Cloudflare is not connected yet – figures to be added from the Cloudflare dashboard (Security → Analytics / Events).' : '(Sign in to include Cloudflare trends.)'}</p>`;
  return h;
}
async function tiRepCopy() {
  const html = tiRepHtml(), div = document.createElement('div'); div.innerHTML = html;
  document.body.appendChild(div); div.style.position = 'fixed'; div.style.left = '-9999px';
  const text = div.innerText; div.remove();
  try { await navigator.clipboard.write([new ClipboardItem({ 'text/html': new Blob([html], { type: 'text/html' }), 'text/plain': new Blob([text], { type: 'text/plain' }) })]); }
  catch { await navigator.clipboard.writeText(text); }
  notify('success', 'Report copied – paste it into the e-mail');
}
function tiRepPrint() {
  const w = window.open('', '_blank'); if (!w) return notify('error', 'Allow pop-ups to print');
  w.document.write(`<!doctype html><html><head><meta charset="utf-8"><title>Daily Threat Intelligence Report</title></head><body style="font-family:Segoe UI,Arial,sans-serif;font-size:12px;margin:24px">${tiRepHtml()}</body></html>`);
  w.document.close(); w.focus(); setTimeout(() => w.print(), 300);
}
document.addEventListener('change', e => {
  const s = e.target.closest('[data-asm-status]'); if (!s || !TI.asm) return;
  const f = (TI.asm.findings || []).find(x => x.id === s.dataset.asmStatus); if (!f) return;
  tiAsmPost({ op: 'upsert', finding: { ...f, status: s.value } }, `${f.id} → ${s.value}`);
});
document.addEventListener('click', e => {
  const ed = e.target.closest('[data-asm-edit]'); if (ed) return tiAsmEdit(ed.dataset.asmEdit);
  const del = e.target.closest('[data-asm-del]');
  if (del && confirm(`Delete finding ${del.dataset.asmDel}?`)) tiAsmPost({ op: 'delete', id: del.dataset.asmDel }, `Deleted ${del.dataset.asmDel}`);
});
