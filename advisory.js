'use strict';
// Author: Johnson Patel — SOC Threat Scanner / Company Threat Intel. © 2026 Johnson Patel.
// Security advisories from the top vendor PSIRTs (fastest official sources), normalised to the Company advisory
// template columns: Product | Vulnerability | CVE(s) | CVSS | Severity | Attack Type | Recommended Action.
//   Fortinet PSIRT (RSS + per-advisory CVRF), Microsoft MSRC (update-guide API), Cisco PSIRT (RSS), Palo Alto (JSON),
//   Ivanti (security-advisory blog), Google Chrome (stable releases), CISA ICS advisories, CISA KEV, ZDI, GitHub (OSS).
// Australia: cyber.gov.au (ACSC) blocks automated clients, so AU relevance = CVE/product named in Australian reporting.
const intel = require('./intel');
const { get, htmlToText, tag, decodeEnt, cveRecord, parseDate, hashId } = intel._h;

const DAYS = 45;
const PUBLISHERS = {
  Fortinet: { name: 'Fortinet Advisory', url: 'https://fortiguard.fortinet.com/psirt' },
  Microsoft: { name: 'Microsoft Security Update Guide', url: 'https://msrc.microsoft.com/update-guide' },
  Cisco: { name: 'Cisco Security Advisories', url: 'https://sec.cloudapps.cisco.com/security/center/publicationListing.x' },
  'Palo Alto Networks': { name: 'Palo Alto Networks Security Advisories', url: 'https://security.paloaltonetworks.com/' },
  Ivanti: { name: 'Ivanti Security Advisories', url: 'https://www.ivanti.com/blog/topics/security-advisory' },
  Google: { name: 'Chrome Releases', url: 'https://chromereleases.googleblog.com/' },
  'CISA ICS': { name: 'CISA ICS Advisories', url: 'https://www.cisa.gov/news-events/cybersecurity-advisories' },
  'CISA KEV': { name: 'CISA Known Exploited Vulnerabilities', url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog' },
  ZDI: { name: 'Zero Day Initiative Advisories', url: 'https://www.zerodayinitiative.com/advisories/published/' },
  GitHub: { name: 'GitHub Advisory Database', url: 'https://github.com/advisories' },
};
const AI_PKGS = ['langchain', 'langchain-core', 'langchain-community', 'llama-index', 'llama-index-core', 'vllm', 'transformers', 'gradio', 'mlflow',
  'litellm', 'open-webui', 'ollama', 'langflow', 'flowise', 'n8n', 'dify', 'autogen', 'crewai', 'mcp', '@modelcontextprotocol/sdk',
  '@modelcontextprotocol/server-filesystem', 'openai', 'anthropic', 'torch', 'keras', 'onnx', 'comfyui', 'text-generation-webui', 'haystack-ai'];

const sevOf = cvss => cvss == null || cvss === '' ? null : +cvss >= 9 ? 'Critical' : +cvss >= 7 ? 'High' : +cvss >= 4 ? 'Medium' : +cvss > 0 ? 'Low' : null;
const SEV_RANK = { Critical: 4, High: 3, Medium: 2, Low: 1, Info: 0 };
const normSev = s => { const k = String(s || '').toLowerCase(); return k.startsWith('crit') ? 'Critical' : k.startsWith('high') || k === 'important' ? 'High'
  : k.startsWith('med') || k === 'moderate' ? 'Medium' : k.startsWith('low') ? 'Low' : k.startsWith('info') ? 'Info' : null; };
function attackType(vector, text = '') {
  const v = String(vector || '');
  if (/AV:L|AV:P/.test(v)) return 'Local';
  if (/PR:N/.test(v)) return 'Unauthenticated';
  if (/PR:[LH]/.test(v)) return 'Authenticated';
  if (/unauthenticated|without authentication|authentication is not required|no authentication|pre-auth/i.test(text)) return 'Unauthenticated';
  if (/local attacker|locally/i.test(text)) return 'Local';
  if (/authenticated|authentication is required|valid credentials|privileged/i.test(text)) return 'Authenticated';
  if (/user interaction|visit a malicious|open a malicious|crafted (?:html|file|document|page)/i.test(text)) return 'User interaction';
  return '—';
}
const VTYPE = /\b(Multiple Vulnerabilities|Remote Code Execution|Arbitrary (?:Code|Command|File)\b|(?:OS )?Command Injection|Code Injection|SQL (?:Command )?Injection|HTML Injection|Cross-Site|Server-Side Request Forgery|Authentication Bypass|Authori[sz]ation Bypass|Broken Authori[sz]ation|Privilege Escalation|Elevation of Privilege|(?:Persistent )?Denial of Service|Information Disclosure|Path (?:Traversal|Confusion)|Directory Traversal|(?:Heap|Stack)[- ]based|Buffer Overflow|Use[- ]After[- ]Free|Out[- ]of[- ]Bounds|Improper|Insecure|Missing|Hard-?coded|Unauthori[sz]ed|Unauthenticated|Security Feature Bypass|Spoofing|Tampering|Memory Corruption|XML External Entity|(?:Unsafe )?Deserialization|Untrusted|Integer Overflow|Type Confusion|Race Condition|Open Redirect|Session|Weak|Double Free|Format String|Uninitiali[sz]ed|Null Pointer|Incorrect|Access Control|DLL Hijacking|Signature (?:Validation|Bypass)|Privilege Management|Configuration Restriction)\b/i;
function splitTitle(t) {
  const m = t.match(VTYPE);
  if (m && m.index > 2) return { product: t.slice(0, m.index).replace(/[\s:–,-]+$/, '').trim(), vulnerability: t.slice(m.index).trim() };
  return { product: '', vulnerability: t };
}
function action(a) {
  if (a.kev) return `Actively exploited (CISA KEV) – ${a.fix ? a.fix.replace(/\.$/, '').replace(/^Actively exploited – /, '').replace(/^./, c => c.toLowerCase()) : 'apply the vendor fix / mitigations'}${a.kevDue ? ` by ${a.kevDue}` : ' immediately'}.`;
  if (a.fix) return a.fix;
  if (a.exploited) return 'Actively exploited – patch immediately and hunt for compromise.';
  return { Critical: 'Immediate patching required – upgrade to the fixed release.', High: 'Upgrade to vendor-fixed versions immediately.',
    Medium: 'Upgrade to the fixed release.', Low: 'Upgrade to the latest supported version.' }[a.severity] || 'Review the vendor advisory and apply the fix.';
}
const inWindow = t => t >= Date.now() - DAYS * 864e5;
const esc = x => String(x).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const cut = (s, n) => { s = String(s || '').replace(/\s+/g, ' ').trim(); return s.length > n ? s.slice(0, n - 1) + '…' : s; };
async function pool(arr, n, fn) { let i = 0; await Promise.all(Array.from({ length: Math.min(n, arr.length) }, async () => { while (i < arr.length) await fn(arr[i++]); })); }

// ───────────────────────── per-publisher parsers
const cvrfCache = new Map();
async function fortinet() {
  const xml = await get('https://filestore.fortinet.com/fortiguard/rss/ir.xml', { timeout: 10000 });
  const items = (xml.match(/<item\b[\s\S]*?<\/item>/gi) || []).map(b => {
    const desc = htmlToText(tag(b, 'description'));
    return { link: decodeEnt(tag(b, 'link')), title: htmlToText(tag(b, 'title')), pub: parseDate(tag(b, 'pubDate')), desc,
      cvss: +((desc.match(/CVSSv3 Score:\s*([\d.]+)/i) || [])[1]) || null, revised: (desc.match(/Revised on ([\d-]+)/) || [])[1] || '' };
  }).filter(x => /FG-IR-/.test(x.link) && inWindow(x.pub));
  const out = [];
  let fetched = 0, blocked = false;
  await pool(items, 2, async x => {
    const id = x.link.match(/FG-IR-[\d-]+/)[0];
    const key = id + x.revised;
    let d = cvrfCache.get(key) || cvrfCache.get(id);
    if (!d && !blocked && fetched < 20) {
      fetched++;
      try {
        const c = await get(`https://fortiguard.fortinet.com/psirt/cvrf/${id}`, { timeout: 8000 });
        const scores = [...c.matchAll(/<BaseScoreV3>([\d.]+)<\/BaseScoreV3>\s*<VectorV3>([^<]*)<\/VectorV3>/g)].map(m => ({ s: +m[1], v: m[2] })).sort((a, b) => b.s - a.s);
        d = { products: [...new Set([...c.matchAll(/<Branch Name="([^"]+)" Type="Product Name">/g)].map(m => decodeEnt(m[1])))],
          cves: [...new Set([...c.matchAll(/<cvrf:CVE>\s*(CVE-\d{4}-\d{4,7})\s*<\/cvrf:CVE>/g)].map(m => m[1]))],
          cvss: scores[0] ? scores[0].s : null, vector: scores[0] ? scores[0].v : '',
          summary: htmlToText((c.match(/<cvrf:Note Title="Summary"[^>]*>([\s\S]*?)<\/cvrf:Note>/) || [])[1] || ''),
          initial: parseDate((c.match(/<cvrf:InitialReleaseDate>([^<]+)/) || [])[1]) };
        cvrfCache.set(key, d); cvrfCache.set(id, d); dirty = true;
      } catch (e) { if (/ECONNRESET|SOCKET|fetch failed|HTTP 4(03|29)/.test(String(e.message) + String(e.cause && e.cause.code))) blocked = true; }
    }
    d = d || { products: [], cves: [], cvss: null, vector: '', summary: '', initial: x.pub };
    const cvss = d.cvss ?? x.cvss;
    out.push({ id: `fortinet:${id}`, publisher: 'Fortinet', vendor: 'Fortinet', ref: id, url: x.link, title: x.title,
      product: d.products.join(' / '), vulnerability: x.title.replace(/\s*\(CVE-[\d-]+\)/g, '').replace(/^./, c => c.toUpperCase()), cves: d.cves.length ? d.cves : intel.extractCves(`${x.title} ${x.desc}`), cvss, vector: d.vector,
      published: d.initial || x.pub, updated: x.pub, summary: cut(d.summary || x.desc, 600), text: `${d.summary} ${x.desc}`,
      exploited: /exploited in the wild|observed .{0,40}exploit/i.test(`${d.summary} ${x.desc}`) });
  });
  return out;
}
async function microsoft() {
  const since = new Date(Date.now() - DAYS * 864e5).toISOString().slice(0, 19) + 'Z';
  const d = await get(`https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability?%24orderBy=releaseDate%20desc&%24top=700&%24filter=releaseDate%20gt%20${encodeURIComponent(since)}`, { json: true, timeout: 15000 });
  return (d.value || []).filter(v => v.issuingCna === 'Microsoft' && /^CVE-/.test(v.cveNumber)).map(v => {
    const product = v.tag || 'Microsoft';
    const vuln = (v.cveTitle || '').replace(product, '').replace(/^[\s:–-]+/, '').trim() || `${v.impact || ''} Vulnerability`;
    const exploited = v.exploited === 'Yes';
    return { id: `msrc:${v.cveNumber}`, publisher: 'Microsoft', vendor: 'Microsoft', ref: v.cveNumber, url: `https://msrc.microsoft.com/update-guide/vulnerability/${v.cveNumber}`,
      title: v.cveTitle, product, vulnerability: vuln, cves: [v.cveNumber], cvss: v.baseScore ? +v.baseScore : null, vector: v.vectorString || '',
      vendorSeverity: normSev(v.severity), published: parseDate(v.releaseDate), updated: parseDate(v.latestRevisionDate),
      summary: cut(htmlToText(v.description || ''), 500), text: htmlToText(v.description || ''), exploited, disclosed: v.publiclyDisclosed === 'Yes',
      fix: `${exploited ? 'Actively exploited – apply' : 'Apply'} the ${v.releaseNumber || 'latest'} security update${exploited ? ' immediately' : ''}.` };
  });
}
async function cisco() {
  const xml = await get('https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml', { timeout: 12000 });
  const out = [];
  for (const b of xml.match(/<item\b[\s\S]*?<\/item>/gi) || []) {
    const title = htmlToText(tag(b, 'title')), raw = tag(b, 'description'), text = htmlToText(decodeEnt(raw));
    const pub = parseDate(tag(b, 'pubDate').replace(' ', 'T').replace(/\.\d+$/, 'Z'));
    const rating = normSev((text.match(/Impact Rating:\s*(\w+)/i) || [])[1]);
    if (!inWindow(pub) || rating === 'Info' || /Advance Notification|Informational/i.test(title)) continue;
    const link = decodeEnt(tag(b, 'link')).split('?')[0];
    const aff = title.match(/^(.+?) Affecting (.+?)(?::.*)?$/);
    const { product, vulnerability } = aff ? { product: aff[2], vulnerability: aff[1] } : splitTitle(title);
    out.push({ id: `cisco:${link.split('/').pop()}`, publisher: 'Cisco', vendor: 'Cisco', ref: link.split('/').pop(), url: link, title,
      product: product || (title.match(/Affecting (Cisco [\w ]+)/) || [])[1] || 'Cisco products', vulnerability, cves: intel.extractCves(text).slice(0, 12),
      cvss: null, vector: '', vendorSeverity: rating, published: pub, updated: pub, summary: cut(text, 600), text,
      fix: /has not released software updates/i.test(text) ? 'No fixed release yet – apply the workaround / mitigation in the advisory.' : /workarounds? that address/i.test(text) ? 'Upgrade to the fixed release (workaround available).' : null,
      exploited: /aware of (?:attempted )?exploitation|exploited in the wild/i.test(text) });
  }
  return out;
}
async function paloalto() {
  const d = await get('https://security.paloaltonetworks.com/json/?sort=-date&limit=80', { json: true, timeout: 12000 });
  return (Array.isArray(d) ? d : []).filter(v => inWindow(parseDate(v.date))).map(v => {
    const [prodT, ...rest] = String(v.title || '').split(': ');
    const text = (v.problem || []).map(p => p.value).join(' ');
    return { id: `pan:${v.ID}`, publisher: 'Palo Alto Networks', vendor: 'Palo Alto Networks', ref: v.ID, url: `https://security.paloaltonetworks.com/${v.ID}`,
      title: v.title, product: (v.product || []).join(' / ') || prodT, vulnerability: rest.join(': ') || v.title,
      cves: /^CVE-/.test(v.ID) ? [v.ID] : intel.extractCves(JSON.stringify(v.solution || '')).slice(0, 15),
      cvss: v.baseScore ?? null, vector: `PR:${String(v.PR || '').slice(0, 1)}`, vendorSeverity: normSev(v.baseSeverity),
      published: parseDate(v.date), updated: parseDate(v.updated), summary: cut(text, 600), text,
      attack: v.PR === 'NONE' ? 'Unauthenticated' : v.PR ? 'Authenticated' : null,
      fix: (v.fixed || []).filter(f => f && f !== 'All' && f !== 'None').length ? `Upgrade to fixed versions (${cut((v.fixed || []).filter(f => f && f !== 'All' && f !== 'None').slice(0, 3).join('; '), 110)}).` : null,
      exploited: /aware of (?:malicious )?exploitation|exploited in the wild|actively exploited/i.test(text) };
  });
}
async function ivanti() {
  const xml = await get('https://www.ivanti.com/blog/topics/security-advisory/rss', { timeout: 10000 });
  const posts = (xml.match(/<item\b[\s\S]*?<\/item>/gi) || []).map(b => ({ title: htmlToText(tag(b, 'title')), link: decodeEnt(tag(b, 'link')), pub: parseDate(tag(b, 'pubDate')),
    raw: decodeEnt(tag(b, 'description') + ' ' + tag(b, 'content:encoded')) })).filter(p => inWindow(p.pub));
  const out = [];
  for (const p of posts) {
    p.text = htmlToText(p.raw);
    let cves = intel.extractCves(p.raw);
    if (!cves.length) { try { const h = await get(p.link, { timeout: 8000 }); cves = intel.extractCves(h); p.text = htmlToText(h).slice(0, 20000); } catch { /* skip */ } }
    for (const cve of cves.slice(0, 20)) out.push({ id: `ivanti:${cve}`, publisher: 'Ivanti', vendor: 'Ivanti', ref: cve, url: p.link, title: p.title,
      product: '', vulnerability: '', cves: [cve], cvss: null, vector: '', published: p.pub, updated: p.pub, summary: cut(p.text, 400), text: p.text,
      exploited: new RegExp(`${cve}[^.]{0,200}(?:exploited|limited number of customers)`, 'i').test(p.text) });
  }
  return out;
}
async function chrome() {
  const xml = await get('https://chromereleases.googleblog.com/feeds/posts/default?max-results=40', { timeout: 12000 });
  const out = [];
  for (const b of xml.match(/<entry\b[\s\S]*?<\/entry>/gi) || []) {
    const title = htmlToText(tag(b, 'title')), pub = parseDate(tag(b, 'published'));
    if (!/Stable Channel Update for Desktop/i.test(title) || !inWindow(pub)) continue;
    const text = htmlToText(decodeEnt(tag(b, 'content')));
    const fixes = [...text.matchAll(/\b(Critical|High|Medium|Low)\s+(CVE-\d{4}-\d{4,7}):\s*([^.\n]{3,120}?)\.(?=\s|$)/g)].map(m => ({ sev: m[1], cve: m[2], what: m[3].trim() }));
    if (!fixes.length) continue;
    const crit = fixes.filter(f => f.sev === 'Critical'), high = fixes.filter(f => f.sev === 'High');
    const list = crit.length ? crit : high.length ? high : fixes;
    const worst = ['Critical', 'High', 'Medium', 'Low'].find(s => fixes.some(f => f.sev === s));
    const itw = [...text.matchAll(/exploit for (CVE-\d{4}-\d{4,7}) exists in the wild/gi)].map(m => m[1]);
    const ver = (text.match(/(?:updated to|Chrome) (\d{2,3}\.\d+\.\d+\.\d+)/) || [])[1] || '';
    const link = (b.match(/<link[^>]*rel=['"]alternate['"][^>]*href=['"]([^'"]+)/) || [])[1] || PUBLISHERS.Google.url;
    out.push({ id: `chrome:${ver || hashId(link)}`, publisher: 'Google', vendor: 'Google', ref: ver, url: link, title,
      product: 'Google Chrome (Desktop)', vulnerability: `${[...new Set(list.map(f => f.what))].slice(0, 3).join('; ')}${list.length > 3 ? ` (+${list.length - 3} more)` : ''}`,
      cves: [...new Set([...itw, ...list.map(f => f.cve)])].slice(0, 25), cvss: null, vector: '', vendorSeverity: worst, published: pub, updated: pub,
      summary: cut(`${fixes.length} security fixes (${fixes.filter(f => f.sev === 'Critical').length} critical, ${fixes.filter(f => f.sev === 'High').length} high).${itw.length ? ` Exploit in the wild for ${itw.join(', ')}.` : ''}`, 400),
      text, attack: 'User interaction', exploited: itw.length > 0, fix: `Update Chrome to ${ver || 'the latest stable version'} or later${itw.length ? ' immediately (exploited in the wild)' : ''}.` });
  }
  return out;
}
async function cisaIcs() {
  const xml = await get('https://www.cisa.gov/cybersecurity-advisories/all.xml', { timeout: 12000 });
  const out = [];
  for (const b of xml.match(/<item\b[\s\S]*?<\/item>/gi) || []) {
    const link = decodeEnt(tag(b, 'link'));
    if (!/ics-(?:medical-)?advisories/.test(link)) continue;
    const pub = parseDate(tag(b, 'pubDate')); if (!inWindow(pub)) continue;
    const title = htmlToText(tag(b, 'title')), text = htmlToText(decodeEnt(decodeEnt(tag(b, 'description'))));
    const m = text.match(/CVSS\s+Vendor\s+Equipment\s+v[34](?:\.\d)?\s+([\d.]+)\s+[\s\S]*?\s(\d+)\s+Vulnerabilit(?:y|ies)\s+([\s\S]+?)\s+Background/);
    const vec = (text.match(/CVSS:3\.\d\/[A-Z:\/]+/) || [])[0] || (text.match(/CVSS:4\.0\/[A-Z:\/]+/) || [])[0] || '';
    out.push({ id: `cisa:${link.split('/').pop()}`, publisher: 'CISA ICS', vendor: title.split(' ')[0], ref: link.split('/').pop().toUpperCase(), url: link, title,
      product: title, vulnerability: m ? cut(m[3], 160) : cut((text.match(/Relevant CWE: CWE-\d+ ([^\n]+)/) || [])[1] || 'Multiple vulnerabilities', 160), cves: intel.extractCves(text).slice(0, 12), cvss: m ? +m[1] : null, vector: vec,
      published: pub, updated: pub, summary: cut(text.replace(/^View CSAF\s*/, '').replace(/\s*CVSS Vendor Equipment[\s\S]*$/, ''), 500), text,
      fix: (text.match(/Remediations\s+(?:Vendor fix|Mitigation)\s+(.{20,180}?\.)\s/) || [])[1] || null, ics: true,
      auHint: /Countries\/Areas Deployed:[^\n]*(?:Australia|Oceania|Asia[- ]Pacific)/i.test(text) });
  }
  return out;
}
async function zdi() {
  const xml = await get('https://www.zerodayinitiative.com/rss/published/', { timeout: 12000 });
  const out = [];
  for (const b of xml.match(/<item\b[\s\S]*?<\/item>/gi) || []) {
    const pub = parseDate(tag(b, 'pubDate')); if (!inWindow(pub)) continue;
    const title = htmlToText(tag(b, 'title')), text = htmlToText(tag(b, 'description'));
    const cvss = +((text.match(/CVSS rating of (\d+(?:\.\d)?)/i) || [])[1]) || null;
    if (!cvss || cvss < 8) continue;
    const [ref, rest = title] = title.split(/:\s(.+)/);
    const prod = (text.match(/installations of ([^.]+?)\./) || [])[1] || splitTitle(rest).product;
    const sp = splitTitle(rest);
    out.push({ id: `zdi:${ref}`, publisher: 'ZDI', vendor: (prod || rest).split(' ')[0], ref, url: decodeEnt(tag(b, 'link')).replace(/^http:/, 'https:'), title,
      product: prod || sp.product, vulnerability: sp.vulnerability, cves: intel.extractCves(text), cvss, vector: '', published: pub, updated: pub, summary: cut(text, 500), text,
      attack: /Authentication is not required|does not require authentication/i.test(text) ? 'Unauthenticated' : /local attackers/i.test(text) ? 'Local'
        : /Authentication is required|must first obtain the ability/i.test(text) ? 'Authenticated' : /User interaction is required/i.test(text) ? 'User interaction' : null });
  }
  return out;
}
async function github() {
  const base = 'https://api.github.com/advisories?type=reviewed&per_page=60&sort=published&direction=desc';
  const hdr = { Accept: 'application/vnd.github+json', ...(process.env.GITHUB_TOKEN ? { Authorization: `Bearer ${process.env.GITHUB_TOKEN}` } : {}) };
  const [crit, ai] = await Promise.all([get(`${base}&severity=critical`, { json: true, timeout: 10000, headers: hdr }),
    get(`${base}&affects=${encodeURIComponent(AI_PKGS.join(','))}`, { json: true, timeout: 10000, headers: hdr }).catch(() => [])]);
  const aiIds = new Set((ai || []).map(a => a.ghsa_id));
  const seen = new Set(), out = [];
  for (const a of [...(crit || []), ...(ai || [])]) {
    if (seen.has(a.ghsa_id) || a.withdrawn_at) continue; seen.add(a.ghsa_id);
    const pub = parseDate(a.published_at); if (!inWindow(pub)) continue;
    const v = (a.vulnerabilities || [])[0] || {}, pkg = v.package || {};
    const cs = a.cvss_severities || {};
    const cvss = (cs.cvss_v3 && cs.cvss_v3.score) || (cs.cvss_v4 && cs.cvss_v4.score) || (a.cvss && a.cvss.score) || null;
    const vec = (cs.cvss_v3 && cs.cvss_v3.vector_string) || (cs.cvss_v4 && cs.cvss_v4.vector_string) || '';
    out.push({ id: `ghsa:${a.ghsa_id}`, publisher: 'GitHub', vendor: 'Open source', ref: a.ghsa_id, url: a.html_url, title: a.summary,
      product: `${pkg.name || '?'} (${pkg.ecosystem || '?'})`, vulnerability: cut(a.summary, 160), cves: a.cve_id ? [a.cve_id] : [], cvss, vector: vec,
      vendorSeverity: normSev(a.severity), published: pub, updated: parseDate(a.updated_at), summary: cut(a.description, 600), text: a.description || '',
      fix: v.first_patched_version ? `Upgrade ${pkg.name} to ${v.first_patched_version} or later.` : 'No patched version yet – remove or isolate the package.',
      aiPkg: aiIds.has(a.ghsa_id) });
  }
  return out;
}

// ───────────────────────── build
const SOURCES = { Fortinet: fortinet, Microsoft: microsoft, Cisco: cisco, 'Palo Alto Networks': paloalto, Ivanti: ivanti, 'Google Chrome': chrome,
  'CISA ICS': cisaIcs, ZDI: zdi, GitHub: github };
const recCache = new Map();
let dirty = false;
async function cveRec(cve) {
  if (recCache.has(cve)) return recCache.get(cve);
  const r = await cveRecord(cve).catch(() => null);
  if (r) { recCache.set(cve, { cvss: r.cvss, vector: r.vector, product: cut(r.product, 120), vendor: r.vendor, description: cut(r.description, 400) }); dirty = true; }
  return recCache.get(cve) || null;
}
/** Persisted caches (Blob) so cold starts don't re-fetch every Fortinet CVRF / CVE record. */
function loadCache(c) {
  for (const [k, v] of Object.entries((c && c.cvrf) || {})) if (!cvrfCache.has(k)) cvrfCache.set(k, v);
  for (const [k, v] of Object.entries((c && c.cve) || {})) if (!recCache.has(k)) recCache.set(k, v);
}
function exportCache() {
  dirty = false;
  const last = (m, n) => Object.fromEntries([...m.entries()].slice(-n));
  return { saved: Date.now(), cvrf: last(cvrfCache, 400), cve: last(recCache, 2500) };
}
const cacheDirty = () => dirty;

/** ctx: { kev: Map(cve → KEV entry), auCves: Set, auText: string (lower-case Australian reporting) } */
async function build(ctx = {}) {
  const t0 = Date.now(), status = [];
  const kevP = ctx.kev ? Promise.resolve(ctx.kev) : get('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', { json: true, timeout: 12000 })
    .then(d => new Map((d.vulnerabilities || []).map(v => [v.cveID, v]))).catch(() => new Map());
  const lists = await Promise.all(Object.entries(SOURCES).map(async ([name, fn]) => {
    const s = Date.now();
    try { const r = await fn(); status.push({ name, ok: true, ms: Date.now() - s, count: r.length }); return r; }
    catch (e) { status.push({ name, ok: false, ms: Date.now() - s, error: String(e.message || e).slice(0, 120) }); return []; }
  }));
  let all = lists.flat();
  // CISA KEV additions in the window that no vendor advisory above already covers
  const kev = await kevP;
  const covered = new Set(all.flatMap(a => a.cves));
  for (const k of kev.values()) {
    const t = parseDate(k.dateAdded + 'T00:00:00Z');
    if (!inWindow(t) || covered.has(k.cveID)) continue;
    all.push({ id: `kev:${k.cveID}`, publisher: 'CISA KEV', vendor: k.vendorProject, ref: k.cveID, url: `https://nvd.nist.gov/vuln/detail/${k.cveID}`,
      title: `${k.vendorProject} ${k.product} – ${k.vulnerabilityName}`, product: `${k.vendorProject} ${k.product}`, vulnerability: k.vulnerabilityName.replace(new RegExp(`^${esc(k.vendorProject)}\\s+(?:${esc(k.product)}\\s+)?`, 'i'), ''),
      cves: [k.cveID], cvss: null, vector: '', published: t, updated: t, summary: cut(k.shortDescription, 600), text: k.shortDescription, exploited: true });
  }
  status.push({ name: 'CISA KEV', ok: kev.size > 0, ms: 0, count: all.filter(a => a.publisher === 'CISA KEV').length, error: kev.size ? undefined : 'KEV catalogue not loaded' });
  // enrich CVSS / product / vector from CVE.org (CNA + CISA ADP) where the advisory has none
  const need = all.filter(a => a.cves.length && (a.cvss == null || !a.product || !a.vulnerability || (!a.vector && !a.attack)))
    .sort((x, y) => (y.exploited ? 2 : 0) + (y.cvss == null ? 1 : 0) - (x.exploited ? 2 : 0) - (x.cvss == null ? 1 : 0)).slice(0, 140);
  await pool(need, 8, async a => {
    const recs = (await Promise.all(a.cves.slice(0, a.publisher === 'Google' ? 4 : 1).map(cveRec))).filter(Boolean);
    const r = recs.sort((x, y) => (y.cvss || 0) - (x.cvss || 0))[0];
    if (!r) return;
    if (a.cvss == null && r.cvss != null) a.cvss = r.cvss;
    if (!a.vector && r.vector) a.vector = r.vector;
    if (!a.product && r.product) a.product = cut(r.product, 120);
    if (!a.vulnerability) {
      const d = String(r.description || ''), m = d.match(/^(?:An? )?(.{5,90}?) (?:vulnerability )?(?:in|within|on|exists in|affecting) /i);
      a.vulnerability = m ? m[1].replace(/^./, c => c.toUpperCase()) : cut(d.split(/\.\s/)[0], 140);
    }
    if (!a.summary && r.description) a.summary = cut(r.description, 500);
  });
  const auText = String(ctx.auText || '').toLowerCase();
  // AU news naming a vendor in a patch / exploit / zero-day story → that vendor's exploited or Critical advisories from the same week
  const auVendorHits = (ctx.auItems || []).filter(n => /exploit|zero[- ]day|0-day|patch|vulnerab|flaw|fix|bug|advisory/i.test(n.text));
  const auByVendor = a => auVendorHits.some(n => a.vendor && a.vendor.length >= 4 && new RegExp(`\\b${esc(a.vendor)}\\b`, 'i').test(n.text) && Math.abs(n.published - a.published) < 7 * 864e5);
  for (const a of all) {
    a.severity = sevOf(a.cvss) || a.vendorSeverity || 'Medium';
    if (a.vendorSeverity && SEV_RANK[a.vendorSeverity] > SEV_RANK[a.severity] && a.cvss == null) a.severity = a.vendorSeverity;
    const k = a.cves.map(c => kev.get(c)).find(Boolean);
    if (k) Object.assign(a, { kev: true, exploited: true, kevAction: k.requiredAction, kevDue: k.dueDate });
    a.attack = a.attack || attackType(a.vector, a.text);
    a.action = action(a);
    a.ai = !!a.aiPkg || intel.aiTags(`${a.product} ${a.title}`).some(t => t !== 'LLM / GenAI security');
    const prodKey = String(a.product || '').toLowerCase();
    a.au = !!a.auHint || ((a.exploited || a.severity === 'Critical') && auByVendor(a)) || a.cves.some(c => (ctx.auCves || new Set()).has(c)) || (prodKey.length >= 6 && !/^(microsoft|google|cisco|fortinet|open source)/.test(prodKey) && auText.includes(prodKey));
    delete a.text; delete a.fix; delete a.aiPkg; delete a.auHint;
  }
  all = all.sort((x, y) => y.published - x.published);
  all.forEach(a => { if (a.summary) a.summary = cut(a.summary, 420); });
  return { generated: Date.now(), ms: Date.now() - t0, days: DAYS, sources: status.sort((a, b) => a.name.localeCompare(b.name)), publishers: PUBLISHERS, items: all };
}

/** Advisory filter shared by the UI, the PDF export and e-mail. */
function filter(items, q = {}) {
  const sevMin = { critical: 4, high: 3, medium: 2, all: 0 }[String(q.sev || 'high').toLowerCase()] ?? 3;
  const since = q.from ? Date.parse(q.from) : Date.now() - (Math.min(DAYS, Math.max(1, +q.days || 30))) * 864e5;
  const until = q.to ? Date.parse(q.to) + 864e5 : Infinity;
  const terms = String(q.q || '').toLowerCase().split(/\s+/).filter(Boolean);
  const ids = q.ids ? new Set(String(q.ids).split(',')) : null;
  return items.filter(a => (ids ? ids.has(a.id) : true) && (ids || ((SEV_RANK[a.severity] || 0) >= sevMin || (q.exploited !== '0' && a.exploited && sevMin <= 3)))
    && (ids || (a.published >= since && a.published < until))
    && (!q.vendor || a.vendor === q.vendor || a.publisher === q.vendor) && (ids || q.vendor || q.oss !== '0' || a.publisher !== 'GitHub') && (!+q.au || a.au) && (!+q.kev || a.exploited) && (!+q.ai || a.ai)
    && (!terms.length || terms.every(t => `${a.vendor} ${a.publisher} ${a.product} ${a.vulnerability} ${a.cves.join(' ')} ${a.title} ${a.summary} ${a.severity} ${a.attack}`.toLowerCase().includes(t))));
}

/** Report order: exploited first, then Australia-relevant, severity, CVSS, newest. */
const order = (x, y) => (+!!y.exploited - +!!x.exploited) || (+!!y.au - +!!x.au) || ((SEV_RANK[y.severity] || 0) - (SEV_RANK[x.severity] || 0)) || ((y.cvss || 0) - (x.cvss || 0)) || (y.published - x.published);
module.exports = { order, loadCache, exportCache, cacheDirty, build, filter, PUBLISHERS, SEV_RANK, splitTitle, attackType };
