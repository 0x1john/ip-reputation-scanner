'use strict';
// Threat-intel engine: pulls security news / research / exploited-CVE feeds in parallel, extracts CVEs + IOCs,
// enriches CVEs (CISA KEV, FIRST EPSS, CVE.org CNA+ADP, public PoCs), scores what is trending and builds
// Microsoft Sentinel KQL (one combined hunting query per threat, `Section` column per data source).
//
// KQL only uses tables present in the SOC workspace: W3CIISLog, CommonSecurityLog (FortiGate), Device* (Defender XDR),
// SigninLogs, CloudAppEvents, ThreatIntelIndicators. DeviceTvmSoftwareVulnerabilities is used under union isfuzzy=true
// (it only exists when the query runs in the Defender / unified portal).

const UA = 'Mozilla/5.0 (compatible; SOC-ThreatIntel/1.0; +https://ip-reputation-scanner-chi.vercel.app)';

const FEEDS = [
  { name: 'The Hacker News', url: 'https://feeds.feedburner.com/TheHackersNews', type: 'news' },
  { name: 'BleepingComputer', url: 'https://www.bleepingcomputer.com/feed/', type: 'news' },
  { name: 'Dark Reading', url: 'https://www.darkreading.com/rss.xml', type: 'news' },
  { name: 'SecurityWeek', url: 'https://www.securityweek.com/feed/', type: 'news' },
  { name: 'The Record', url: 'https://therecord.media/feed', type: 'news' },
  { name: 'Help Net Security', url: 'https://www.helpnetsecurity.com/feed/', type: 'news' },
  { name: 'Krebs on Security', url: 'https://krebsonsecurity.com/feed/', type: 'news' },
  { name: 'SANS ISC', url: 'https://isc.sans.edu/rssfeed_full.xml', type: 'research' },
  { name: 'Microsoft Threat Intel', url: 'https://www.microsoft.com/en-us/security/blog/topic/threat-intelligence/feed/', type: 'research' },
  { name: 'Unit 42', url: 'https://unit42.paloaltonetworks.com/feed/', type: 'research' },
  { name: 'Cisco Talos', url: 'https://blog.talosintelligence.com/rss/', type: 'research' },
  { name: 'Securelist', url: 'https://securelist.com/feed/', type: 'research' },
  { name: 'The DFIR Report', url: 'https://thedfirreport.com/feed/', type: 'research' },
  { name: 'Rapid7', url: 'https://www.rapid7.com/blog/rss/', type: 'research' },
  { name: 'Huntress', url: 'https://www.huntress.com/blog/rss.xml', type: 'research' },
  { name: 'watchTowr Labs', url: 'https://labs.watchtowr.com/rss/', type: 'research' },
  { name: 'Mastodon #CVE', url: 'https://mastodon.social/tags/cve.rss', type: 'social' },
  { name: 'Mastodon #zeroday', url: 'https://mastodon.social/tags/zeroday.rss', type: 'social' },
  { name: 'Hacker News (YC)', kind: 'hn', type: 'social', queries: ['CVE', 'vulnerability', 'exploit', 'zero-day', 'ransomware', 'breach', 'malware'] },
  { name: 'CISA KEV', kind: 'kev', type: 'structured', url: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json' },
  { name: 'NVD Critical (24h)', kind: 'nvd', type: 'structured', url: 'https://services.nvd.nist.gov/rest/json/cves/2.0' },
];
const NON_NEWS = new Set(FEEDS.filter(f => f.type === 'structured').map(f => f.name));
// Article pages we are willing to fetch server-side (SSRF guard)
const ARTICLE_HOSTS = ['thehackernews.com', 'bleepingcomputer.com', 'darkreading.com', 'securityweek.com', 'therecord.media',
  'helpnetsecurity.com', 'krebsonsecurity.com', 'isc.sans.edu', 'microsoft.com', 'paloaltonetworks.com', 'talosintelligence.com',
  'securelist.com', 'thedfirreport.com', 'rapid7.com', 'huntress.com', 'watchtowr.com', 'cisa.gov'];

// ───────────────────────────── fetch helpers
async function get(url, { timeout = 9000, json = false, headers = {} } = {}) {
  const r = await fetch(url, { headers: { 'User-Agent': UA, Accept: json ? 'application/json' : '*/*', ...headers }, signal: AbortSignal.timeout(timeout), redirect: 'follow' });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return json ? r.json() : r.text();
}

// ───────────────────────────── text + extraction
const decodeEnt = s => s.replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16)))
  .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(+d))
  .replace(/&(nbsp|amp|lt|gt|quot|apos|#039|rsquo|lsquo|rdquo|ldquo|hellip|ndash|mdash);/g, m => ({
    '&nbsp;': ' ', '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&apos;': "'", '&#039;': "'", '&rsquo;': "'", '&lsquo;': "'",
    '&rdquo;': '"', '&ldquo;': '"', '&hellip;': '…', '&ndash;': '–', '&mdash;': '—' }[m]));
function htmlToText(s) {
  if (!s) return '';
  s = s.replace(/<!\[CDATA\[|\]\]>/g, '');
  s = s.replace(/<(script|style|noscript|svg|nav|footer|header|form)[^>]*>[\s\S]*?<\/\1>/gi, ' ');
  s = s.replace(/<(br|\/p|\/div|\/li|\/tr|\/h\d)[^>]*>/gi, '\n').replace(/<[^>]+>/g, ' ');
  s = decodeEnt(decodeEnt(s));
  return s.replace(/[ \t\r\f\v]+/g, ' ').replace(/\n\s*\n+/g, '\n').trim();
}

const CVE_RE = /\bCVE[\s\-‐-—_]?(\d{4})[\s\-‐-—_](\d{4,7})\b/gi;
function extractCves(text) {
  const out = new Set();
  for (const m of (text || '').matchAll(CVE_RE)) out.add(`CVE-${m[1]}-${m[2]}`);
  return [...out];
}

const GTLDS = new Set(`com net org info biz io co me tv cc ws xyz top site online club shop store live app dev cloud space fun icu buzz work tech pro
vip lol cyou rest bar link click host website press life world today email digital network services solutions agency group center zone one blog news
media page win bid stream download review monster sbs cfd quest skin hair beauty mom autos boats homes asia mobi name tel jobs travel edu gov mil onion su`.split(/\s+/));
const FILE_TLDS = new Set('exe dll zip rar ps1 js vbs bat lnk iso msi doc docx xls xlsx pdf txt log py sh jar png jpg gif aspx php jsp html htm json xml dat tmp bin sys cfg ini hta one cmd'.split(' '));
const BENIGN = new Set(['github.com', 'microsoft.com', 'google.com', 'virustotal.com', 'twitter.com', 'x.com', 'mitre.org', 'nist.gov', 'cisa.gov',
  'example.com', 'linkedin.com', 'youtube.com', 'medium.com', 'apple.com', 'amazonaws.com', 'cloudflare.com', 'windows.net', 'office.com', 'live.com']);
const EMPTY_HASHES = new Set(['e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'da39a3ee5e6b4b0d3255bfef95601890afd80709', 'd41d8cd98f00b204e9800998ecf8427e']);
const validTld = t => GTLDS.has(t) || (t.length === 2 && /^[a-z]+$/.test(t));
const refang = s => s.replace(/hxxp/gi, 'http').replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)/gi, '.').replace(/\[:\]/g, ':').replace(/\[:\/\/\]/g, '://');
function publicIPv4(ip) {
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some(n => !(n >= 0 && n <= 255))) return false;
  const [a, b] = p;
  return !(a === 10 || a === 127 || a === 0 || a >= 224 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127));
}
/** IOCs: network indicators only from defanged tokens (authors defang real IOCs → very low false positives); hashes anywhere. */
function extractIocs(text, sourceHost = '') {
  text = text || '';
  const res = { ips: new Set(), domains: new Set(), urls: new Set(), sha256: new Set(), sha1: new Set(), md5: new Set() };
  const srcBase = sourceHost.split('.').slice(-2).join('.');
  const toks = text.match(/[^\s<>"']*(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|hxxps?|\[:\]|\[:\/\/\])[^\s<>"']*/gi) || [];
  for (const tok of toks) {
    let t = refang(tok).replace(/^[.,;:()[\]{}]+|[.,;:()[\]{}]+$/g, '');
    const urls = t.match(/\bhttps?:\/\/[^\s"'<>\])]+/gi) || [];
    urls.forEach(u => res.urls.add(u.replace(/[.,;]+$/, '')));
    (t.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []).forEach(ip => publicIPv4(ip) && res.ips.add(ip));
    if (t.includes('@') && !urls.length) continue; // defanged e-mail = usually the author's contact
    for (const d0 of t.match(/\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b/gi) || []) {
      const d = d0.toLowerCase(), tld = d.split('.').pop(), base = d.split('.').slice(-2).join('.');
      if (/^[\d.]+$/.test(d) || FILE_TLDS.has(tld) || !validTld(tld) || BENIGN.has(base) || base === srcBase) continue;
      res.domains.add(d);
    }
  }
  for (const [k, n] of [['sha256', 64], ['sha1', 40], ['md5', 32]]) {
    for (const h of text.match(new RegExp(`(?<![0-9a-fA-F])[0-9a-fA-F]{${n}}(?![0-9a-fA-F])`, 'g')) || []) {
      const v = h.toLowerCase();
      if (!EMPTY_HASHES.has(v) && /[a-f]/.test(v) && /\d/.test(v)) res[k].add(v);
    }
  }
  const out = {};
  for (const [k, v] of Object.entries(res)) if (v.size) out[k] = [...v].slice(0, 300);
  return out;
}
const iocCount = i => Object.values(i || {}).reduce((a, v) => a + v.length, 0);

// ───────────────────────────── feed parsing
function tag(block, name) {
  const m = block.match(new RegExp(`<${name}\\b[^>]*>([\\s\\S]*?)</${name}>`, 'i'));
  return m ? m[1].replace(/^\s*<!\[CDATA\[|\]\]>\s*$/g, '').trim() : '';
}
function parseDate(s) { const t = Date.parse(s || ''); return Number.isFinite(t) ? t : Date.now(); }
const hashId = s => require('crypto').createHash('sha1').update(s).digest('hex').slice(0, 16);
function mkItem(source, type, title, link, pub, summary, body) {
  const t = htmlToText(title) || '(untitled)';
  const s = htmlToText(summary);
  return { id: hashId(link || t), source, type, title: t.slice(0, 300), link: (link || '').trim(), published: parseDate(pub),
    summary: s.slice(0, 700), body: htmlToText(body || '').slice(0, 40000) };
}
function parseRss(xml, feed) {
  const items = [];
  for (const b of xml.match(/<(item|entry)\b[\s\S]*?<\/\1>/gi) || []) {
    let link = tag(b, 'link');
    if (!link || link.startsWith('<')) { const m = b.match(/<link[^>]*rel="alternate"[^>]*href="([^"]+)"/i) || b.match(/<link[^>]*href="([^"]+)"/i); link = m ? m[1] : tag(b, 'guid'); }
    let title = tag(b, 'title');
    const summary = tag(b, 'description') || tag(b, 'summary');
    if (!title && summary) title = htmlToText(summary).slice(0, 140); // Mastodon posts have no title
    items.push(mkItem(feed.name, feed.type, title, decodeEnt(link), tag(b, 'pubDate') || tag(b, 'published') || tag(b, 'updated') || tag(b, 'dc:date'),
      summary, tag(b, 'content:encoded') || tag(b, 'content')));
  }
  return items;
}

async function fetchFeed(feed, ctx) {
  if (feed.kind === 'hn') {
    const since = Math.floor(Date.now() / 1000) - 48 * 3600;
    const res = await Promise.all(feed.queries.map(q => get(`https://hn.algolia.com/api/v1/search_by_date?tags=story&hitsPerPage=40&query=${encodeURIComponent(q)}&numericFilters=created_at_i>${since}`, { json: true }).catch(() => ({ hits: [] }))));
    const seen = new Set(), out = [];
    for (const h of res.flatMap(r => r.hits || [])) {
      if (seen.has(h.objectID)) continue; seen.add(h.objectID);
      const it = mkItem(feed.name, feed.type, h.title, h.url || `https://news.ycombinator.com/item?id=${h.objectID}`, h.created_at, h.story_text || '', '');
      it.summary = `[${h.points || 0} pts · ${h.num_comments || 0} comments] ${it.summary}`.trim();
      it.hn = `https://news.ycombinator.com/item?id=${h.objectID}`;
      out.push(it);
    }
    return out;
  }
  if (feed.kind === 'kev') {
    const d = await get(feed.url, { json: true, timeout: 12000 });
    const cutoff = new Date(Date.now() - 14 * 864e5).toISOString().slice(0, 10);
    const out = [];
    for (const v of d.vulnerabilities || []) {
      ctx.kev.set(v.cveID, v);
      if ((v.dateAdded || '') >= cutoff) {
        const it = mkItem(feed.name, feed.type, `KEV added: ${v.cveID} ${v.vendorProject} ${v.product} – ${v.vulnerabilityName}`,
          `https://nvd.nist.gov/vuln/detail/${v.cveID}`, v.dateAdded + 'T00:00:00Z',
          `${v.shortDescription} Required action: ${v.requiredAction} (due ${v.dueDate}). Known ransomware use: ${v.knownRansomwareCampaignUse}.`, '');
        it.id = hashId('kev:' + v.cveID);
        out.push(it);
      }
    }
    return out;
  }
  if (feed.kind === 'nvd') {
    const end = new Date(), start = new Date(Date.now() - 24 * 3600e3);
    const f = d => d.toISOString().replace(/\.\d+Z$/, '.000Z');
    const hdr = process.env.NVD_API_KEY ? { apiKey: process.env.NVD_API_KEY } : {};
    const d = await get(`${feed.url}?pubStartDate=${f(start)}&pubEndDate=${f(end)}&cvssV3Severity=CRITICAL&resultsPerPage=100`, { json: true, timeout: 12000, headers: hdr });
    return (d.vulnerabilities || []).map(({ cve: c }) => {
      const desc = ((c.descriptions || []).find(x => x.lang === 'en') || {}).value || '';
      return mkItem(feed.name, feed.type, `${c.id} (CRITICAL) ${desc.slice(0, 150)}`, `https://nvd.nist.gov/vuln/detail/${c.id}`, c.published + 'Z', desc, '');
    });
  }
  return parseRss(await get(feed.url), feed);
}

// ───────────────────────────── CVE enrichment
async function cveRecord(cve) {
  const d = await get(`https://cveawg.mitre.org/api/cve/${cve}`, { json: true, timeout: 7000 });
  const cont = d.containers || {}, cna = cont.cna || {};
  const out = { description: ((cna.descriptions || []).find(x => (x.lang || '').startsWith('en')) || {}).value || '' };
  const aff = (cna.affected || []).filter(a => a.vendor || a.product);
  out.vendor = [...new Set(aff.map(a => a.vendor).filter(v => v && v !== 'n/a'))].join(', ').slice(0, 120);
  out.product = [...new Set(aff.map(a => a.product).filter(v => v && v !== 'n/a'))].join(', ').slice(0, 200);
  const metrics = [...(cna.metrics || []), ...(cont.adp || []).flatMap(a => a.metrics || [])];
  const cwes = [...(cna.problemTypes || []), ...(cont.adp || []).flatMap(a => a.problemTypes || [])].flatMap(p => p.descriptions || []).map(x => x.cweId).filter(Boolean);
  out.cwe = [...new Set(cwes)].join(',');
  for (const m of metrics) {
    for (const k of ['cvssV4_0', 'cvssV3_1', 'cvssV3_0']) if (m[k] && out.cvss == null) { out.cvss = m[k].baseScore; out.vector = m[k].vectorString; }
    const o = m.other || {};
    if (o.type === 'ssvc') for (const opt of (o.content || {}).options || []) if (opt.Exploitation) out.exploitation = opt.Exploitation;
  }
  return out;
}
async function epss(cves) {
  const out = {};
  for (let i = 0; i < cves.length; i += 100) {
    try {
      const d = await get(`https://api.first.org/data/v1/epss?cve=${cves.slice(i, i + 100).join(',')}`, { json: true, timeout: 8000 });
      for (const r of d.data || []) out[r.cve] = { epss: +r.epss, pct: +r.percentile };
    } catch { /* EPSS optional */ }
  }
  return out;
}
async function pocs(cve) {
  // nomi-sec/PoC-in-GitHub keeps one JSON per CVE (raw.githubusercontent → no API rate limit)
  try {
    const r = await fetch(`https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/${cve.split('-')[1]}/${cve}.json`, { signal: AbortSignal.timeout(6000) });
    if (!r.ok) return [];
    return (await r.json()).sort((a, b) => (b.stargazers_count || 0) - (a.stargazers_count || 0)).slice(0, 8).map(p => ({ url: p.html_url, stars: p.stargazers_count || 0 }));
  } catch { return []; }
}

function score(c) {
  const news = c.sources.filter(s => !NON_NEWS.has(s)).length;
  let s = 9 * Math.min(news, 8) + 2 * Math.min(c.mentions, 15);
  if (c.kev) s += 30;
  const ex = (c.exploitation || '').toLowerCase();
  s += ex === 'active' ? 20 : ex === 'poc' ? 8 : 0;
  if (c.pocs && c.pocs.length) s += 10;
  s += 3 * (c.cvss || 0) + 30 * (c.epss || 0);
  s += Math.max(0, 15 - (Date.now() - c.firstSeen) / 3600e3 / 4);
  c.score = Math.round(s * 10) / 10;
  const cv = c.cvss || 0;
  c.priority = c.kev || ex === 'active' || (cv >= 9 && news >= 2) || c.score >= 85 ? 'P1'
    : cv >= 7 || news >= 2 || c.score >= 50 || (c.pocs && c.pocs.length) ? 'P2' : 'P3';
  return c;
}

// ───────────────────────────── attack-surface families → behaviour sections
const RX = {
  edge: /fortinet|fortios|fortigate|fortiweb|fortimanager|fortiproxy|forticlient ems|ivanti|pulse|connect secure|citrix|netscaler|palo alto|pan-os|globalprotect|cisco asa|firepower|ios xe|sonicwall|sonicos|check point|f5|big-ip|juniper|junos|zyxel|watchguard|sophos firewall|barracuda|sma100/i,
  web: /\biis\b|internet information services|asp\.net|\.net framework|sharepoint|exchange server|tomcat|apache|confluence|jira|jenkins|gitlab|teamcity|wordpress|drupal|php|struts|spring|weblogic|websphere|nginx|coldfusion|moveit|goanywhere|crushftp|cleo|sitecore|magento|veeam|vcenter|zimbra|roundcube|papercut|screenconnect|connectwise|solarwinds|manageengine|sap netweaver|telerik|next\.js|laravel|commvault|gladinet|centrestack/i,
  office: /\b(office|word|excel|outlook|powerpoint|onenote|visio|acrobat|reader|winrar|7-zip)\b/i,
  browser: /\b(chrome|chromium|v8|firefox|safari|webkit|edge)\b/i,
  eop: /elevation of privilege|privilege escalation|local privilege|cwe-269|\bclfs\b|common log file|win32k|kernel streaming|afd\.sys|ancillary function|desktop window manager/i,
};
const WEB_CWES = /CWE-(78|77|94|95|502|434|22|917|918|1336|89|306|288|287)\b/;
function families(c, extraText = '') {
  const t = `${c.vendor || ''} ${c.product || ''} ${c.description || ''} ${extraText}`;
  const f = new Set();
  if (RX.edge.test(t)) f.add('edge');
  if (RX.office.test(t) && /microsoft|adobe|rarlab|winrar|7-zip/i.test(t)) f.add('office');
  if (RX.browser.test(t) && /google|mozilla|apple|microsoft edge|chrom|webkit/i.test(t)) f.add('browser');
  if (/windows|microsoft/i.test(t) && RX.eop.test(`${t} ${c.cwe || ''}`)) f.add('eop');
  if (RX.web.test(t) || (WEB_CWES.test(c.cwe || '') && f.size === 0)) f.add('web');
  return [...f];
}

// ───────────────────────────── KQL builders (one combined query, Section column)
const kq = s => JSON.stringify(String(s));
const kl = a => `dynamic([${a.map(kq).join(', ')}])`;
const HEAD = `// Columns: Section, Severity, Entity, IP, Events, FirstSeen, LastSeen, Detail. Hunting: lookback 7d. Analytics rule: set lookback = 1h, run every 1h.
// union isfuzzy=true → tables a workspace doesn't have are skipped, so the same query runs in every client workspace.`;
const TAIL = `| extend Detail = tostring(Detail), SevRank = case(Severity == "High", 1, Severity == "Medium", 2, 3)
| project Section, Severity, Entity, IP, Events, FirstSeen, LastSeen, Detail, SevRank
| sort by SevRank asc, Events desc
| project-away SevRank`;

const SEC = {
  web: `(DeviceProcessEvents | where TimeGenerated > ago(lookback)
 | where InitiatingProcessFileName in~ ("w3wp.exe", "httpd.exe", "tomcat9.exe", "java.exe", "php-cgi.exe", "node.exe", "UMWorkerService.exe", "nginx.exe")
 | where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "net.exe", "net1.exe", "nltest.exe", "certutil.exe", "bitsadmin.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe", "csc.exe", "curl.exe", "systeminfo.exe", "tasklist.exe", "ipconfig.exe")
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(ProcessCommandLine, 10) by Entity = DeviceName, Parent = InitiatingProcessFileName
 | extend Section = strcat("Web server spawning shell (", Parent, ")"), Severity = "High", IP = ""),
(DeviceFileEvents | where TimeGenerated > ago(lookback)
 | where ActionType in ("FileCreated", "FileModified", "FileRenamed") and InitiatingProcessFileName in~ ("w3wp.exe", "java.exe", "php-cgi.exe", "node.exe", "UMWorkerService.exe", "tomcat9.exe")
 | where FileName matches regex @"(?i)\\.(aspx|ashx|asmx|asp|cshtml|jsp|jspx|php|config)$"
 | where FolderPath has_any (@"\\inetpub\\", @"\\wwwroot\\", @"\\webapps\\", @"\\FrontEnd\\HttpProxy\\", @"\\TEMPLATE\\LAYOUTS\\")
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(FolderPath), 10) by Entity = DeviceName
 | extend Section = "Web shell / config written by web server", Severity = "High", IP = "")`,
  edge: `(CommonSecurityLog | where TimeGenerated > ago(lookback)
 | where DeviceVendor has "Fortinet"
 | where Activity has_any ("admin login", "Admin login", "login successful", "Configuration changed", "config change", "Add a new user", "Object attribute configured", "CLI command")
 | where isnotempty(SourceIP) and not(ipv4_is_private(SourceIP))
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(Activity, " | ", DeviceAction), 10) by Entity = DeviceName, IP = SourceIP
 | extend Section = "FortiGate admin access / config change from public IP", Severity = "High")`,
  office: `(DeviceProcessEvents | where TimeGenerated > ago(lookback)
 | where InitiatingProcessFileName in~ ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "AcroRd32.exe", "Acrobat.exe", "WinRAR.exe", "7zFM.exe")
 | where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "mshta.exe", "wscript.exe", "cscript.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "msiexec.exe", "curl.exe", "hh.exe")
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(ProcessCommandLine, 10) by Entity = DeviceName, Parent = InitiatingProcessFileName
 | extend Section = strcat("Document app spawning LOLBin (", Parent, ")"), Severity = "High", IP = "")`,
  browser: `(DeviceProcessEvents | where TimeGenerated > ago(lookback)
 | where InitiatingProcessFileName in~ ("chrome.exe", "msedge.exe", "firefox.exe", "brave.exe")
 | where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "mshta.exe", "wscript.exe", "cscript.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "whoami.exe")
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(ProcessCommandLine, 10) by Entity = DeviceName, Parent = InitiatingProcessFileName
 | extend Section = strcat("Browser spawning shell (", Parent, ")"), Severity = "High", IP = "")`,
  eop: `(DeviceProcessEvents | where TimeGenerated > ago(lookback)
 | where ProcessIntegrityLevel =~ "System" and InitiatingProcessIntegrityLevel in~ ("Medium", "Low", "Untrusted")
 | where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "rundll32.exe", "whoami.exe", "net.exe", "reg.exe")
 | where InitiatingProcessFileName !in~ ("services.exe", "svchost.exe", "msiexec.exe", "TrustedInstaller.exe", "consent.exe", "wininit.exe")
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(InitiatingProcessFileName, " -> ", ProcessCommandLine), 10) by Entity = DeviceName
 | extend Section = "Medium-integrity process spawned SYSTEM shell (EoP)", Severity = "High", IP = "")`,
};

function cveKql(c, fams) {
  const prod = `${c.vendor || ''} ${c.product || ''}`.trim();
  const legs = [
    `(CommonSecurityLog | where TimeGenerated > ago(lookback)
 | where AdditionalExtensions has cve or Activity has cve or Message has cve
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(Activity, " | ", DeviceAction, " -> ", DestinationIP, ":", DestinationPort), 10) by Entity = DeviceName, IP = SourceIP
 | extend Section = "Firewall / IPS log naming the CVE (CommonSecurityLog)", Severity = iff(tostring(Detail) has_any ("accept", "pass", "allow"), "High", "Medium"))`,
    `(SecurityAlert | where TimeGenerated > ago(lookback)
 | where AlertName has cve or Description has cve or ExtendedProperties has cve or Entities has cve
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(ProductName, ": ", AlertName), 10) by Entity = CompromisedEntity
 | extend Section = "Security alert naming the CVE", Severity = "High", IP = "")`,
    `(Syslog | where TimeGenerated > ago(lookback)
 | where SyslogMessage has cve
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(substring(SyslogMessage, 0, 200), 10) by Entity = Computer, IP = HostIP
 | extend Section = "Syslog (IDS / appliance) naming the CVE", Severity = "High")`,
    `(CloudflareV2_CL | where TimeGenerated > ago(lookback)
 | extend Rule = strcat(tostring(column_ifexists("SecurityRuleDescription", "")), " ", tostring(column_ifexists("WAFRuleMessage", "")))
 | where Rule has cve
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(ClientRequestMethod, " ", ClientRequestHost, ClientRequestPath, " ", WAFAction, " ", EdgeResponseStatus), 10) by Entity = ClientRequestHost, IP = ClientIP
 | extend Section = "Cloudflare WAF rule for the CVE", Severity = iff(tostring(Detail) has_any (" 200", " 30"), "High", "Medium"))`,
    `(AzureDiagnostics | where TimeGenerated > ago(lookback)
 | where Category in ("ApplicationGatewayFirewallLog", "FrontDoorWebApplicationFirewallLog")
 | extend Msg = strcat(tostring(column_ifexists("Message", "")), " ", tostring(column_ifexists("details_message_s", "")))
 | where Msg has cve
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(substring(Msg, 0, 200), 10) by Entity = Resource, IP = tostring(column_ifexists("clientIp_s", ""))
 | extend Section = "Azure WAF rule for the CVE", Severity = "Medium")`,
    `(DeviceTvmSoftwareVulnerabilities | where CveId == cve
 | summarize Events = count(), Detail = make_set(strcat(SoftwareVendor, " ", SoftwareName, " ", SoftwareVersion), 10) by Entity = DeviceName
 | extend Section = "Vulnerable device (Defender TVM – runs in Defender portal)", Severity = "Medium", IP = "")`,
    `(DeviceEvents | where TimeGenerated > ago(lookback)
 | where AdditionalFields has cve
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(ActionType, 10) by Entity = DeviceName, IP = RemoteIP
 | extend Section = "Defender event referencing the CVE", Severity = "High")`,
  ];
  for (const f of fams) if (SEC[f]) legs.push(SEC[f]);
  return `// ${c.cve} – ${prod || 'see description'} | CVSS ${c.cvss ?? 'n/a'} | KEV ${c.kev ? 'YES' : 'no'} | EPSS ${c.epss != null ? (c.epss * 100).toFixed(1) + '%' : 'n/a'}
// Sections: CVE named in FortiGate/Defender logs, vulnerable devices${fams.length ? ', behaviour: ' + fams.join(', ') : ''}
${HEAD}
let lookback = 7d;      // analytics rule: 1h
let cve = ${kq(c.cve)};
union isfuzzy=true
${legs.join(',\n')}
${TAIL}`;
}

function iocKql(iocs, label) {
  const ips = iocs.ips || [], doms = [...new Set([...(iocs.domains || []), ...(iocs.urls || []).map(u => { try { return new URL(u).hostname.toLowerCase(); } catch { return ''; } }).filter(Boolean)])];
  const hashes = [...(iocs.sha256 || []), ...(iocs.sha1 || []), ...(iocs.md5 || [])];
  if (!ips.length && !doms.length && !hashes.length) return '';
  const legs = [];
  if (ips.length) legs.push(
    `(CommonSecurityLog | where TimeGenerated > ago(lookback) | where SourceIP in (iocIPs) or DestinationIP in (iocIPs)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(SourceIP, " -> ", DestinationIP, ":", DestinationPort, " ", DeviceAction), 10) by Entity = DeviceName, IP = iff(DestinationIP in (iocIPs), DestinationIP, SourceIP)
 | extend Section = "Firewall traffic with IOC IP (CommonSecurityLog)", Severity = iff(tostring(Detail) has_any ("accept", "close", "pass", "allow", "timeout"), "High", "Medium"))`,
    `(SecurityEvent | where TimeGenerated > ago(lookback) | where EventID in (4624, 4625, 4648, 4771, 4776) and IpAddress in (iocIPs)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(EventID, " ", Account, " type ", LogonType), 10) by Entity = Computer, IP = IpAddress
 | extend Section = "Windows logon from IOC IP", Severity = iff(tostring(Detail) has "4624", "High", "Medium"))`,
    `(AADNonInteractiveUserSignInLogs | where TimeGenerated > ago(lookback) | where IPAddress in (iocIPs)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(AppDisplayName, " | result ", ResultType), 10) by Entity = UserPrincipalName, IP = IPAddress
 | extend Section = "Entra non-interactive sign-in from IOC IP", Severity = iff(tostring(Detail) has "result 0", "High", "Medium"))`,
    `(OfficeActivity | where TimeGenerated > ago(lookback)
 | extend CIP = tostring(split(trim_start(@"\\[", ClientIP), "]")[0]) | extend CIP = iff(CIP matches regex @"^\\d+\\.\\d+\\.\\d+\\.\\d+:\\d+$", tostring(split(CIP, ":")[0]), CIP)
 | where CIP in (iocIPs)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(OfficeWorkload, " | ", Operation), 10) by Entity = UserId, IP = CIP
 | extend Section = "Microsoft 365 activity from IOC IP", Severity = "High")`,
    `(AzureActivity | where TimeGenerated > ago(lookback) | where CallerIpAddress in (iocIPs)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(OperationNameValue, 10) by Entity = Caller, IP = CallerIpAddress
 | extend Section = "Azure control-plane action from IOC IP", Severity = "High")`,
    `(CloudflareV2_CL | where TimeGenerated > ago(lookback) | where ClientIP in (iocIPs)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(ClientRequestMethod, " ", ClientRequestHost, ClientRequestPath, " ", EdgeResponseStatus, " ", WAFAction), 10) by Entity = ClientRequestHost, IP = ClientIP
 | extend Section = "Cloudflare request from IOC IP", Severity = iff(tostring(Detail) has_any (" 200 ", " 302 "), "High", "Medium"))`,
    `(EmailEvents | where TimeGenerated > ago(lookback) | where SenderIPv4 in (iocIPs)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(SenderFromAddress, " -> ", RecipientEmailAddress, " | ", Subject, " | ", DeliveryAction), 10) by Entity = SenderFromDomain, IP = SenderIPv4
 | extend Section = "Email sent from IOC IP", Severity = iff(tostring(Detail) has "Delivered", "High", "Medium"))`,
    `(Syslog | where TimeGenerated > ago(lookback) | where SyslogMessage has_any (iocIPs)
 | extend IP = extract(@"(\\d{1,3}(?:\\.\\d{1,3}){3})", 1, SyslogMessage)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(substring(SyslogMessage, 0, 200), 10) by Entity = Computer, IP
 | extend Section = "Syslog line containing IOC IP", Severity = "Medium")`,
    `(DeviceNetworkEvents | where TimeGenerated > ago(lookback) | where RemoteIP in (iocIPs)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(InitiatingProcessFileName, " ", ActionType, " :", RemotePort), 10) by Entity = DeviceName, IP = RemoteIP
 | extend Section = "Endpoint connection to IOC IP", Severity = "High")`,
    `(W3CIISLog | where TimeGenerated > ago(lookback) | where cIP in (iocIPs)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(csMethod, " ", csUriStem, " ", scStatus), 10) by Entity = Computer, IP = cIP
 | extend Section = "IIS request from IOC IP", Severity = iff(tostring(Detail) has_any (" 200", " 302"), "High", "Medium"))`,
    `(SigninLogs | where TimeGenerated > ago(lookback) | where IPAddress in (iocIPs)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(AppDisplayName, " | result ", ResultType), 10) by Entity = UserPrincipalName, IP = IPAddress
 | extend Section = "Entra sign-in from IOC IP", Severity = iff(tostring(Detail) has "result 0", "High", "Medium"))`,
    `(CloudAppEvents | where TimeGenerated > ago(lookback) | where IPAddress in (iocIPs)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(Application, " | ", ActionType), 10) by Entity = AccountDisplayName, IP = IPAddress
 | extend Section = "Cloud app activity from IOC IP", Severity = "High")`);
  if (doms.length) legs.push(
    `(DeviceNetworkEvents | where TimeGenerated > ago(lookback) | where isnotempty(RemoteUrl) and RemoteUrl has_any (iocDomains)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(InitiatingProcessFileName, " -> ", RemoteUrl), 10) by Entity = DeviceName, IP = RemoteIP
 | extend Section = "Endpoint contacted IOC domain", Severity = "High")`,
    `(DeviceEvents | where TimeGenerated > ago(lookback) | where ActionType == "DnsQueryResponse" and AdditionalFields has_any (iocDomains)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(tostring(parse_json(AdditionalFields).DnsQueryString), 10) by Entity = DeviceName
 | extend Section = "DNS lookup of IOC domain", Severity = "High", IP = "")`,
    `(CommonSecurityLog | where TimeGenerated > ago(lookback) | where isnotempty(RequestURL) and RequestURL has_any (iocDomains)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(RequestURL, " ", DeviceAction), 10) by Entity = DeviceName, IP = SourceIP
 | extend Section = "Web filter hit on IOC domain (CommonSecurityLog)", Severity = "High")`,
    `(DnsEvents | where TimeGenerated > ago(lookback) | where Name has_any (iocDomains)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(Name, " -> ", IPAddresses), 10) by Entity = Computer, IP = ClientIP
 | extend Section = "DNS server log: lookup of IOC domain", Severity = "High")`,
    `(EmailEvents | where TimeGenerated > ago(lookback) | where SenderFromDomain in~ (iocDomains) or SenderMailFromDomain in~ (iocDomains)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(SenderFromAddress, " -> ", RecipientEmailAddress, " | ", Subject, " | ", DeliveryAction), 10) by Entity = SenderFromDomain, IP = SenderIPv4
 | extend Section = "Email from IOC domain", Severity = iff(tostring(Detail) has "Delivered", "High", "Medium"))`,
    `(EmailUrlInfo | where TimeGenerated > ago(lookback) | where UrlDomain in~ (iocDomains)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(Url, 10) by Entity = UrlDomain
 | extend Section = "Email containing IOC URL", Severity = "High", IP = "")`,
    `(CloudflareV2_CL | where TimeGenerated > ago(lookback) | where ClientRequestReferer has_any (iocDomains)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(ClientRequestReferer, " -> ", ClientRequestHost, ClientRequestPath), 10) by Entity = ClientRequestHost, IP = ClientIP
 | extend Section = "Cloudflare request referred by IOC domain", Severity = "Medium")`);
  if (hashes.length) legs.push(
    `(DeviceFileEvents | where TimeGenerated > ago(lookback) | where SHA256 in~ (iocHashes) or SHA1 in~ (iocHashes) or MD5 in~ (iocHashes)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(FolderPath, " (", ActionType, ")"), 10) by Entity = DeviceName
 | extend Section = "IOC file hash on disk", Severity = "High", IP = "")`,
    `(DeviceProcessEvents | where TimeGenerated > ago(lookback) | where SHA256 in~ (iocHashes) or SHA1 in~ (iocHashes) or MD5 in~ (iocHashes)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(ProcessCommandLine, 10) by Entity = DeviceName
 | extend Section = "IOC hash executed", Severity = "High", IP = "")`);
  legs.push(`(ThreatIntelIndicators | where TimeGenerated > ago(30d)
 | summarize arg_max(TimeGenerated, *) by Id
 | where IsActive == true and Revoked == false and IsDeleted == false
 | extend V = tolower(trim(" ", ObservableValue))
 | where V in (iocAll)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(ObservableKey, " conf ", Confidence, " ", tostring(Data.name)), 5) by Entity = V
 | extend Section = "Already in your TI table (context only)", Severity = "Informational", IP = "")`);
  return `// IOC hunt – ${label}
// ${ips.length} IPs, ${doms.length} domains, ${hashes.length} hashes
${HEAD}
let lookback = 7d;      // analytics rule: 1h
let iocIPs = ${kl(ips)};
let iocDomains = ${kl(doms)};
let iocHashes = ${kl(hashes)};
let iocAll = array_concat(iocIPs, iocDomains, iocHashes);
union isfuzzy=true
${legs.join(',\n')}
${TAIL}`;
}

/** One query to hunt everything currently trending: every IOC in the feed + every P1/P2 CVE named in FortiGate/Defender logs. */
function huntAllKql(items, cves) {
  const all = { ips: new Set(), domains: new Set(), urls: new Set(), sha256: new Set(), sha1: new Set(), md5: new Set() };
  for (const it of items) for (const [k, v] of Object.entries(it.iocs || {})) v.forEach(x => all[k].add(x));
  const iocs = Object.fromEntries(Object.entries(all).map(([k, v]) => [k, [...v].slice(0, 1500)]));
  const hot = cves.filter(c => c.priority !== 'P3').map(c => c.cve).slice(0, 200);
  const iocPart = iocKql(iocs, `all IOCs published in the feed (${items.filter(i => iocCount(i.iocs)).length} reports)`);
  const cvePart = `(CommonSecurityLog | where TimeGenerated > ago(lookback)
 | where AdditionalExtensions has_any (hotCves) or Activity has_any (hotCves)
 | extend CVE = extract(@"(CVE-\\d{4}-\\d{4,7})", 1, strcat(Activity, " ", AdditionalExtensions))
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(CVE, " ", Activity, " | ", DeviceAction), 10) by Entity = DeviceName, IP = SourceIP
 | extend Section = "Firewall / IPS hit on a trending CVE", Severity = "High"),
(SecurityAlert | where TimeGenerated > ago(lookback)
 | where AlertName has_any (hotCves) or Description has_any (hotCves) or ExtendedProperties has_any (hotCves)
 | extend CVE = extract(@"(CVE-\\d{4}-\\d{4,7})", 1, strcat(AlertName, " ", Description, " ", ExtendedProperties))
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(CVE, " ", ProductName, ": ", AlertName), 10) by Entity = CompromisedEntity
 | extend Section = "Security alert on a trending CVE", Severity = "High", IP = ""),
(Syslog | where TimeGenerated > ago(lookback) | where SyslogMessage has_any (hotCves)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(substring(SyslogMessage, 0, 200), 10) by Entity = Computer, IP = HostIP
 | extend Section = "Syslog (IDS) on a trending CVE", Severity = "High"),
(DeviceTvmSoftwareVulnerabilities | where CveId in (hotCves)
 | summarize Events = dcount(DeviceId), Detail = make_set(CveId, 20) by Entity = DeviceName
 | extend Section = "Device exposed to trending CVEs (Defender TVM)", Severity = "Medium", IP = "")`;
  if (!iocPart) return `${HEAD}\nlet lookback = 7d;      // analytics rule: 1h\nlet hotCves = ${kl(hot)};\nunion isfuzzy=true\n${cvePart}\n${TAIL}`;
  return iocPart
    .replace('// IOC hunt –', '// HUNT EVERYTHING TRENDING –')
    .replace('let iocAll', `let hotCves = ${kl(hot)};\nlet iocAll`)
    .replace('union isfuzzy=true\n', `union isfuzzy=true\n${cvePart},\n`);
}

async function pool(arr, n, fn) {
  let i = 0;
  await Promise.all(Array.from({ length: Math.min(n, arr.length) }, async () => { while (i < arr.length) await fn(arr[i++]); }));
}

// ───────────────────────────── build snapshot
async function build({ maxItemsPerFeed = 40, enrichTop = 45 } = {}) {
  const t0 = Date.now();
  const ctx = { kev: new Map() };
  const status = [];
  const kevFeed = FEEDS.find(f => f.kind === 'kev');
  const results = await Promise.all(FEEDS.map(async f => {
    const s = Date.now();
    try {
      const items = await fetchFeed(f, ctx);
      status.push({ name: f.name, ok: true, ms: Date.now() - s, count: items.length });
      return items.sort((a, b) => b.published - a.published).slice(0, f === kevFeed ? 60 : maxItemsPerFeed);
    } catch (e) {
      status.push({ name: f.name, ok: false, ms: Date.now() - s, error: String(e.message || e).slice(0, 120) });
      return [];
    }
  }));
  const cutoff = Date.now() - 7 * 864e5;
  const items = results.flat().filter(i => i.published >= cutoff).sort((a, b) => b.published - a.published);
  const byCve = new Map();
  for (const it of items) {
    const host = (() => { try { return new URL(it.link).hostname; } catch { return ''; } })();
    const text = `${it.title}\n${it.summary}\n${it.body}`;
    it.cves = extractCves(text);
    it.iocs = it.type === 'research' || it.type === 'news' ? extractIocs(text, host) : {};
    for (const cve of it.cves) {
      const c = byCve.get(cve) || { cve, sources: [], items: [], mentions: 0, firstSeen: it.published };
      if (!c.sources.includes(it.source)) c.sources.push(it.source);
      c.items.push(it.id); c.mentions++; c.firstSeen = Math.min(c.firstSeen, it.published);
      byCve.set(cve, c);
    }
  }
  const cves = [...byCve.values()];
  for (const c of cves) {
    const k = ctx.kev.get(c.cve);
    if (k) Object.assign(c, { kev: true, kevDate: k.dateAdded, ransomware: k.knownRansomwareCampaignUse, kevAction: k.requiredAction, vendor: k.vendorProject, product: k.product, description: k.shortDescription });
  }
  cves.forEach(score);
  cves.sort((a, b) => b.score - a.score);
  // enrich the hottest
  const top = cves.slice(0, enrichTop);
  const [ep] = await Promise.all([
    epss(cves.map(c => c.cve)),
    pool(top, 8, async c => {
      const [rec, p] = await Promise.all([cveRecord(c.cve).catch(() => null), pocs(c.cve)]);
      if (rec) for (const [k, v] of Object.entries(rec)) if (v !== '' && v != null && (c[k] == null || c[k] === '')) c[k] = v;
      if (rec && rec.cvss != null) c.cvss = rec.cvss;
      if (rec && rec.exploitation) c.exploitation = rec.exploitation;
      c.pocs = p;
    }),
  ]);
  for (const c of cves) if (ep[c.cve]) { c.epss = ep[c.cve].epss; c.epssPct = ep[c.cve].pct; }
  cves.forEach(score);
  cves.sort((a, b) => b.score - a.score);
  const itemById = new Map(items.map(i => [i.id, i]));
  for (const c of cves) {
    const titles = c.items.map(id => (itemById.get(id) || {}).title || '').join(' ');
    c.families = families(c, titles);
  }
  cves.slice(0, 60).forEach(c => { c.kql = cveKql(c, c.families); });
  for (const it of items) {
    it.iocCount = iocCount(it.iocs);
    if (it.iocCount) it.kql = iocKql(it.iocs, `${it.source}: ${it.title}`.slice(0, 200) + `\n// ${it.link}`);
    delete it.body; // keep the payload small
  }
  return {
    generated: Date.now(), ms: Date.now() - t0, sources: status.sort((a, b) => a.name.localeCompare(b.name)),
    items, cves: cves.slice(0, 200), huntAll: huntAllKql(items, cves),
  };
}

/** One CVE on demand (for CVEs outside the top 60, or not in the feed at all). */
async function cveDetail(cve, ctxText = '') {
  if (!/^CVE-\d{4}-\d{4,7}$/.test(cve)) throw new Error('Bad CVE id');
  const c = { cve, sources: [], items: [], mentions: 0, firstSeen: Date.now() };
  const [rec, p, ep, kev] = await Promise.all([cveRecord(cve).catch(() => ({})), pocs(cve), epss([cve]),
    get('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', { json: true, timeout: 12000 }).catch(() => ({}))]);
  Object.assign(c, rec, { pocs: p });
  if (ep[cve]) { c.epss = ep[cve].epss; c.epssPct = ep[cve].pct; }
  const k = (kev.vulnerabilities || []).find(v => v.cveID === cve);
  if (k) Object.assign(c, { kev: true, kevDate: k.dateAdded, ransomware: k.knownRansomwareCampaignUse, kevAction: k.requiredAction });
  score(c);
  c.families = families(c, ctxText);
  c.kql = cveKql(c, c.families);
  return c;
}

/** Full article → IOCs + hunt KQL (only for known security publishers). */
async function article(link, title = '') {
  let u; try { u = new URL(link); } catch { throw new Error('Bad URL'); }
  if (u.protocol !== 'https:' || !ARTICLE_HOSTS.some(h => u.hostname === h || u.hostname.endsWith('.' + h))) throw new Error('Source not allowed');
  const text = htmlToText(await get(u.href, { timeout: 10000 }));
  const iocs = extractIocs(text, u.hostname);
  const cves = extractCves(text);
  return { link: u.href, cves, iocs, iocCount: iocCount(iocs), kql: iocKql(iocs, `${title || u.hostname}\n// ${u.href}`), text: text.slice(0, 60000) };
}

module.exports = { build, article, cveDetail, extractIocs, extractCves, iocKql, cveKql, FEEDS, ARTICLE_HOSTS };
