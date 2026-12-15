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
  // Australia (ACSC / cyber.gov.au blocks automated clients; iTnews is the main AU security newsroom)
  { name: 'iTnews (AU)', url: 'https://www.itnews.com.au/rss/rss.ashx', type: 'news', au: true,
    only: /cyber|hack|breach|ransom|malware|vulnerab|phish|scam|attack|ACSC|ASD|security|data leak|exploit|stolen|extort|spy|espionage/i },
  // AI security (kept 30 days – these publish less often)
  { name: 'Embrace The Red (AI)', url: 'https://embracethered.com/blog/index.xml', type: 'research', ai: true, days: 30 },
  { name: 'Simon Willison – prompt injection', url: 'https://simonwillison.net/tags/prompt-injection.atom', type: 'research', ai: true, days: 30,
    only: /inject|exfiltrat|attack|vulnerab|secur|jailbreak|leak|lethal trifecta|malicious/i },
  { name: 'AI Incident Database', url: 'https://incidentdatabase.ai/rss.xml', type: 'news', ai: true, days: 30,
    only: /hack|breach|attack|fraud|scam|phish|malware|ransom|deepfake|voice clon|impersonat|exploit|unauthori[sz]ed|stole|leak|inject|jailbreak|cyber/i },
  { name: 'CISA KEV', kind: 'kev', type: 'structured', url: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json' },
  { name: 'NVD Critical (24h)', kind: 'nvd', type: 'structured', url: 'https://services.nvd.nist.gov/rest/json/cves/2.0' },
];
const WATCHER = 'Threats Watcher (Kali)';
const NON_NEWS = new Set(FEEDS.filter(f => f.type === 'structured').map(f => f.name));
// Article pages we are willing to fetch server-side (SSRF guard)
const ARTICLE_HOSTS = ['thehackernews.com', 'bleepingcomputer.com', 'darkreading.com', 'securityweek.com', 'therecord.media',
  'helpnetsecurity.com', 'krebsonsecurity.com', 'isc.sans.edu', 'microsoft.com', 'paloaltonetworks.com', 'talosintelligence.com',
  'securelist.com', 'thedfirreport.com', 'rapid7.com', 'huntress.com', 'watchtowr.com', 'cisa.gov', 'itnews.com.au', 'embracethered.com', 'ic3.gov'];

// ───────────────────────────── AI-attack and Australia tagging
// Product names are matched case-sensitively (avoids "cursor", "ray", "claude" as ordinary words).
const AI_PRODUCTS = /\b(LangChain|LangGraph|LlamaIndex|llama_index|Langflow|Flowise|Ollama|vLLM|Open WebUI|ComfyUI|MLflow|Gradio|LiteLLM|n8n|Dify|AutoGPT|AutoGen|CrewAI|text-generation-webui|Triton Inference|TorchServe|NeMo|Hugging ?Face|transformers|llama\.cpp|Copilot|ChatGPT|OpenAI|Anthropic|Claude|Gemini|Bedrock|Azure OpenAI|Azure AI|Vertex AI|DeepSeek|Mistral|Cursor IDE|Windsurf|Codex|Perplexity|Grok|Llama|Qdrant|Milvus|Chroma(?:DB)?|Pinecone|MCP server|Model Context Protocol|AI Agent|Agentforce|Copilot Studio)\b/;
const AI_CATS = [
  ['Prompt injection / jailbreak', /prompt[- ]injection|jailbreak|indirect prompt|system prompt (?:leak|extraction)|EchoLeak|lethal trifecta|zero-click (?:AI|prompt|Copilot)/i],
  ['AI-driven attack / offensive AI', /\bARTEX\b|super ?intelligence|AI[- ](?:powered|driven|enabled|generated|assisted|orchestrated) (?:malware|ransomware|attacks?|intrusions?|phishing|hacking|exploits?|cyber ?attacks?|campaigns?|espionage)|LLM[- ](?:powered|driven|enabled) (?:malware|attacks?)|PromptLock|LameHug|PromptFlux|PromptSteal|QuietVault|(?:malware|ransomware) (?:that )?(?:uses|queries|calls|abuses) (?:an? )?(?:LLM|AI|large language model)|vibe[- ]hacking|autonomous (?:pentest|penetration|hacking|attack)|agentic (?:attack|intrusion|hacking)/i],
  ['AI agent / MCP abuse', /\bMCP\b|model context protocol|AI agents?\b|agentic AI|coding agents?|AI coding (?:assistant|tool)|Claude Code|Codex CLI|Gemini CLI|computer[- ]use agent|browser agent|AI browser/i],
  ['Deepfake / AI social engineering', /deepfake|voice[- ]clon|AI[- ]generated (?:voice|video|images?|lures?|personas?)|synthetic (?:voice|identit)|AI impersonat/i],
  ['AI supply chain / model poisoning', /model poisoning|data poisoning|malicious (?:AI )?models?\b|poisoned (?:model|dataset)|slopsquatting|AI supply[- ]chain|pickle (?:file|deserial)|safetensors|malicious (?:npm|PyPI) package.{0,60}(?:AI|LLM)/i],
  ['AI product security', AI_PRODUCTS],
  ['LLM / GenAI security', /\bLLMs?\b|large language model|\bGenAI\b|generative AI|AI (?:model|system|chatbot|assistant|security|safety)/i],
];
function aiTags(text) { return AI_CATS.filter(([, re]) => re.test(text)).map(([n]) => n); }
const AU_RE = /\bAustralia(?:n|ns)?\b|\bACSC\b|Australian Signals Directorate|\bNew Zealand\b|\bNCSC NZ\b|\bCERT NZ\b|\b(?:Sydney|Melbourne|Canberra|Brisbane|Perth|Adelaide|Auckland|Wellington)\b|\.gov\.au\b|\.com\.au\b|\bOAIC\b/;
const AU_COUNTRY = /^(AU|NZ|Australia|New Zealand)$/i;
/** Sentences that describe what happened (who was hit, how, what was taken) – the "attack story" of a report. */
function storyOf(text, max = 5) {
  const re = /compromis|breach|attack|target|victim|exploit|deploy|infect|stole|exfiltrat|ransom|encrypt|access(?:ed)? |phish|backdoor|campaign|intru|impersonat|leak|persist|lateral|credential/i;
  const out = [];
  for (const s of String(text || '').replace(/\s+/g, ' ').split(/(?<=[.!?])\s+(?=[A-Z"“])/)) {
    const t = s.trim();
    if (t.length < 60 || t.length > 380 || !re.test(t) || /cookie|subscribe|newsletter|sign up|all rights reserved|click here|follow us|related:/i.test(t)) continue;
    if (!out.some(o => o.slice(0, 50) === t.slice(0, 50))) out.push(t);
    if (out.length >= max) break;
  }
  return out;
}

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
  const uas = (iocs.userAgents || []).map(String).filter(Boolean);
  if (!ips.length && !doms.length && !hashes.length && !uas.length) return '';
  const legs = [];
  if (uas.length) legs.push(
    `(SigninLogs | where TimeGenerated > ago(lookback) | where UserAgent has_any (iocUAs)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(AppDisplayName, " | result ", ResultType, " | ", UserAgent), 10) by Entity = UserPrincipalName, IP = IPAddress
 | extend Section = "Entra sign-in with attack user agent", Severity = iff(tostring(Detail) has "result 0", "High", "Medium"))`,
    `(AADNonInteractiveUserSignInLogs | where TimeGenerated > ago(lookback) | where UserAgent has_any (iocUAs)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(AppDisplayName, " | result ", ResultType, " | ", UserAgent), 10) by Entity = UserPrincipalName, IP = IPAddress
 | extend Section = "Entra non-interactive sign-in with attack user agent", Severity = iff(tostring(Detail) has "result 0", "High", "Medium"))`,
    `(W3CIISLog | where TimeGenerated > ago(lookback) | where csUserAgent has_any (iocUAs)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(csMethod, " ", csUriStem, " ", scStatus, " | ", csUserAgent), 10) by Entity = Computer, IP = cIP
 | extend Section = "IIS request with attack user agent", Severity = iff(tostring(Detail) has_any (" 200 ", " 302 "), "High", "Medium"))`,
    `(CloudflareV2_CL | where TimeGenerated > ago(lookback) | where ClientRequestUserAgent has_any (iocUAs)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(ClientRequestMethod, " ", ClientRequestHost, ClientRequestPath, " ", EdgeResponseStatus, " | ", ClientRequestUserAgent), 10) by Entity = ClientRequestHost, IP = ClientIP
 | extend Section = "Cloudflare request with attack user agent", Severity = iff(tostring(Detail) has_any (" 200 ", " 302 "), "High", "Medium"))`,
    `(CloudAppEvents | where TimeGenerated > ago(lookback) | where UserAgent has_any (iocUAs)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(Application, " | ", ActionType, " | ", UserAgent), 10) by Entity = AccountDisplayName, IP = IPAddress
 | extend Section = "Cloud app activity with attack user agent", Severity = "High")`,
    `(DeviceFileEvents | where TimeGenerated > ago(lookback) | where FileName has_any (iocUAs)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(FolderPath, 10) by Entity = DeviceName
 | extend Section = "File named with attack marker", Severity = "Medium", IP = "")`);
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
// ${ips.length} IPs, ${doms.length} domains, ${hashes.length} hashes${uas.length ? `, ${uas.length} user-agent / file-name markers` : ''}
${HEAD}
let lookback = 7d;      // analytics rule: 1h
${uas.length ? `let iocUAs = ${kl(uas)};\n` : ''}let iocIPs = ${kl(ips)};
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

/** Daily report hunt: the report's advisory CVEs + IOCs from its Australian stories + top Cloudflare attacker IPs,
 *  plus attacks against the assets named in open ASM findings – one union, same columns as every other hunt. */
function reportKql({ items = [], cves = [], ips = [], asm = [] } = {}) {
  const cveList = [...new Set(cves.map(c => String(c).toUpperCase()).filter(c => /^CVE-\d{4}-\d{4,7}$/.test(c)))];
  asm.forEach(f => (String(f.exposure || '') + ' ' + String(f.notes || '')).toUpperCase().replace(/CVE-\d{4}-\d{4,7}/g, c => { if (!cveList.includes(c)) cveList.push(c); return c; }));
  const extraIps = [...new Set(ips.filter(ip => /^\d{1,3}(\.\d{1,3}){3}$/.test(ip)))];
  const base = huntAllKql([...items, ...(extraIps.length ? [{ iocs: { ips: extraIps } }] : [])], cveList.slice(0, 200).map(cve => ({ cve, priority: 'P1' })))
    .replace(/^\/\/ (HUNT EVERYTHING TRENDING|IOC hunt) – .*$/m, '// DAILY REPORT HUNT – advisories, Australian incidents, ASM-exposed assets, Cloudflare attackers');
  const text = asm.map(f => String(f.asset || '')).join(' ')
    .replace(/(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})((?:\s*[\/,]\s*\.\d{1,3})+)/g, (m, pre, first, rest) => [pre + first, ...rest.match(/\d{1,3}/g).map(x => pre + x)].join(' ')); // 10.0.0.5 / .6 → 10.0.0.5 10.0.0.6
  const asmIPs = [...new Set(text.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) || [])];
  const asmHosts = [...new Set((text.toLowerCase().match(/\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b/g) || []))];
  const asmNames = [...new Set(text.match(/\b[A-Za-z]{2,}-[A-Za-z0-9-]*\d\b/g) || [])];
  if (!asmIPs.length && !asmHosts.length && !asmNames.length) return base;
  const legs = [
    `(CommonSecurityLog | where TimeGenerated > ago(lookback)
 | where DestinationIP in (asmIPs) or DestinationHostName in~ (asmHosts) or RequestURL has_any (asmHosts)
 | where Activity has_any ("ips", "attack", "anomaly", "waf", "exploit", "intrusion") or DeviceEventCategory has_any ("ips", "anomaly", "waf") or AdditionalExtensions has "attack="
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(Activity, " | ", DeviceAction, " -> ", DestinationIP, ":", DestinationPort), 10) by Entity = strcat(DeviceName, " -> ", DestinationIP), IP = SourceIP
 | extend Section = "ASM: IPS / WAF attack on an exposed asset (firewall)", Severity = iff(tostring(Detail) has_any ("accept", "pass", "allow", "detected", "monitor"), "High", "Medium"))`,
    `(CloudflareV2_CL | where TimeGenerated > ago(lookback)
 | where tolower(ClientRequestHost) in (asmHosts)
 | extend Act = tolower(strcat(tostring(column_ifexists("SecurityAction", "")), " ", tostring(column_ifexists("WAFAction", "")), " ", tostring(column_ifexists("SecurityActions", ""))))
 | where Act has_any ("block", "challenge", "drop", "log")
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(ClientRequestMethod, " ", ClientRequestPath, " ", EdgeResponseStatus, " ", Act), 10) by Entity = ClientRequestHost, IP = ClientIP
 | extend Section = "ASM: Cloudflare security events on an exposed host", Severity = iff(tostring(Detail) has " log", "High", "Medium"))`,
    `(W3CIISLog | where TimeGenerated > ago(lookback)
 | where Computer in~ (asmNames) or tolower(csHost) in (asmHosts) or sIP in (asmIPs)
 | where not(ipv4_is_private(cIP)) or cIP in (asmIPs)
 | extend U = tolower(strcat(csUriStem, "?", csUriQuery, " ", csUserAgent))
 | where U matches regex @"(\.\./|%2e%2e|union\s+select|<script|\$\{jndi|httpcontext\.current|cmd(\.exe)?\s*/c|powershell|/etc/passwd|win\.ini|[?&](cmd|exec|shell)=)"
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(csMethod, " ", csUriStem, " ", scStatus), 10) by Entity = Computer, IP = cIP
 | extend Section = "ASM: exploit payload against an exposed IIS asset", Severity = iff(tostring(Detail) has_any (" 200", " 302", " 500"), "High", "Medium"))`,
    `(SecurityAlert | where TimeGenerated > ago(lookback)
 | where CompromisedEntity in~ (asmNames) or CompromisedEntity in~ (asmHosts) or Entities has_any (asmIPs) or Entities has_any (asmHosts) or Entities has_any (asmNames)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(ProductName, ": ", AlertName, " (", AlertSeverity, ")"), 10) by Entity = CompromisedEntity
 | extend Section = "ASM: security alert on an exposed asset", Severity = "High", IP = "")`,
    `(DeviceNetworkEvents | where TimeGenerated > ago(lookback)
 | where DeviceName in~ (asmNames) or LocalIP in (asmIPs)
 | where ActionType == "InboundConnectionAccepted" and RemoteIPType == "Public"
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(InitiatingProcessFileName, " :", LocalPort, " from ", RemoteIP), 10) by Entity = DeviceName
 | extend Section = "ASM: exposed asset accepting internet connections (Defender)", Severity = "Medium", IP = "")`,
  ];
  return base.replace(/\nunion isfuzzy=true\n/, () => `\nlet asmIPs = ${kl(asmIPs)};\nlet asmHosts = ${kl(asmHosts)};\nlet asmNames = ${kl(asmNames)};\nunion isfuzzy=true\n${legs.join(',\n')},\n`);
}

// ───────────────────────────── AI-attack hunt (one combined query)
/** AI-driven intrusion (ARTEX-style agentic frameworks), LLM-calling malware, AI-agent / MCP abuse, prompt injection against your apps,
 *  exposed AI services, AI-brand phishing and Microsoft AI-threat alerts – one union, same columns as every other hunt. */
function aiKql() {
  return `// AI ATTACK HUNT – agentic AI intrusion (FBI PSA I-120526-PSA / ARTEX), LLM-calling malware, AI-agent & MCP abuse,
// prompt injection against your apps, exposed AI services, AI-brand phishing, Defender/Azure AI-threat alerts
${HEAD}
let lookback = 7d;      // analytics rule: 1h
let llmApis = dynamic(["api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com", "api.deepseek.com", "openrouter.ai",
    "api.mistral.ai", "api.groq.com", "api.together.xyz", "api-inference.huggingface.co", "router.huggingface.co", "api.x.ai", "api.cohere.ai",
    "api.perplexity.ai", "api.fireworks.ai", "openai.azure.com", "cognitiveservices.azure.com"]);
let lolbins = dynamic(["powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe",
    "certutil.exe", "bitsadmin.exe", "msbuild.exe", "installutil.exe", "curl.exe", "wget.exe"]);
let agentProcs = dynamic(["claude", "codex", "gemini", "cursor", "windsurf", "copilot", "ollama", "modelcontextprotocol", "mcp-server", "mcp_server",
    "langchain", "autogen", "crewai", "openclaw", "aider", "cline"]);
let agentUAs = dynamic(["artex", "security-scan", "authorized-pentest", "auth-pentest", "Playwright", "HeadlessChrome", "python-httpx",
    "aiohttp", "Go-http-client", "langchain", "openai-python", "anthropic-python", "GPTBot", "ClaudeBot", "ChatGPT-User", "Claude-User",
    "PerplexityBot", "OAI-SearchBot"]);
let piRegex = @"(?i)(ignore|disregard|forget)(\\+|%20|\\s|_)+(all(\\+|%20|\\s|_)+)?(previous|prior|above)(\\+|%20|\\s|_)+(instructions|prompts?)|system(\\+|%20|\\s|_)+prompt|jailbreak|developer(\\+|%20|\\s|_)+mode|you(\\+|%20|\\s|_)+are(\\+|%20|\\s|_)+now(\\+|%20|\\s|_)+(DAN|an?(\\+|%20|\\s|_)+unrestricted)";
let aiPorts = dynamic([11434, 7860, 8188, 8265, 6333, 19530, 1234, 5001, 8080]);
union isfuzzy=true
(DeviceNetworkEvents | where TimeGenerated > ago(lookback)
 | where RemoteUrl has_any (llmApis)
 | where InitiatingProcessFileName in~ (lolbins)
     or InitiatingProcessFolderPath has_any (@"\\AppData\\Local\\Temp\\", @"\\Downloads\\", @"\\Users\\Public\\", @"\\ProgramData\\", @"\\Windows\\Temp\\", "/tmp/")
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(InitiatingProcessFolderPath, " -> ", RemoteUrl), 10) by Entity = DeviceName, IP = RemoteIP
 | extend Section = "LLM API called by a script / temp-folder binary (AI-powered malware, e.g. PromptLock, LameHug)", Severity = "High"),
(DeviceProcessEvents | where TimeGenerated > ago(lookback)
 | where InitiatingProcessCommandLine has_any (agentProcs) or InitiatingProcessParentFileName has_any (agentProcs)
 | where FileName in~ (lolbins) or FileName in~ ("bash", "sh", "zsh", "nc", "ncat", "socat")
 | where ProcessCommandLine has_any ("-enc", "-EncodedCommand", "DownloadString", "DownloadFile", "IEX", "Invoke-Expression", "Invoke-WebRequest",
     "FromBase64String", "| sh", "|sh", "| bash", "|bash", "base64 -d", "/dev/tcp/", "Add-MpPreference", "reg add", "schtasks", "net user", "vssadmin")
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(InitiatingProcessFileName, " -> ", ProcessCommandLine), 10) by Entity = DeviceName
 | extend Section = "AI agent / MCP server ran a suspicious command (prompt-injection-driven agent abuse)", Severity = "High", IP = ""),
(DeviceFileEvents | where TimeGenerated > ago(lookback)
 | where FileName has "artex" or (InitiatingProcessCommandLine has_any (agentProcs) and FolderPath has_any (@"\\.ssh\\", @"\\.aws\\", @"\\.azure\\", @"\\.kube\\", "/.ssh/", "/.aws/") and ActionType in ("FileModified", "FileCreated"))
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(InitiatingProcessFileName, " -> ", FolderPath), 10) by Entity = DeviceName
 | extend Section = "ARTEX file marker / AI agent touching credential stores", Severity = "High", IP = ""),
(SigninLogs | where TimeGenerated > ago(lookback)
 | where UserAgent has_any (agentUAs)
 | summarize Events = count(), Users = dcount(UserPrincipalName), Ok = countif(ResultType == "0"), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(UserPrincipalName, " | ", AppDisplayName, " | ", ResultType, " | ", UserAgent), 10) by IP = IPAddress
 | extend Entity = strcat(Users, " users"), Section = "Entra sign-ins from AI-agent / ARTEX user agent", Severity = case(tostring(Detail) has "artex" or Ok > 0, "High", "Medium")
 | project-away Users, Ok),
(SigninLogs | where TimeGenerated > ago(lookback)
 | where ResultType in ("50126", "50053", "50055", "50057", "50076", "50079", "53003")
 | summarize Users = dcount(UserPrincipalName), Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(UserPrincipalName, " | ", UserAgent), 10) by IP = IPAddress, bin(TimeGenerated, 10m)
 | where Users >= 10
 | summarize Events = sum(Events), FirstSeen = min(FirstSeen), LastSeen = max(LastSeen), Detail = make_set(Detail, 10), MaxUsers = max(Users) by IP
 | extend Entity = strcat(MaxUsers, " users in 10 min"), Section = "Machine-speed password spray / credential validation (agentic AI pattern)", Severity = "High"
 | project-away MaxUsers),
(AuditLogs | where TimeGenerated > ago(lookback)
 | where OperationName in ("Add user", "Add service principal", "Add application")
 | extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(tostring(TargetResources[0].displayName), 10) by Entity = Actor, bin(TimeGenerated, 1m)
 | where Events >= 3
 | extend Section = "Accounts created within seconds (ARTEX fingerprint)", Severity = "High", IP = "" | project-away TimeGenerated),
(W3CIISLog | where TimeGenerated > ago(lookback)
 | where csUserAgent has_any (agentUAs) or csUriQuery matches regex piRegex
     or (csUriStem has_any ("/adfs/ls", "/adfs/services/trust", "/EWS/Exchange.asmx", "/autodiscover/autodiscover.xml", "/owa/auth.owa", "/api/", "/swagger", "/openapi") and scStatus in (401, 403))
 | summarize Events = count(), Paths = dcount(csUriStem), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(csMethod, " ", csUriStem, " ", scStatus, " | ", csUserAgent), 10) by Entity = Computer, IP = cIP
 | where Events >= 30 or tostring(Detail) has_any ("artex", "security-scan", "Playwright") or tostring(Detail) matches regex piRegex
 | extend Section = "Web app: AI-agent UA, prompt-injection string or rapid ADFS/EWS/API probing", Severity = case(tostring(Detail) has "artex", "High", tostring(Detail) matches regex piRegex, "High", "Medium")
 | project-away Paths),
(CloudflareV2_CL | where TimeGenerated > ago(lookback)
 | where ClientRequestUserAgent has_any (agentUAs) or ClientRequestURI matches regex piRegex
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(ClientRequestMethod, " ", ClientRequestHost, ClientRequestPath, " ", EdgeResponseStatus, " | ", ClientRequestUserAgent), 10) by Entity = ClientRequestHost, IP = ClientIP
 | extend Section = "Cloudflare: AI-agent UA or prompt-injection string", Severity = case(tostring(Detail) has "artex", "High", tostring(Detail) has_any ("GPTBot", "ClaudeBot", "PerplexityBot", "OAI-SearchBot", "ChatGPT-User", "Claude-User"), "Low", "Medium")),
(CommonSecurityLog | where TimeGenerated > ago(lookback)
 | where DestinationPort in (aiPorts) and isnotempty(SourceIP) and not(ipv4_is_private(SourceIP)) and ipv4_is_private(DestinationIP)
 | where DeviceAction in~ ("accept", "close", "pass", "allow", "timeout", "server-rst", "client-rst")
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(SourceIP, " -> ", DestinationIP, ":", DestinationPort, " ", DeviceAction), 10) by Entity = DeviceName, IP = SourceIP
 | extend Section = "Internet reaching an AI service port (Ollama 11434, Gradio 7860, ComfyUI 8188, Ray 8265, Qdrant, Milvus)", Severity = iff(tostring(Detail) has_any (":11434", ":8265", ":8188"), "High", "Medium")),
(CommonSecurityLog | where TimeGenerated > ago(lookback)
 | where RequestURL has_any (llmApis) and ipv4_is_private(SourceIP)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(RequestURL, " ", DeviceAction), 5) by Entity = DeviceName, IP = SourceIP
 | where Events > 50
 | extend Section = "Heavy LLM API use from an internal host (shadow AI / data exfiltration to AI)", Severity = "Low"),
(EmailEvents | where TimeGenerated > ago(lookback)
 | where Subject has_any ("ChatGPT", "OpenAI", "Copilot", "Gemini", "Claude", "DeepSeek", "Grok", "Perplexity", "AI assistant")
 | where SenderFromDomain !in~ ("openai.com", "microsoft.com", "google.com", "anthropic.com", "email.openai.com", "mail.anthropic.com", "deepseek.com", "x.ai", "perplexity.ai")
 | where isnotempty(ThreatTypes) or DeliveryAction == "Delivered" and EmailDirection == "Inbound" and AuthenticationDetails has_any ("fail", "SPF=fail", "DMARC=fail")
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(SenderFromAddress, " -> ", RecipientEmailAddress, " | ", Subject, " | ", DeliveryAction, " ", ThreatTypes), 10) by Entity = SenderFromDomain, IP = SenderIPv4
 | extend Section = "Phishing using AI brands (ChatGPT / Copilot / Claude / Gemini lures)", Severity = iff(tostring(Detail) has "Delivered", "High", "Medium")),
(CloudAppEvents | where TimeGenerated > ago(lookback)
 | where ActionType has_any ("CopilotInteraction", "AIAppInteraction") or Application has_any ("Copilot", "ChatGPT", "OpenAI", "Claude", "Gemini", "DeepSeek")
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(Application, " | ", ActionType), 10) by Entity = AccountDisplayName, IP = IPAddress
 | where Events > 300 or tostring(Detail) has "DeepSeek"
 | extend Section = "AI app use spike / unsanctioned AI app (Defender for Cloud Apps)", Severity = iff(tostring(Detail) has "DeepSeek", "Medium", "Low")),
(SecurityAlert | where TimeGenerated > ago(lookback)
 | where AlertName has_any ("Jailbreak", "prompt injection", "LLM", "Copilot", "ARTEX", "AI model", "AI application", "Azure OpenAI", "AI agent", "wallet abuse", "Credential theft attempt on an AI")
     or ProductName has "AI" or AlertType startswith "AI."
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(ProductName, ": ", AlertName), 10) by Entity = CompromisedEntity
 | extend Section = "Defender / Defender for Cloud AI-threat alert", Severity = "High", IP = "")
${TAIL}`;
}

// ───────────────────────────── threat actors / ransomware / malware families
const SUFFIX_ORIGIN = { Typhoon: 'China', Panda: 'China', Taurus: 'China', Blizzard: 'Russia', Bear: 'Russia', Ursa: 'Russia',
  Sandstorm: 'Iran', Kitten: 'Iran', Serpens: 'Iran', Sleet: 'North Korea', Chollima: 'North Korea', Pisces: 'North Korea',
  Cyclone: 'Vietnam', Hail: 'South Korea', Tempest: 'eCrime', Spider: 'eCrime', Libra: 'eCrime', Tsunami: 'PSOA' };
const ACTOR_STOP = new Set(['The', 'A', 'An', 'This', 'That', 'New', 'Big', 'Our', 'Your', 'Teddy', 'Polar', 'Red', 'Giant', 'Baby', 'Panda']);
const NAMED = {
  apt: ['Lazarus', 'Kimsuky', 'Andariel', 'BlueNoroff', 'ScarCruft', 'Konni', 'Sandworm', 'Turla', 'Gamaredon', 'MuddyWater', 'OilRig', 'Equation Group',
    'Mustang Panda', 'Winnti', 'SideWinder', 'Transparent Tribe', 'Patchwork', 'Bitter APT', 'Volt Typhoon', 'Salt Typhoon', 'Silk Typhoon', 'Linen Typhoon',
    'Charming Kitten', 'Star Blizzard', 'Midnight Blizzard', 'Seashell Blizzard', 'Forest Blizzard', 'Fancy Bear', 'Cozy Bear', 'Callisto', 'Cadet Blizzard', 'TeamTNT'],
  crime: ['Scattered Spider', 'ShinyHunters', 'Scattered LAPSUS$ Hunters', 'LAPSUS$', 'Lapsus$', 'Evil Corp', 'TA505', 'Octo Tempest', 'Vanilla Tempest', 'Storm-0501', 'Crimson Collective', 'UNC6040'],
  ransomware: ['Akira', 'LockBit', 'BlackCat', 'ALPHV', 'Qilin', 'Agenda ransomware', 'Black Basta', 'Cl0p', 'Clop', 'RansomHub', 'Medusa ransomware', 'Rhysida', 'Hunters International',
    '8Base', 'BianLian', 'Interlock', 'SafePay', 'DragonForce', 'Lynx ransomware', 'Fog ransomware', 'Hellcat', 'Play ransomware', 'INC Ransom', 'Cactus ransomware', 'BlackSuit',
    'Chaos ransomware', 'Warlock', 'Gunra', 'Sinobi', 'Kraken ransomware', 'Embargo', 'Termite', 'Nitrogen', 'The Gentlemen', 'Beast ransomware', 'Babuk', 'Black Shrantac', 'Devman', 'Coinbase Cartel'],
  malware: ['Lumma', 'LummaC2', 'RedLine', 'Vidar', 'StealC', 'Rhadamanthys', 'Atomic Stealer', 'AMOS', 'AsyncRAT', 'XWorm', 'Remcos', 'DarkGate', 'SocGholish', 'Latrodectus',
    'Emotet', 'QakBot', 'Qakbot', 'IcedID', 'Pikabot', 'Bumblebee', 'GootLoader', 'PlugX', 'ShadowPad', 'Cobalt Strike', 'Sliver', 'Havoc C2', 'Brute Ratel', 'Agent Tesla',
    'Formbook', 'XLoader', 'Mirai', 'Aisuru', 'Kimwolf', 'NjRAT', 'Quasar RAT', 'DCRat', 'NetSupport RAT', 'SystemBC', 'Matanbuchus', 'Raspberry Robin', 'Shai-Hulud', 'GlassWorm'],
};
const ALIAS = { alphv: 'BlackCat', clop: 'Cl0p', 'lummac2': 'Lumma', qakbot: 'QakBot', 'lapsus$': 'LAPSUS$', 'agenda ransomware': 'Qilin' };
const reEsc = x => x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const NAMED_LIST = Object.entries(NAMED).flatMap(([kind, names]) => names.map(n => ({ n, kind })));
const NAMED_RE = new RegExp(`(?<![\\w-])(${NAMED_LIST.map(x => reEsc(x.n)).sort((a, b) => b.length - a.length).join('|')})(?![\\w])`, 'g');
const NAMED_KIND = new Map(NAMED_LIST.map(x => [x.n.toLowerCase(), x.kind]));
const CODE_RE = /\b(APT ?\d{1,3}|UNC\d{3,5}|TA(?!00)\d{3,4}|FIN\d{1,2}|Storm-\d{4}|TAG-\d{2,3}|UAC-\d{4}|CL-(?:STA|CRI|UNK)-\d{4})\b/g;
const TAXO_RE = new RegExp(`\\b([A-Z][a-z]{2,}) (${Object.keys(SUFFIX_ORIGIN).join('|')})\\b`, 'g');
const TREND_RE = /\b((?:Earth|Void) [A-Z][a-z]{3,})\b/g;
const canonActor = n => { const k = n.toLowerCase().replace(/ (ransomware|apt|c2)$/i, '').trim(); const a = ALIAS[k] || ALIAS[n.toLowerCase()];
  return a || n.replace(/ (ransomware|APT|C2)$/i, '').replace(/^APT (\d)/, 'APT$1'); };

function extractActors(text, groups) {
  const out = new Map();
  const add = (raw, kind, origin) => { const n = canonActor(raw); if (n.length >= 3 && !out.has(n)) out.set(n, { name: n, kind, origin }); };
  for (const m of text.matchAll(NAMED_RE)) add(m[1], NAMED_KIND.get(m[1].toLowerCase()), (m[1].match(/(\w+)$/) && SUFFIX_ORIGIN[m[1].match(/(\w+)$/)[1]]) || '');
  for (const m of text.matchAll(CODE_RE)) add(m[1], /^(FIN|TA5)/.test(m[1]) ? 'crime' : 'apt', '');
  for (const m of text.matchAll(TAXO_RE)) if (!ACTOR_STOP.has(m[1])) add(`${m[1]} ${m[2]}`, ['eCrime'].includes(SUFFIX_ORIGIN[m[2]]) ? 'crime' : 'apt', SUFFIX_ORIGIN[m[2]]);
  for (const m of text.matchAll(TREND_RE)) add(m[1], 'apt', '');
  if (groups) for (const m of text.matchAll(groups.re)) add(groups.names.get((m[1] || m[2]).toLowerCase()), 'ransomware', '');
  return [...out.values()];
}

/** ransomware.live public RSS: newest leak-site victim posts (≈200) → recent attacks per group. */
async function ransomwareLive() {
  const xml = await get('https://www.ransomware.live/rss.xml', { timeout: 10000 });
  const out = [];
  for (const b of xml.match(/<item\b[\s\S]*?<\/item>/gi) || []) {
    const title = htmlToText(tag(b, 'title'));
    const m = title.match(/^\W*(.+?) has just published a new victim\s*:\s*(.+)$/i);
    if (!m) continue;
    const g = (tag(b, 'guid').match(/\/group\/([^?#<]+)/) || [])[1];
    out.push({ group: g ? decodeURIComponent(g) : m[1].trim(), victim: m[2].trim().slice(0, 160), published: parseDate(tag(b, 'pubDate')),
      link: decodeEnt(tag(b, 'link')), country: (tag(b, 'category') || '').replace(/^N\/A$/, '') });
  }
  return out;
}
const RL_STOP = new Set(['play', 'nova', 'chaos', 'everest', 'global', 'embargo', 'apos', 'lynx', 'fog', 'kraken', 'beast', 'termite', 'nitrogen', 'warlock', 'medusa', 'cactus', 'devman', 'sarcoma', 'crypto', 'safe', 'dark', 'blackout', 'arcus', 'bert', 'qilin_old']);
function groupMatcher(attacks) {
  const names = new Map();
  for (const a of attacks) { const k = a.group.toLowerCase(); if (k.length >= 5 && !RL_STOP.has(k) && /^[a-z0-9][\w .$-]+$/i.test(a.group)) names.set(k, a.group); }
  if (!names.size) return null;
  const alt = [...names.values()].map(reEsc).join('|');
  const ctxW = '(?:ransomware|gang|group|operators?|extortion|affiliates?|leak site|crew)';
  return { names, re: new RegExp(`(?<![\\w-])(${alt})(?=\\s+${ctxW}\\b)|(?<=\\b${ctxW}\\s+)(${alt})(?![\\w])`, 'gi') };
}
const RANSOM_LEGS = [
`(DeviceProcessEvents | where TimeGenerated > ago(lookback)
 | where ProcessCommandLine has_any ("delete shadows", "shadowcopy delete", "resize shadowstorage", "recoveryenabled no", "bootstatuspolicy ignoreallfailures", "delete catalog", "wevtutil cl", "Set-MpPreference -DisableRealtimeMonitoring")
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(InitiatingProcessFileName, " > ", FileName, " ", substring(ProcessCommandLine, 0, 160)), 10) by Entity = DeviceName
 | extend Section = "Ransomware pre-encryption step (shadow copies / recovery / logs / AV off)", Severity = "High", IP = "")`,
`(SecurityEvent | where TimeGenerated > ago(lookback) | where EventID == 4688
 | where CommandLine has_any ("delete shadows", "shadowcopy delete", "resize shadowstorage", "recoveryenabled no", "delete catalog", "wevtutil cl")
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(Account, " ", substring(CommandLine, 0, 160)), 10) by Entity = Computer
 | extend Section = "Ransomware pre-encryption step (Windows 4688)", Severity = "High", IP = "")`,
`(DeviceFileEvents | where TimeGenerated > ago(lookback) | where ActionType == "FileCreated"
 | where FileName matches regex @"(?i)(readme|restore|recover|decrypt|how_to)[^\\\\]{0,40}\\.(txt|html?|hta)$"
 | summarize Events = count(), Files = dcount(FolderPath), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(InitiatingProcessFileName, " wrote ", FileName), 10) by Entity = DeviceName
 | where Files >= 20 | project-away Files
 | extend Section = "Ransom-note burst (20+ folders)", Severity = "High", IP = "")`,
];

/** Threats Watcher (Kali) trending word → one hunt: alerts/incidents naming it, AV detections, TI indicators tagged with it seen in your logs. */
function keywordKql(word, meta = {}) {
  const w = String(word || '').replace(/[\r\n]/g, ' ').trim().slice(0, 100);
  if (w.length < 3) throw new Error('Bad keyword');
  const tool = /^[\w.\-]{4,}$/.test(w);
  const legs = [
`(SecurityAlert | where TimeGenerated > ago(lookback)
 | where AlertName has kw or Description has kw or Entities has kw or ExtendedProperties has kw
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(ProductName, ": ", AlertName, " [", AlertSeverity, "]"), 10) by Entity = CompromisedEntity
 | extend Section = "Security alert names the threat", Severity = "High", IP = "")`,
`(SecurityIncident | where TimeGenerated > ago(lookback) | where Title has kw or Description has kw
 | summarize arg_max(TimeGenerated, *) by IncidentNumber
 | project Entity = strcat("Incident #", IncidentNumber), Events = tolong(1), FirstSeen = CreatedTime, LastSeen = LastModifiedTime, Detail = pack_array(Title, Status, Severity), Section = "Sentinel incident names the threat", Severity = "High", IP = "")`,
`(DeviceEvents | where TimeGenerated > ago(lookback) | where ActionType in ("AntivirusDetection", "AntivirusReport", "AntivirusDetectionActionType") and AdditionalFields has kw
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(tostring(parse_json(AdditionalFields).ThreatName), " | ", FolderPath, FileName), 10) by Entity = DeviceName
 | extend Section = "Defender AV detection of the threat", Severity = "High", IP = "")`,
`(DeviceNetworkEvents | where TimeGenerated > ago(lookback) | where RemoteIP in (kwIPs) or (array_length(kwDomains) > 0 and RemoteUrl has_any (kwDomains))
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(InitiatingProcessFileName, " -> ", RemoteUrl, " ", RemoteIP, ":", RemotePort, " ", ActionType), 10) by Entity = DeviceName, IP = RemoteIP
 | extend Section = "Endpoint contacted an IOC of the threat (TI table + published reports)", Severity = "High")`,
`(CommonSecurityLog | where TimeGenerated > ago(lookback) | where DestinationIP in (kwIPs) or SourceIP in (kwIPs) or (array_length(kwDomains) > 0 and RequestURL has_any (kwDomains))
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(SourceIP, " -> ", DestinationIP, ":", DestinationPort, " ", RequestURL, " ", DeviceAction), 10) by Entity = DeviceName, IP = iff(DestinationIP in (kwIPs), DestinationIP, SourceIP)
 | extend Section = "Firewall traffic to TI indicator tagged with the threat", Severity = iff(tostring(Detail) has_any ("accept", "close", "pass", "allow", "timeout"), "High", "Medium"))`,
`(DnsEvents | where TimeGenerated > ago(lookback) | where Name in~ (kwDomains)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(Name, 10) by Entity = Computer, IP = ClientIP
 | extend Section = "DNS lookup of TI domain tagged with the threat", Severity = "High")`,
`(union isfuzzy=true (DeviceFileEvents | where TimeGenerated > ago(lookback) | where SHA256 in (kwHashes) or SHA1 in (kwHashes) or MD5 in (kwHashes)),
   (DeviceProcessEvents | where TimeGenerated > ago(lookback) | where SHA256 in (kwHashes) or SHA1 in (kwHashes) or MD5 in (kwHashes))
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(ActionType, " ", FolderPath), 10) by Entity = DeviceName
 | extend Section = "File hash from TI tagged with the threat", Severity = "High", IP = "")`,
  ];
  if (tool) legs.push(
`(DeviceProcessEvents | where TimeGenerated > ago(lookback)
 | where FileName has kw or ProcessCommandLine has kw or InitiatingProcessFileName has kw or ProcessVersionInfoProductName has kw
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(InitiatingProcessFileName, " > ", FileName, " ", substring(ProcessCommandLine, 0, 160)), 10) by Entity = DeviceName
 | extend Section = "Process / command line names it (tool or malware name – review)", Severity = "Medium", IP = "")`);
  legs.push(
`(EmailEvents | where TimeGenerated > ago(lookback) | where Subject has kw
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(SenderFromAddress, " | ", Subject, " | ", DeliveryAction), 10) by Entity = RecipientEmailAddress, IP = SenderIPv4
 | extend Section = "E-mail themed on the threat (lure check)", Severity = "Informational")`,
`(kwIoc | extend Entity = "ThreatIntelIndicators" | summarize Events = count(), Detail = make_set(strcat(ObservableKey, " ", V), 10) by Entity
 | extend Section = "TI indicators tagged with the threat (context)", Severity = "Informational", IP = "", FirstSeen = datetime(null), LastSeen = datetime(null))`);
  if (meta.kind === 'ransomware') legs.splice(3, 0, ...RANSOM_LEGS);
  const cves = (meta.cves || []).filter(c => /^CVE-\d{4}-\d{4,7}$/.test(c)).slice(0, 50);
  if (cves.length) legs.splice(3, 0,
`(CommonSecurityLog | where TimeGenerated > ago(lookback) | where AdditionalExtensions has_any (kwCves) or Activity has_any (kwCves)
 | extend CVE = extract(@"(CVE-\\d{4}-\\d{4,7})", 1, strcat(Activity, " ", AdditionalExtensions))
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(CVE, " ", Activity, " | ", DeviceAction), 10) by Entity = DeviceName, IP = SourceIP
 | extend Section = "IPS hit on a CVE this actor exploits", Severity = "High")`,
`(SecurityAlert | where TimeGenerated > ago(lookback) | where AlertName has_any (kwCves) or Description has_any (kwCves) or ExtendedProperties has_any (kwCves)
 | summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Detail = make_set(strcat(ProductName, ": ", AlertName), 10) by Entity = CompromisedEntity
 | extend Section = "Security alert on a CVE this actor exploits", Severity = "High", IP = "")`,
`(DeviceTvmSoftwareVulnerabilities | where CveId in (kwCves)
 | summarize Events = dcount(CveId), Detail = make_set(strcat(CveId, " ", SoftwareName, " ", SoftwareVersion), 20) by Entity = DeviceName
 | extend Section = "Device still vulnerable to a CVE this actor exploits (TVM)", Severity = "Medium", IP = "", FirstSeen = datetime(null), LastSeen = datetime(null))`);
  const io = meta.iocs || {};
  const xIPs = (io.ips || []).slice(0, 2000);
  const xDom = [...new Set([...(io.domains || []), ...(io.urls || []).map(x => { try { return new URL(x).hostname.toLowerCase(); } catch { return ''; } }).filter(Boolean)])].slice(0, 2000);
  const xHash = [...(io.sha256 || []), ...(io.sha1 || []), ...(io.md5 || [])].slice(0, 3000);
  const links = (meta.urls || []).slice(0, 5).map(u => `// ${u}`).join('\n');
  const head = meta.kind ? `// Threat actor / family: "${w}" (${meta.kind}${meta.origin ? ', ' + meta.origin : ''}) – ${meta.mentions || 0} mentions, ${meta.victims || 0} leak-site victims, ${cves.length} CVEs, ${xIPs.length + xDom.length + xHash.length} published IOCs`
    : `// Threats Watcher trend: "${w}"${meta.posts ? ` – ${meta.posts} articles, ${meta.m24 || 0} in 24h, rising ${meta.rising ?? 0}` : ''}`;
  return `${head}
${links ? links + '\n' : ''}${HEAD}
let lookback = 7d;      // analytics rule: 1h
let kw = ${kq(w)};
let kwIoc = ThreatIntelIndicators | where TimeGenerated > ago(90d) | where Data has kw
 | summarize arg_max(TimeGenerated, *) by Id
 | where IsActive == true and Revoked == false and IsDeleted == false
 | extend V = tolower(trim(" ", ObservableValue))
 | extend V = iff(ObservableKey has "url", tostring(parse_url(V).Host), V);
let kwIPs = array_concat(toscalar(kwIoc | where ObservableKey has "ipv4" | summarize make_set(V, 5000)), ${kl(xIPs)});
let kwDomains = array_concat(toscalar(kwIoc | where ObservableKey has_any ("domain", "url") | summarize make_set(V, 5000)), ${kl(xDom)});
let kwHashes = array_concat(toscalar(kwIoc | where ObservableKey has "file" | summarize make_set(V, 5000)), ${kl(xHash)});
let kwCves = ${kl(cves)};
union isfuzzy=true
${legs.join(',\n')}
${TAIL}`;
}

/** Normalise a Threats Watcher push (from the Kali bridge). Everything is untrusted text: length-capped, URLs http(s) only. */
function cleanWatcher(b) {
  const str = (x, n) => String(x ?? '').replace(/[\u0000-\u001f]/g, ' ').trim().slice(0, n);
  const num = x => (Number.isFinite(+x) ? +x : 0);
  const url = x => { const s = String((x && x.url) || x || ''); return /^https?:\/\/[^\s"'<>]+$/i.test(s) && s.length <= 1000 ? s : null; };
  const words = (Array.isArray(b.words) ? b.words : []).slice(0, 150).map(w => ({
    id: num(w.id), name: str(w.name, 100), posts: num(w.posts_count ?? w.occurrences), m24: num(w.mentions_24h), mweek: num(w.mentions_week),
    rising: Math.round(num(w.rising) * 10) / 10, daily: (Array.isArray(w.daily) ? w.daily : []).slice(-7).map(num),
    created: Date.parse(w.created_at) || null, urls: (Array.isArray(w.posts) ? w.posts : []).map(url).filter(Boolean).slice(0, 8),
  })).filter(w => w.name.length >= 2);
  const summaries = (Array.isArray(b.summaries) ? b.summaries : []).slice(0, 40).map(s => {
    const t = htmlToText(String(s.summary_text || '').slice(0, 20000));
    const m = t.match(/^([\s\S]*?)(?:Sectors:\s*([\s\S]*?))?\s*Alert Score:\s*(\d+)\s*\/\s*10\s*(?:\(([^)]*)\))?\s*(?:Justification:\s*([\s\S]*))?$/i);
    return { id: num(s.id), type: str(s.type, 30), keywords: str(s.keywords, 300), created: Date.parse(s.created_at) || null, model: str(s.ai_model, 60),
      text: str(m ? m[1] : t, 2500), sectors: str(m && m[2], 200), alert: m ? num(m[3]) : null, impact: str(m && m[4], 40), why: str(m && m[5], 800) };
  });
  return { pushedAt: Date.now(), watcherTime: Date.parse(b.generated) || null, total: num(b.total), words, summaries };
}

async function pool(arr, n, fn) {
  let i = 0;
  await Promise.all(Array.from({ length: Math.min(n, arr.length) }, async () => { while (i < arr.length) await fn(arr[i++]); }));
}

/** CVEs that belong to an actor in one article: focused article (1 actor, ≤3 CVEs), or CVE within ~350 chars of the actor's name. */
function linkedCves(it, name) {
  const cves = it.cves || [];
  if (!cves.length) return [];
  if ((it.actors || []).length === 1 && cves.length <= 3 && !/weekly|recap|roundup|newsletter|week in/i.test(it.title)) return cves;
  const text = `${it.title}\n${it.summary}\n${it.body || ''}`;
  const pos = re => { const out = []; for (const m of text.matchAll(re)) out.push(m.index); return out; };
  const key = name.replace(/^APT(\d)/, 'APT ?$1');
  const ap = pos(new RegExp(key.split(' ').map(reEsc).join('\\s+').replace('APT\\ \\?', 'APT ?'), 'gi'));
  if (!ap.length) return [];
  const out = [];
  for (const m of text.matchAll(CVE_RE)) {
    const id = `CVE-${m[1]}-${m[2]}`;
    if (!out.includes(id) && cves.includes(id) && ap.some(p => Math.abs(p - m.index) <= 350)) out.push(id);
  }
  return out;
}
function buildActors(items, attacks, cves, watcher) {
  const map = new Map();
  const cveMap = new Map(cves.map(c => [c.cve, c]));
  const get1 = (name, kind, origin) => {
    const k = name.toLowerCase();
    let a = map.get(k);
    if (!a) map.set(k, a = { name, kind, origin: origin || '', sources: [], items: [], cves: [], mentions: 0, victims: 0, victims7d: 0, recentVictims: [], last: 0, iocs: {} });
    if (!a.origin && origin) a.origin = origin;
    if (kind === 'ransomware') a.kind = 'ransomware';
    return a;
  };
  for (const it of items) for (const x of it.actors || []) {
    const a = get1(x.name, x.kind, x.origin);
    a.mentions++; a.items.push(it.id); a.last = Math.max(a.last, it.published);
    if (!a.sources.includes(it.source)) a.sources.push(it.source);
    for (const c of linkedCves(it, x.name)) if (!a.cves.includes(c)) a.cves.push(c);
    for (const [t, v] of Object.entries(it.iocs || {})) a.iocs[t] = [...new Set([...(a.iocs[t] || []), ...v])].slice(0, 1500);
  }
  const wk = Date.now() - 7 * 864e5;
  for (const v of attacks) {
    const known = map.get(v.group.toLowerCase()) || [...map.values()].find(a => a.name.toLowerCase().replace(/[^a-z0-9]/g, '') === v.group.toLowerCase().replace(/[^a-z0-9]/g, ''));
    const a = known || get1(v.group, 'ransomware', '');
    a.kind = 'ransomware'; a.victims++; if (v.published >= wk) a.victims7d++;
    if (a.recentVictims.length < 8) a.recentVictims.push({ victim: v.victim, published: v.published, link: v.link, country: v.country });
    a.last = Math.max(a.last, v.published);
    if (!a.sources.includes('ransomware.live')) a.sources.push('ransomware.live');
  }
  for (const w of (watcher && watcher.words) || []) {
    const hit = extractActors(w.name, null)[0];
    const a = map.get(w.name.toLowerCase()) || (hit && get1(hit.name, hit.kind, hit.origin));
    if (!a) continue;
    a.watcher = { posts: w.posts, m24: w.m24, rising: w.rising };
    if (!a.sources.includes(WATCHER)) a.sources.push(WATCHER);
  }
  for (const a of map.values()) {
    a.cves.sort((x, y) => ((cveMap.get(y) || {}).score || 0) - ((cveMap.get(x) || {}).score || 0));
    const p1 = a.cves.filter(c => (cveMap.get(c) || {}).priority === 'P1').length;
    a.p1 = p1;
    a.score = Math.round(9 * Math.min(a.sources.filter(x => x !== 'ransomware.live').length, 8) + 2 * Math.min(a.mentions, 15) + 1.5 * Math.min(a.victims7d, 30)
      + 10 * Math.min(p1, 3) + 3 * Math.min(a.cves.length, 5) + (a.watcher ? Math.min(a.watcher.m24, 20) : 0)
      + Math.max(0, 10 - (Date.now() - a.last) / 3600e3 / 6));
  }
  return [...map.values()].sort((x, y) => y.score - x.score);
}

// ───────────────────────────── build snapshot
async function build({ maxItemsPerFeed = 40, enrichTop = 45, watcher = null } = {}) {
  const t0 = Date.now();
  const ctx = { kev: new Map() };
  const status = [];
  const kevFeed = FEEDS.find(f => f.kind === 'kev');
  const rlP = ransomwareLive();
  const results = await Promise.all(FEEDS.map(async f => {
    const s = Date.now();
    try {
      let items = await fetchFeed(f, ctx);
      if (f.only) items = items.filter(i => f.only.test(`${i.title} ${i.summary}`));
      items.forEach(i => { i.days = f.days || 7; if (f.ai) i.aiFeed = true; if (f.au) i.au = true; });
      status.push({ name: f.name, ok: true, ms: Date.now() - s, count: items.length });
      return items.sort((a, b) => b.published - a.published).slice(0, f === kevFeed ? 60 : maxItemsPerFeed);
    } catch (e) {
      status.push({ name: f.name, ok: false, ms: Date.now() - s, error: String(e.message || e).slice(0, 120) });
      return [];
    }
  }));
  const rlT = Date.now();
  const attacks = await rlP.then(a => { status.push({ name: 'ransomware.live (leak sites)', ok: true, ms: Date.now() - rlT, count: a.length }); return a; })
    .catch(e => { status.push({ name: 'ransomware.live (leak sites)', ok: false, ms: Date.now() - rlT, error: String(e.message || e).slice(0, 120) }); return []; });
  const groups = groupMatcher(attacks);
  const items = results.flat().filter(i => i.published >= Date.now() - (i.days || 7) * 864e5).sort((a, b) => b.published - a.published);
  const byCve = new Map();
  for (const it of items) {
    const host = (() => { try { return new URL(it.link).hostname; } catch { return ''; } })();
    const text = `${it.title}\n${it.summary}\n${it.body}`;
    it.cves = extractCves(text);
    it.iocs = it.type === 'research' || it.type === 'news' ? extractIocs(text, host) : {};
    it.actors = it.type === 'structured' ? [] : extractActors(text, groups);
    const head = `${it.title}\n${it.summary}`;
    if (it.type !== 'structured') {
      it.ai = aiTags(head);
      if (!it.ai.length && it.aiFeed) it.ai = ['LLM / GenAI security'];
      if (it.ai.length === 1 && it.ai[0] === 'AI product security' && !/vulnerab|exploit|flaw|bug|attack|abuse|breach|leak|inject|malicious|hack|CVE-/i.test(head)) it.ai = [];
      if (AU_RE.test(head)) it.au = true;
    }
    delete it.aiFeed; delete it.days;
    for (const cve of it.cves) {
      const c = byCve.get(cve) || { cve, sources: [], items: [], mentions: 0, firstSeen: it.published };
      if (!c.sources.includes(it.source)) c.sources.push(it.source);
      c.items.push(it.id); c.mentions++; c.firstSeen = Math.min(c.firstSeen, it.published);
      byCve.set(cve, c);
    }
  }
  // Threats Watcher (Kali): its trending CVE words count as one more news source, + their article volume
  for (const w of (watcher && watcher.words) || []) {
    const id = (w.name.match(/^CVE-\d{4}-\d{4,7}$/i) || [])[0];
    if (!id) continue;
    const cve = id.toUpperCase();
    const c = byCve.get(cve) || { cve, sources: [], items: [], mentions: 0, firstSeen: w.created || Date.now() };
    if (!c.sources.includes(WATCHER)) c.sources.push(WATCHER);
    c.mentions += Math.min(w.posts, 10);
    c.watcher = { posts: w.posts, m24: w.m24, rising: w.rising };
    byCve.set(cve, c);
  }
  const cves = [...byCve.values()];
  for (const c of cves) {
    const k = ctx.kev.get(c.cve);
    if (k) Object.assign(c, { kev: true, kevDate: k.dateAdded, ransomware: k.knownRansomwareCampaignUse, kevAction: k.requiredAction, vendor: k.vendorProject, product: k.product, description: k.shortDescription });
  }
  cves.forEach(score);
  cves.sort((a, b) => b.score - a.score);
  // enrich the hottest + every CVE named in AI-attack or Australian reporting
  const itemById0 = new Map(items.map(i => [i.id, i]));
  const special = cves.slice(enrichTop).filter(c => c.items.some(id => { const i = itemById0.get(id); return i && ((i.ai && i.ai.length) || i.au); })).slice(0, 30);
  const top = [...cves.slice(0, enrichTop), ...special];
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
  for (const c of cves) {
    const ai = aiTags(`${c.vendor || ''} ${c.product || ''} ${c.description || ''}`).filter(t => t !== 'LLM / GenAI security' || /\b(LLM|model|prompt|AI agent)\b/i.test(c.description || ''));
    if (!ai.length) for (const id of c.items) { const i = itemById.get(id); if (i && i.ai && i.ai.length && (i.cves || []).length <= 3) { ai.push(...i.ai); break; } }
    if (ai.length) c.ai = [...new Set(ai)];
    if (c.items.some(id => (itemById.get(id) || {}).au)) c.au = true;
  }
  cves.slice(0, 60).forEach(c => { c.kql = cveKql(c, c.families); });
  cves.filter((c, i) => i >= 60 && (c.ai || c.au)).forEach(c => { c.kql = cveKql(c, c.families); });
  const actors = buildActors(items, attacks, cves, watcher);
  for (const it of items) {
    it.actorNames = it.actors.map(a => a.name); delete it.actors;
    it.iocCount = iocCount(it.iocs);
    if (it.iocCount) it.kql = iocKql(it.iocs, `${it.source}: ${it.title}`.slice(0, 200) + `\n// ${it.link}`);
    delete it.body; // keep the payload small
  }
  if (watcher) status.push({ name: WATCHER, ok: Date.now() - watcher.pushedAt < 30 * 60e3, ms: 0, count: watcher.words.length,
    error: Date.now() - watcher.pushedAt < 30 * 60e3 ? undefined : `last push ${Math.round((Date.now() - watcher.pushedAt) / 60e3)} min ago` });
  return {
    generated: Date.now(), ms: Date.now() - t0, sources: status.sort((a, b) => a.name.localeCompare(b.name)),
    items, cves: [...cves.slice(0, 200), ...cves.slice(200).filter(c => c.ai || c.au)], huntAll: huntAllKql(items, cves), aiHunt: aiKql(),
    actors: actors.slice(0, 120).map(a => ({ ...a, iocs: undefined, iocCount: iocCount(a.iocs) })), attacks: attacks.slice(0, 200),
    _actorIocs: Object.fromEntries(actors.slice(0, 120).map(a => [a.name.toLowerCase(), a.iocs])),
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
  let target = u.href, html = null;
  for (let hop = 0; hop < 4 && html === null; hop++) {   // follow redirects by hand: every hop must stay on an allow-listed https publisher
    const r = await fetch(target, { headers: { 'User-Agent': UA, Accept: '*/*' }, signal: AbortSignal.timeout(10000), redirect: 'manual' });
    if (r.status >= 300 && r.status < 400 && r.headers.get('location')) {
      const nx = new URL(r.headers.get('location'), target);
      if (nx.protocol !== 'https:' || !ARTICLE_HOSTS.some(h => nx.hostname === h || nx.hostname.endsWith('.' + h))) throw new Error('Source not allowed');
      target = nx.href; continue;
    }
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    html = await r.text();
  }
  if (html === null) throw new Error('Too many redirects');
  const text = htmlToText(html);
  const iocs = extractIocs(text, u.hostname);
  const cves = extractCves(text);
  return { link: u.href, cves, iocs, iocCount: iocCount(iocs), kql: iocKql(iocs, `${title || u.hostname}\n// ${u.href}`), text: text.slice(0, 60000) };
}

module.exports = { storyOf, aiTags, aiKql, AU_RE, AU_COUNTRY, _h: { get, htmlToText, tag, decodeEnt, cveRecord, parseRss, parseDate, hashId, iocCount }, build, article, cveDetail, extractIocs, extractCves, iocKql, cveKql, keywordKql, reportKql, cleanWatcher, extractActors, WATCHER, FEEDS, ARTICLE_HOSTS };
