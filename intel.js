'use strict';
// Threat-intel engine: pulls security news / research / exploited-CVE feeds in parallel, extracts CVEs + IOCs, enriches CVEs
// (CISA KEV, FIRST EPSS, CVE.org CNA+ADP, public PoCs, exploit paths from Nuclei) and scores what is trending.
// Indicators and KQL live in kql.js + hunts.js, which the page loads too, so the feed itself carries no queries.
const KQL = require('./kql'), H = require('./hunts');
const { extractIocs, extractCves, CVE_RE, cleanIocs, iocCount } = KQL;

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
  { name: 'AI Incident Database', url: 'https://incidentdatabase.ai/rss.xml', type: 'news', ai: true, days: 30, mixed: true,
    only: /hack|breach|cyber|fraud|scam|phish|malware|ransom|deepfake|voice clon|impersonat|exploit|unauthori[sz]ed access|stealer|leaks?\b|inject|jailbreak/i,
    not: /\bdrones?\b|missile|air ?strike|air defen[cs]e|killed|embassy/i },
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

const pages = new Map(); // url → last good copy, so an unchanged feed costs a 304 and a slow site falls back to its last answer
async function getPage(url, { timeout = 8000, fresh = 0, stale = false, headers = {} } = {}) {
  const m = pages.get(url);
  if (m && Date.now() - m.at < fresh) return m.body;
  const h = { 'User-Agent': UA, Accept: '*/*', ...headers };
  if (m && m.etag) h['If-None-Match'] = m.etag; else if (m && m.mod) h['If-Modified-Since'] = m.mod;
  const go = () => fetch(url, { headers: h, signal: AbortSignal.timeout(timeout), redirect: 'follow' });
  const t0 = Date.now(); let r;
  try { r = await go(); if (r.status >= 500) throw new Error(`HTTP ${r.status}`); } catch (e) { if (stale && m) return m.body; if (Date.now() - t0 > 2500) throw e; await new Promise(ok => setTimeout(ok, 300)); r = await go(); } // one quick retry
  if (r.status === 304 && m) { m.at = Date.now(); return m.body; }
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  const body = await r.text();
  pages.set(url, { at: Date.now(), etag: r.headers.get('etag'), mod: r.headers.get('last-modified'), body });
  return body;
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


// ───────────────────────────── feed parsing
function tag(block, name) {
  const m = block.match(new RegExp(`<${name}\\b[^>]*>([\\s\\S]*?)</${name}>`, 'i'));
  return m ? m[1].replace(/^\s*<!\[CDATA\[|\]\]>\s*$/g, '').trim() : '';
}
function parseDate(s) { const t = Date.parse(s || ''); return Number.isFinite(t) ? t : Date.now(); }
const hashId = s => require('crypto').createHash('sha1').update(s).digest('hex').slice(0, 16);
/** Without "The post … appeared first on …", and with "…" where the source cut its own text. */
const tidySummary = s => s.replace(/\s*The post .{3,320}?(?:appeared first on|first appeared on) .{2,80}$/s, '').replace(/\s*(?:\[?(?:…|\.{3})\]?|Read more|Continue reading)\s*$/i, '…').replace(/([.!?])…$/, '$1').replace(/([\p{L}\p{N},;:–-])$/u, (m, c) => (/[,;:–-]/.test(c) ? '…' : `${c}…`));
function mkItem(source, type, title, link, pub, summary, body) {
  const t = htmlToText(title) || '(untitled)';
  const s = tidySummary(htmlToText(summary));
  return { id: hashId(link || t), source, type, title: clip(t, 300), link: (link || '').trim(), published: parseDate(pub),
    summary: clip(s, 700), body: htmlToText(body || '').slice(0, 40000) };
}
/** Cut at the end of a word. */
const clip = (s, n) => (s.length <= n ? s : s.slice(0, n + 1).replace(/[\s,;:–-]+\S*$/, '') + '…');
/** A post has no title: use its first line, without emojis, hashtags and links. */
function postText(html) {
  if (/&lt;(?:p|br|div|span|a|strong)\b/i.test(html)) html = decodeEnt(html);
  return htmlToText(html.replace(/<\/?span[^>]*>/gi, '')) // a long link is split over several <span>s: joined again, or "CVE-2026-1558" + "18" would look like another CVE
    .replace(/[\p{Extended_Pictographic}\u{1F1E6}-\u{1F1FF}\uFE0F\u200D]/gu, '').replace(/[ \t]+/g, ' ').replace(/^ | $/gm, '').trim();
}
function postTitle(text) {
  const lines = text.split('\n').map(l => l.replace(/https?:\/\/\S+/g, '').replace(/(?:\s*#[\p{L}\p{N}_]+)+\s*$/u, '').trim()).filter(Boolean);
  let t = lines[0] || ''; if (t.length < 30 && lines[1]) t = `${t.replace(/[:.]$/, '')}: ${lines[1]}`;
  return clip(t, 140);
}

// ───────────────────────────── what does not belong in a threat feed
const PROMO_RE = /^\s*[\[(](?:virtual (?:event|summit)|webinar|sponsored|white ?paper|podcast|on[- ]demand)[^\])]*[\])]|\bwebinars?\b|^sponsored\b|\bstormcast\b|\bregister (?:now|today)\b/i;
const SEC_RE = /\bCVE-\d{4}-\d+|\bvulnerabilit|\bexploit|\b(?:zero|0)[- ]?days?\b|\bransomware\b|\bmalware\b|\bbreach(?:ed|es)?\b|\bhack(?:ed|ers?|ing)\b|\bbackdoor|\bphish|\bbotnet|\bspyware\b|\bstealer|\btrojan|\bRCE\b|remote code execution|supply[- ]chain attack|\bmalicious\b|\bcompromised\b|\bsecurity (?:flaw|hole|bug|incident|update|advisory)/i;
const EN_WORDS = /\b(?:the|of|to|in|on|and|for|with|from|after|by|is|are|at|as|has|was|that|over|its|how|via|into|against|been)\b/gi;
const OTHER_WORDS = /(?<![\p{L}\p{N}])(?:und|der|das|auf|nach|vom|von|zum|zur|zu|mit|für|ist|nicht|una|della|delle|il|gli|che|di|des|les|une|dans|est|du|sur|avec|pour|de|la|le|el|con|para|por|en|cyberan?griff\w*|cyberattacke\w*|faille|activement|subito|aggiorna)(?![\p{L}\p{N}])/giu;
const isEnglish = t => (t.match(OTHER_WORDS) || []).length <= (t.match(EN_WORDS) || []).length;
/** Keeps reports about cyber attacks and flaws; drops adverts, automated posts, other languages and repeats of the same story. */
function tidy(items, feed) {
  const seen = new Set();
  const once = k => (seen.has(k) ? false : (seen.add(k), true));
  return items.filter(i => {
    const text = `${i.title} ${i.summary}`;
    if (feed.type === 'structured') return true;
    if (PROMO_RE.test(i.title) || (feed.only && !feed.only.test(text)) || (feed.not && feed.not.test(text))) return false;
    if (feed.kind === 'hn') return SEC_RE.test(i.title) && !/^(?:show|ask|launch) hn\b/i.test(i.title);
    if (feed.mixed && !isEnglish(i.title)) return false;
    if (feed.type === 'social') {
      if (/^EUVD-\d/.test(i.title) || /affects multiple systems|bug bounty disclosure|^SIGINT \/\/|\bweekly trend\b/i.test(text) || !SEC_RE.test(text) || !isEnglish(text)) return false;
      const cves = extractCves(text).sort().join(); return once(cves || i.title.toLowerCase().replace(/[^a-z0-9]+/g, ' ').slice(0, 60));
    }
    const inc = (i.summary.match(/incidentdatabase\.ai\/cite\/(\d+)/) || [])[1]; // several reports about one incident: the newest is enough
    if (feed.mixed) i.summary = i.summary.replace(/\s*\((?:https?:\/\/incidentdatabase\.ai\/cite\/|report_number)[^)]*\)\s*$/, '');
    if (inc) return once(inc);
    return true;
  });
}

function parseRss(xml, feed) {
  const items = [];
  for (const b of xml.match(/<(item|entry)\b[\s\S]*?<\/\1>/gi) || []) {
    let link = tag(b, 'link');
    if (!link || link.startsWith('<')) { const m = b.match(/<link[^>]*rel="alternate"[^>]*href="([^"]+)"/i) || b.match(/<link[^>]*href="([^"]+)"/i); link = m ? m[1] : tag(b, 'guid'); }
    let title = tag(b, 'title');
    let summary = tag(b, 'description') || tag(b, 'summary');
    if (feed.type === 'social') { summary = postText(summary); title = postTitle(title || summary); }
    if (!title && summary) title = clip(htmlToText(summary), 140);
    items.push(mkItem(feed.name, feed.type, title, decodeEnt(link), tag(b, 'pubDate') || tag(b, 'published') || tag(b, 'updated') || tag(b, 'dc:date'),
      summary, tag(b, 'content:encoded') || tag(b, 'content')));
  }
  return items;
}

async function fetchFeed(feed, ctx) {
  if (feed.kind === 'hn') {
    const since = Math.floor(Date.now() / 36e5) * 3600 - 48 * 3600; // whole hours, so the address stays the same and the copy can be reused
    const res = await Promise.all(feed.queries.map(q => getPage(`https://hn.algolia.com/api/v1/search_by_date?tags=story&hitsPerPage=40&typoTolerance=false&restrictSearchableAttributes=title&query=${encodeURIComponent(q)}&numericFilters=created_at_i>${since}`, { fresh: 180e3, timeout: 4000, stale: true }).then(JSON.parse).catch(() => ({ hits: [] }))));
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
    const d = JSON.parse(await getPage(feed.url, { timeout: 12000, fresh: 300e3 }));
    const cutoff = new Date(Date.now() - 14 * 864e5).toISOString().slice(0, 10);
    const out = [];
    for (const v of d.vulnerabilities || []) {
      ctx.kev.set(v.cveID, v); kevLast = ctx.kev;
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
    const end = new Date(Math.ceil(Date.now() / 6e5) * 6e5), start = new Date(end - 24 * 3600e3); // 10-minute steps: NVD limits keyless clients
    const f = d => d.toISOString().replace(/\.\d+Z$/, '.000Z');
    const hdr = process.env.NVD_API_KEY ? { apiKey: process.env.NVD_API_KEY } : {};
    const d = JSON.parse(await getPage(`${feed.url}?pubStartDate=${f(start)}&pubEndDate=${f(end)}&cvssV3Severity=CRITICAL&resultsPerPage=100`, { timeout: 12000, headers: hdr, fresh: 600e3 }));
    return (d.vulnerabilities || []).map(({ cve: c }) => {
      const desc = ((c.descriptions || []).find(x => x.lang === 'en') || {}).value || '';
      return mkItem(feed.name, feed.type, `${c.id} (CRITICAL) ${clip(desc, 150)}`, `https://nvd.nist.gov/vuln/detail/${c.id}`, c.published + 'Z', desc, '');
    });
  }
  return parseRss(await getPage(feed.url, { fresh: 45e3 }), feed);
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

/** Request paths a public exploit check uses: the most exact thing to look for in web logs. Placeholders are cut back to a whole word. */
function templatePaths(yaml) {
  const raw = [...String(yaml).matchAll(/\{\{(?:BaseURL|RootURL)\}\}([^\s"'`]*)/g), ...String(yaml).matchAll(/^\s*(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|PROPFIND|MOVE)\s+(\/\S*)\s+HTTP\//gm)].map(m => m[1]);
  return H.cleanPaths(raw.map(p => (p.includes('{{') ? p.split('{{')[0].replace(/[A-Za-z0-9]+$/, '') : p))).slice(0, 12);
}
async function exploitPaths(cve) {
  try {
    const r = await fetch(`https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/http/cves/${cve.split('-')[1]}/${cve}.yaml`, { signal: AbortSignal.timeout(6000) });
    return r.ok ? templatePaths(await r.text()) : [];
  } catch { return []; }
}
const cveCache = new Map(); let cveNew = 0; // cve → { at, rec, pocs, paths }; the API keeps a copy in Blob so a cold start is fast
async function cveInfo(cve, maxAge = 6 * 36e5) {
  const old = cveCache.get(cve);
  if (old && Date.now() - old.at < maxAge) return old;
  const [rec, p, paths] = await Promise.all([cveRecord(cve).catch(() => null), pocs(cve), exploitPaths(cve)]);
  if (!rec) return old || { rec: null, pocs: p, paths };
  const v = { at: Date.now(), rec, pocs: p, paths }; cveCache.set(cve, v); cveNew++;
  return v;
}
const loadCveCache = o => { for (const [k, v] of Object.entries(o || {})) if (!cveCache.has(k) && v && v.rec) cveCache.set(k, v); };
const exportCveCache = () => { cveNew = 0; return Object.fromEntries([...cveCache].filter(([, v]) => Date.now() - v.at < 14 * 864e5).sort((a, b) => b[1].at - a[1].at).slice(0, 1200)); };
function applyInfo(c, i) {
  if (i.rec) for (const [k, v] of Object.entries(i.rec)) if (v !== '' && v != null && (c[k] == null || c[k] === '' || k === 'cvss' || k === 'exploitation')) c[k] = v;
  c.pocs = i.pocs || []; if (i.paths && i.paths.length) c.paths = i.paths;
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

// ───────────────────────────── kind of product → which follow-up hunts make sense (hunts.js)
const RX = {
  edge: /fortinet|fortios|fortigate|fortiweb|fortimanager|fortiproxy|forticlient ems|ivanti|pulse secure|connect secure|citrix|netscaler|palo alto|pan-os|globalprotect|cisco (?:asa|secure firewall)|firepower|ios xe|sonicwall|sonicos|check point|\bf5\b|big-ip|juniper|junos|zyxel|watchguard|sophos firewall|barracuda|sma ?100/i,
  web: /\biis\b|internet information services|asp\.net|sharepoint|exchange server|tomcat|apache|confluence|\bjira\b|jenkins|gitlab|teamcity|wordpress|drupal|joomla|\bphp\b|struts|spring (?:boot|framework|cloud)|weblogic|websphere|nginx|coldfusion|moveit|goanywhere|crushftp|\bcleo\b|sitecore|magento|adobe commerce|veeam|vcenter|zimbra|roundcube|papercut|solarwinds|manageengine|netweaver|telerik|next\.js|laravel|commvault|gladinet|centrestack|oracle e-business|craft cms|react server|movable type|typo3|\bforgejo\b|\bgitea\b|\bgogs\b|servicenow|micollab|zabbix|grafana|nagios|kibana|metabase|nextcloud|owncloud|moodle|openfire|\bcacti\b|liferay|umbraco|dotnetnuke|sitefinity|kentico/i,
  office: /\b(?:office|word|excel|outlook|powerpoint|onenote|visio|acrobat|reader|winrar|7-zip)\b/i,
  browser: /\b(?:chrome|chromium|v8|firefox|safari|webkit)\b|microsoft edge/i,
  eop: /elevation of privilege|privilege escalation|local privilege|cwe-269|\bclfs\b|common log file|win32k|kernel streaming|afd\.sys|ancillary function|desktop window manager/i,
  rmm: /screenconnect|connectwise|simplehelp|anydesk|teamviewer|n-able|n-central|kaseya|\batera\b|beyondtrust|bomgar|rustdesk|splashtop/i,
  linux: /linux kernel|\bsudo\b|glibc|polkit|systemd|\besxi\b/i,
  ai: /ollama|comfyui|langflow|flowise|open webui|gradio|mlflow|\bvllm\b|\bn8n\b|litellm|llama\.cpp/i,
};
const WEB_CWES = /CWE-(78|77|94|95|502|434|22|917|918|1336|89|306|288|287)\b/;
const CLIENT_SIDE = /\bapple\b|\bi(?:pad)?os\b|macos|android|samsung|qualcomm|mediatek|\bwindows\b|driver|firmware|kernel|router|camera/i;
function families(c, titles = '') {
  const own = `${c.vendor || ''} ${c.product || ''}`.trim(), t = own ? `${own} ${c.description || ''}` : `${c.description || ''} ${titles}`, name = own || t; // headlines only help while the product is unknown
  const f = new Set();
  if (RX.edge.test(name)) f.add('edge');
  if (RX.office.test(name) && /microsoft|adobe|rarlab|winrar|7-zip/i.test(t)) f.add('office');
  if (RX.browser.test(name) && /google|mozilla|apple|edge|chrom|webkit/i.test(t)) f.add('browser');
  if (/windows/i.test(t) && RX.eop.test(`${t} ${c.cwe || ''}`)) f.add('eop');
  if (RX.rmm.test(name)) f.add('rmm');
  if (RX.linux.test(name)) f.add('linux');
  if (RX.ai.test(name)) f.add('ai');
  if (RX.web.test(name) || (c.paths && c.paths.length && !f.has('edge') && !f.has('ai')) || (!f.size && WEB_CWES.test(c.cwe || '') && !CLIENT_SIDE.test(t) && /\bweb|http|server|plugin|portal|\bcms\b|\bapi\b|wordpress|application|panel|dashboard/i.test(t))) f.add('web');
  return [...f];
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
  const xml = await getPage('https://www.ransomware.live/rss.xml', { timeout: 10000, fresh: 120e3 });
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
/** Threats Watcher words count only while they are news: nothing older than a day. */
const liveWatcher = (w, now = Date.now()) => (w && now - w.pushedAt < 864e5 ? w : null);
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

const lastGood = new Map(); // source name → { at, items }
let kevLast = new Map();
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
      const old = lastGood.get(f.name), job = fetchFeed(f, ctx);
      let items = await (old ? Promise.race([job, new Promise(ok => { setTimeout(ok, 2500, null); })]) : job);
      if (!items) { job.catch(() => {}); status.push({ name: f.name, ok: true, slow: true, ms: Date.now() - s, stale: old.at, count: old.items.length }); return old.items.map(i => ({ ...i })); } // a slow site never holds up the page
      items = tidy(items, f);
      items.forEach(i => { i.days = f.days || 7; if (f.ai) i.aiFeed = true; if (f.au) i.au = true; });
      status.push({ name: f.name, ok: true, ms: Date.now() - s, count: items.length });
      items = items.sort((a, b) => b.published - a.published).slice(0, f === kevFeed ? 60 : maxItemsPerFeed);
      lastGood.set(f.name, { at: Date.now(), items: items.map(i => ({ ...i })) });
      return items;
    } catch (e) {
      const old = lastGood.get(f.name), use = old && Date.now() - old.at < 12 * 36e5; // keep showing the last answer of a source that is down
      status.push({ name: f.name, ok: false, ms: Date.now() - s, error: String(e.message || e).slice(0, 120), ...(use ? { stale: old.at, count: old.items.length } : {}) });
      return use ? old.items.map(i => ({ ...i })) : [];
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
    it.iocs = it.type === 'research' || it.type === 'news' ? cleanIocs(extractIocs(text, host)) : {};
    if (it.type !== 'structured') { it.hunts = H.matchHunts(it.title, it.summary, it.type === 'social' ? '' : it.body); const tq = [...new Set(it.body.match(/\bT1\d{3}(?:\.\d{3})?\b/g) || [])]; if (tq.length) it.techs = tq.slice(0, 30); }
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
  const live = liveWatcher(watcher);
  for (const w of (live && live.words) || []) {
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
    const k = (ctx.kev.size ? ctx.kev : kevLast).get(c.cve);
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
    pool(top, 12, async c => {
      applyInfo(c, await cveInfo(c.cve));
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
  const actors = buildActors(items, attacks, cves, live);
  for (const it of items) {
    it.actorNames = it.actors.map(a => a.name); delete it.actors;
    it.iocCount = iocCount(it.iocs);
    delete it.body; // keep the payload small
  }
  if (watcher) status.push({ name: WATCHER, ok: Date.now() - watcher.pushedAt < 30 * 60e3, ms: 0, count: watcher.words.length,
    error: Date.now() - watcher.pushedAt < 30 * 60e3 ? undefined : `last push ${Math.round((Date.now() - watcher.pushedAt) / 60e3)} min ago` });
  return {
    generated: Date.now(), ms: Date.now() - t0, watcher: live || undefined, sources: status.sort((a, b) => a.name.localeCompare(b.name)),
    items, cves: [...cves.slice(0, 200), ...cves.slice(200).filter(c => c.ai || c.au)],
    actors: actors.slice(0, 120).map(a => ({ ...a, iocs: undefined, iocCount: iocCount(a.iocs) })), attacks: attacks.slice(0, 200),
    _actorIocs: Object.fromEntries(actors.slice(0, 120).map(a => [a.name.toLowerCase(), a.iocs])),
  };
}

/** One CVE on demand (for CVEs outside the top 60, or not in the feed at all). */
async function cveDetail(cve, ctxText = '') {
  if (!/^CVE-\d{4}-\d{4,7}$/.test(cve)) throw new Error('Bad CVE id');
  const c = { cve, sources: [], items: [], mentions: 0, firstSeen: Date.now() };
  const [info, ep, kev] = await Promise.all([cveInfo(cve, 36e5), epss([cve]), getPage(FEEDS.find(f => f.kind === 'kev').url, { timeout: 12000, fresh: 600e3 }).then(JSON.parse).catch(() => ({}))]);
  applyInfo(c, info);
  if (ep[cve]) { c.epss = ep[cve].epss; c.epssPct = ep[cve].pct; }
  const k = (kev.vulnerabilities || []).find(v => v.cveID === cve);
  if (k) Object.assign(c, { kev: true, kevDate: k.dateAdded, ransomware: k.knownRansomwareCampaignUse, kevAction: k.requiredAction });
  score(c);
  c.families = families(c, ctxText);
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
  const iocs = cleanIocs(extractIocs(text, u.hostname)), cves = extractCves(text).slice(0, 60);
  return { link: u.href, title: title || u.hostname, cves, iocs, iocCount: iocCount(iocs), hunts: H.matchHunts(title, text.slice(0, 1500), text), techs: [...new Set(text.match(/\bT1\d{3}(?:\.\d{3})?\b/g) || [])].slice(0, 40), text: text.slice(0, 60000) };
}

module.exports = { storyOf, aiTags, aiKql: H.aiKql, iocKql: KQL.iocKql, cveKql: H.cveKql, storyKql: H.storyKql, cleanIocs, families, templatePaths, loadCveCache, exportCveCache, cveCacheNew: () => cveNew, AU_RE, AU_COUNTRY, _h: { clip, tidy, liveWatcher, tidySummary, get, htmlToText, tag, decodeEnt, cveRecord, parseRss, parseDate, hashId, iocCount }, build, article, cveDetail, extractIocs, extractCves, cleanWatcher, extractActors, WATCHER, FEEDS, ARTICLE_HOSTS };
