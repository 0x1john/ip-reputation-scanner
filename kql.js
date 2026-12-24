/* kql.js – indicators and hunting KQL: one source of truth for the page (window.KQL) and the server (require('./kql')).
 *
 * How a query is made: every hunt is a list of "legs". One leg reads one table, keeps only the suspicious rows and ends in the
 * same projection, so ANY mix of legs joins into ONE query that always returns the same columns:
 *   Severity, Section, Host, Account, IP, Indicator, Events, FirstSeen, LastSeen, Technique, Detail
 * Severity is decided per event (R: 1 High, 2 Medium, 3 Low, 4 Info), then the worst one wins.
 *
 * KQL facts this file relies on (Microsoft docs):
 *   - union isfuzzy=true skips a missing TABLE, but a missing COLUMN still breaks the whole query → optional columns use column_ifexists().
 *   - has / has_any use the term index only up to 128 values → longer domain lists are matched on the extracted host instead.
 * KQL text is written with String.raw (K`…`) so a backslash in a KQL regex is exactly one backslash here. */
(function (root, make) {
  const api = make();
  if (typeof module === 'object' && module.exports) module.exports = api; else root.KQL = api;
})(typeof self !== 'undefined' ? self : this, function () {
'use strict';
const K = String.raw;
const uniq = a => [...new Set(a)];
const oneLine = s => String(s == null ? '' : s).replace(/[\r\n\u0085\u2028\u2029\t]+/g, ' ').replace(/ {2,}/g, ' ').trim(); // safe inside a // comment

// ═════════════════════════════ indicators
const suffixIn = (host, set) => { for (let h = host; h.includes('.'); h = h.slice(h.indexOf('.') + 1)) if (set.has(h)) return h; return ''; };
const words = s => new Set(s.trim().split(/\s+/));
// Never an IOC by themselves: vendors, reference sites, security publishers, connectivity checks.
const BENIGN = words(`microsoft.com microsoftonline.com windows.com windowsupdate.com office.com office365.com office.net live.com outlook.com msn.com bing.com msftconnecttest.com
 msauth.net azure.com visualstudio.com google.com gstatic.com googleapis.com googletagmanager.com google-analytics.com googleusercontent.com youtube.com android.com chrome.com chromium.org
 apple.com icloud.com mozilla.org mozilla.com firefox.com adobe.com oracle.com java.com ibm.com cloudflare.com akamai.com akamaiedge.net fastly.net cloudflare-dns.com amazon.com
 fortinet.com fortiguard.com cisco.com paloaltonetworks.com ivanti.com citrix.com sonicwall.com vmware.com broadcom.com sap.com atlassian.com redhat.com ubuntu.com debian.org apache.org
 openai.com anthropic.com claude.ai chatgpt.com virustotal.com mitre.org nist.gov cisa.gov ic3.gov fbi.gov ncsc.gov.uk cyber.gov.au first.org cve.org owasp.org w3.org schema.org wikipedia.org
 example.com example.org example.net localhost.localdomain securelist.com kaspersky.com talosintelligence.com crowdstrike.com mandiant.com sentinelone.com sophos.com trendmicro.com eset.com
 welivesecurity.com proofpoint.com huntress.com rapid7.com watchtowr.com elastic.co splunk.com zscaler.com checkpoint.com symantec.com mcafee.com trellix.com bitdefender.com malwarebytes.com avast.com
 bleepingcomputer.com thehackernews.com krebsonsecurity.com darkreading.com securityweek.com therecord.media helpnetsecurity.com thedfirreport.com embracethered.com itnews.com.au any.run abuse.ch
 shodan.io censys.io urlscan.io abuseipdb.com alienvault.com hybrid-analysis.com joesandbox.com tria.ge ransomware.live letsencrypt.org digicert.com sectigo.com verisign.com globalsign.com
 wordpress.org jquery.com jsdelivr.net unpkg.com stackoverflow.com ycombinator.com arxiv.org substack.com`);
// Same host for every customer: only the full URL is an IOC, never the host.
const SHARED = words(`github.com raw.githubusercontent.com gist.githubusercontent.com objects.githubusercontent.com githubusercontent.com gitlab.com bitbucket.org sourceforge.net codeberg.org
 pastebin.com paste.ee pastes.io rentry.co rentry.org hastebin.com controlc.com dpaste.com dpaste.org justpaste.it t.me telegram.me telegram.org telegra.ph discord.com discord.gg discordapp.com discordapp.net
 slack.com dropbox.com dropboxusercontent.com drive.google.com docs.google.com sites.google.com script.google.com calendar.google.com lh3.googleusercontent.com storage.googleapis.com firebasestorage.googleapis.com
 forms.gle onedrive.live.com 1drv.ms forms.office.com mega.nz mega.io mediafire.com wetransfer.com we.tl transfer.sh temp.sh file.io gofile.io catbox.moe pixeldrain.com sendspace.com 4sync.com box.com
 steamcommunity.com npmjs.com npmjs.org pypi.org pythonhosted.org nuget.org crates.io rubygems.org hub.docker.com docker.io huggingface.co medium.com notion.so trello.com reddit.com twitter.com x.com
 facebook.com instagram.com linkedin.com tiktok.com whatsapp.com wa.me vk.com pinterest.com bit.ly tinyurl.com is.gd cutt.ly t.co rb.gy shorturl.at rebrand.ly ipfs.io archive.org archive.ph
 ipify.org ifconfig.me ip-api.com ipinfo.io icanhazip.com ipecho.net checkip.amazonaws.com checkip.dyndns.org webhook.site canva.com figma.com docusign.net docusign.com marketplace.visualstudio.com open-vsx.org
 login.windows.net graph.windows.net management.core.windows.net dns.google s3.amazonaws.com`);
// Every customer gets a sub-domain: the bare suffix is not an IOC, bad-name.suffix is.
const TENANT = words(`workers.dev pages.dev r2.dev trycloudflare.com cloudflare-ipfs.com ngrok.io ngrok-free.app ngrok-free.dev ngrok.app ngrok.dev loca.lt lhr.life serveo.net localhost.run tunnelmole.net devtunnels.ms ts.net
 vercel.app netlify.app github.io gitlab.io web.app firebaseapp.com herokuapp.com onrender.com railway.app fly.dev deno.dev glitch.me repl.co replit.app surge.sh lovable.app bolt.host azurewebsites.net azurefd.net
 azurestaticapps.net azureedge.net cloudapp.azure.com cloudapp.net trafficmanager.net blob.core.windows.net web.core.windows.net file.core.windows.net core.windows.net amazonaws.com cloudfront.net awsapps.com
 appspot.com run.app a.run.app myqcloud.com aliyuncs.com tencentscf.com digitaloceanspaces.com ondigitalocean.app backblazeb2.com duckdns.org no-ip.org no-ip.com ddns.net hopto.org zapto.org sytes.net myftp.org
 servehttp.com serveftp.com dynu.net dynv6.net freemyip.com dpdns.org blogspot.com wordpress.com weebly.com wixsite.com wix.com webflow.io gitbook.io notion.site myshopify.com sharepoint.com pipedream.net
 supabase.co zendesk.com freshdesk.com hubspotpagebuilder.com godaddysites.com square.site jimdofree.com`);
/** ioc | shared (only the full URL counts) | benign */
function hostClass(host) {
  const h = String(host || '').toLowerCase().replace(/\.$/, '');
  if (/^s3[.-][\w.-]*amazonaws\.com$/.test(h)) return 'shared';
  if (suffixIn(h, SHARED)) return 'shared';
  const t = suffixIn(h, TENANT);
  if (t) return h === t ? 'shared' : 'ioc';
  return suffixIn(h, BENIGN) ? 'benign' : 'ioc';
}
const RESOLVERS = words(`1.1.1.1 1.0.0.1 1.1.1.2 1.0.0.2 1.1.1.3 8.8.8.8 8.8.4.4 9.9.9.9 9.9.9.10 149.112.112.112 208.67.222.222 208.67.220.220 4.2.2.1 4.2.2.2 4.2.2.3 4.2.2.4 64.6.64.6 64.6.65.6
 94.140.14.14 94.140.15.15 76.76.2.0 76.76.10.0 185.228.168.9 185.228.169.9 8.26.56.26 8.20.247.20 114.114.114.114 223.5.5.5 223.6.6.6 119.29.29.29 77.88.8.8`);
/** public | private | reserved (documentation, benchmark, multicast…) | resolver | invalid */
function ipv4Class(ip) {
  const p = String(ip).split('.');
  if (p.length !== 4 || p.some(x => !/^\d{1,3}$/.test(x) || +x > 255)) return 'invalid';
  const [a, b, c] = p.map(Number);
  if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127)) return 'private';
  if (a === 0 || a === 127 || a >= 224 || (a === 169 && b === 254) || (a === 192 && b === 0 && (c === 0 || c === 2)) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113)
    || (a === 198 && (b === 18 || b === 19)) || (a === 192 && b === 88 && c === 99)) return 'reserved';
  return RESOLVERS.has(p.map(Number).join('.')) ? 'resolver' : 'public';
}
const publicIPv4 = ip => ipv4Class(ip) === 'public';
/** Canonical public IPv6 (as Defender / Entra write it) or ''. */
function publicIPv6(s) {
  s = String(s).toLowerCase();
  if (!/^[0-9a-f:]{3,39}$/.test(s) || (s.match(/::/g) || []).length > 1 || /:::/.test(s) || (/^:[^:]/.test(s)) || /[^:]:$/.test(s)) return '';
  const [l, r] = s.split('::');
  const L = l ? l.split(':') : [], Rr = r ? r.split(':') : [];
  if ([...L, ...Rr].some(x => !/^[0-9a-f]{1,4}$/.test(x))) return '';
  if (r === undefined ? L.length !== 8 : L.length + Rr.length > 7) return '';
  const g = r === undefined ? L : [...L, ...Array(8 - L.length - Rr.length).fill('0'), ...Rr];
  const n = g.map(x => parseInt(x, 16));
  if ((n[0] & 0xe000) !== 0x2000 || (n[0] === 0x2001 && n[1] === 0xdb8)) return ''; // only global unicast 2000::/3, not documentation
  let best = [-1, 0];
  for (let i = 0; i < 8; i++) { let j = i; while (j < 8 && n[j] === 0) j++; if (j - i > best[1]) best = [i, j - i]; if (j > i) i = j; }
  const hex = n.map(x => x.toString(16));
  return best[1] > 1 ? `${hex.slice(0, best[0]).join(':')}::${hex.slice(best[0] + best[1]).join(':')}` : hex.join(':');
}

const DEFANGED = /\[\.\]|\(\.\)|\{\.\}|\[\.|\.\]|\[dot\]|\(dot\)|\{dot\}|\bhxxps?\b|\[:\]|\[:\/\/\]?|\[\/\/\]|\[@\]|\[at\]/i;
const refang = s => String(s)
  .replace(/\[:\/\/\]|\[:\/\/|:\[\/\/\]|\[:\]\/\//g, '://').replace(/\[:\]/g, ':')
  .replace(/\bh(?:xx|\*\*)p(s?)/gi, 'http$1')
  .replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\}/gi, '.').replace(/\[\.|\.\]/g, '.')
  .replace(/\[@\]|\[at\]|\(at\)/gi, '@');
const urlHost = u => { const m = /^(?:[a-z][a-z0-9+.-]*:\/\/)?(?:[^/@?#\s]*@)?([^/:?#\s]+)/i.exec(String(u)); return m ? m[1].toLowerCase().replace(/\.$/, '') : ''; };

const GTLDS = words(`com net org info biz io co me tv cc ws xyz top site online club shop store live app dev cloud space fun icu buzz work tech pro vip lol cyou rest bar link click host website press life world
 today email digital network services solutions agency group center zone one blog news media page win bid stream download review monster sbs cfd quest skin hair beauty mom autos boats homes asia mobi name tel
 jobs travel edu gov mil onion su bond run tools finance best fit help support company games software systems technology express pics makeup forum ink rocks guru social chat photos exchange cash money fund
 trade market men loan date racing party science faith accountant cricket guide bio lat int arpa`);
const FILE_TLDS = words('exe dll zip rar ps1 js vbs bat lnk iso msi doc docx xls xlsx pdf txt log py sh jar png jpg gif svg aspx php jsp html htm json xml dat tmp bin sys cfg ini hta one cmd rs go so md mov java app config');
const HOST_RE = /^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+([a-z]{2,24}|xn--[a-z0-9-]{2,59})$/;
const EMPTY_HASHES = words('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 da39a3ee5e6b4b0d3255bfef95601890afd80709 d41d8cd98f00b204e9800998ecf8427e');
const CHAIN_WORDS = /\b(?:tx(?:id|n|s)?|transactions?|wallets?|smart contracts?|contract address|etherscan|bscscan|ethereum|bitcoin|solana|tron|blockchain|EtherHiding)\b/i;
const HASH_WORDS = /\b(?:sha-?256|sha-?1|md5|file ?hash(?:es)?|hashes|samples?|payloads?)\b/i;

/** Indicators in a text.
 *  strict (default, for articles): network indicators only from defanged tokens – authors defang real IOCs, so almost no false positives.
 *  loose (for text the analyst pastes): plain IPs / domains / URLs count too, CIDR ranges and sender addresses are kept, and `ignored` says what was dropped and why. */
function extractIocs(text, sourceHost = '', { loose = false, max = 300 } = {}) {
  text = String(text || '');
  const res = { ips: new Set(), ip6: new Set(), cidrs: new Set(), domains: new Set(), urls: new Set(), emails: new Set(), sha256: new Set(), sha1: new Set(), md5: new Set() };
  const ignored = new Map();
  const drop = (v, why) => { if (loose && ignored.size < 200) ignored.set(v, why); };
  const own = String(sourceHost).toLowerCase().split('.').slice(-2).join('.');
  const addHost = (h, defanged) => {
    const m = HOST_RE.exec(h); if (!m) return false;
    const tld = m[1], known = GTLDS.has(tld) || /^[a-z]{2}$/.test(tld) || tld.startsWith('xn--');
    if (!defanged && (!known || FILE_TLDS.has(tld))) return false;
    if (own && (h === own || h.endsWith('.' + own))) return false;
    const c = hostClass(h);
    if (c === 'ioc') { res.domains.add(h); return true; }
    drop(h, c === 'shared' ? 'shared service – only a full URL counts' : 'well-known legitimate site');
    return false;
  };
  for (const raw of text.split(/[\s<>"'`,;|]+/)) {
    if (raw.length < 4 || raw.length > 2500) continue;
    const defanged = DEFANGED.test(raw);
    if (!defanged && !loose) continue;
    const t = (defanged ? refang(raw) : raw).replace(/^[.,:()[\]{}*_=-]+|[.,:()[\]{}*_=!?]+$/g, '');
    const url = /\b(?:https?|ftps?|tcp|udp|ldaps?|wss?):\/\/[^\s"'<>\])}]+/i.exec(t);
    if (url) {
      const u = url[0].replace(/[.,;:!?]+$/, ''), h = urlHost(u);
      if (ipv4Class(h) !== 'invalid') {
        if (publicIPv4(h)) { res.ips.add(h); if (/^(?:https?|ftps?):/i.test(u)) res.urls.add(u); } else drop(h, 'not a public address');
      } else if (/^https?:/i.test(u) && hostClass(h) === 'shared') {
        if (/^https?:\/\/[^/]+\/[^\s]{3,}/i.test(u) && !(own && h.endsWith(own))) res.urls.add(u); else drop(h, 'shared service – only a full URL counts');
      } else if (addHost(h, true) && /^(?:https?|ftps?):/i.test(u)) res.urls.add(u);
      continue;
    }
    if (t.includes('@')) { // in an article a defanged e-mail is usually the author's contact
      const m = /^([\w.+-]{1,64})@([a-z0-9.-]+\.[a-z]{2,24})$/i.exec(t);
      if (loose && m) { const h = m[2].toLowerCase(); res.emails.add(`${m[1].toLowerCase()}@${h}`); }
      continue;
    }
    const net = /^((?:\d{1,3}\.){3}\d{1,3})(?:\/(\d{1,2}))?(?::\d{1,5})?(?:\/.*)?$/.exec(t);
    if (net) {
      const c = ipv4Class(net[1]), bits = net[2] ? +net[2] : 32;
      if (c === 'public' || (c === 'resolver' && bits < 32)) { if (bits >= 8 && bits < 32) res.cidrs.add(`${net[1]}/${bits}`); else if (bits === 32) res.ips.add(net[1]); }
      else if (c !== 'invalid') drop(net[1], c === 'resolver' ? 'public DNS resolver' : 'not a public address');
      continue;
    }
    if ((t.match(/:/g) || []).length >= 2) { const v6 = publicIPv6(t.replace(/^\[|\].*$/g, '').replace(/\/\d{1,3}$/, '')); if (v6) { res.ip6.add(v6); continue; } }
    const h = t.toLowerCase().split(/[/:?#]/)[0].replace(/\\.*$/, '');
    if (h.includes('.')) addHost(h, defanged);
  }
  // hashes: anywhere in the text, but not blockchain values, git commits, image digests, JA3 / imphash
  const chain = !loose && (text.match(/\b0x[0-9a-fA-F]{40,64}\b/g) || []).length >= 1 && CHAIN_WORDS.test(text) && !HASH_WORDS.test(text);
  if (!chain) for (const [k, n] of [['sha256', 64], ['sha1', 40], ['md5', 32]]) {
    for (const m of text.matchAll(new RegExp(`(?<![0-9a-zA-Z])[0-9a-fA-F]{${n}}(?![0-9a-zA-Z])`, 'g'))) {
      const v = m[0].toLowerCase(), pre = text.slice(Math.max(0, m.index - 60), m.index);
      if (EMPTY_HASHES.has(v) || !/[a-f]/.test(v) || !/\d/.test(v)) continue;
      if (!loose && (/(?:commit|tree|blob|@sha256:|\bdigest)\W{0,3}$/i.test(pre) || /\b(?:ja3s?|ja4\w?|jarm|imp-?hash|tlsh|thumbprint|serial(?: number)?)\W{0,12}$/i.test(pre))) continue;
      if (!loose && /\b(?:tx(?:id|n|s)?|transaction|wallet|contract|address)\b[^.\n]{0,30}$/i.test(pre) && !HASH_WORDS.test(pre)) continue;
      res[k].add(v);
    }
  }
  const out = {};
  for (const [k, v] of Object.entries(res)) if (v.size) out[k] = [...v].slice(0, max);
  if (loose) Object.defineProperty(out, 'ignored', { value: [...ignored].map(([v, why]) => ({ v, why })), enumerable: false });
  return out;
}
const CVE_RE = /\bCVE[\s\-‐-—_]?(\d{4})[\s\-‐-—_](\d{4,7})\b(?!\s?\[?(?:…|\.{3}))/gi; // not one that was cut off by "…": the rest of the number is missing
const extractCves = text => uniq([...String(text || '').matchAll(CVE_RE)].map(m => `CVE-${m[1]}-${m[2]}`));
const IOC_KEYS = ['ips', 'ip6', 'cidrs', 'domains', 'urls', 'emails', 'sha256', 'sha1', 'md5'];
const iocCount = i => IOC_KEYS.reduce((a, k) => a + ((i && i[k]) || []).length, 0);
/** Drop what should never be hunted (also cleans IOCs stored by older versions). */
function cleanIocs(i) {
  const out = {}, src = i || {};
  for (const k of [...IOC_KEYS, 'userAgents']) {
    let v = uniq((src[k] || []).map(x => String(x).trim()).filter(Boolean));
    if (k === 'ips') v = v.filter(publicIPv4);
    if (k === 'ip6') v = uniq(v.map(publicIPv6).filter(Boolean));
    if (k === 'domains') v = uniq(v.map(x => x.toLowerCase())).filter(h => HOST_RE.test(h) && hostClass(h) === 'ioc');
    if (k === 'urls') v = v.filter(u => /^(?:https?|ftps?):\/\//i.test(u) && hostClass(urlHost(u)) !== 'benign' && !(hostClass(urlHost(u)) === 'shared' && !/^\w+:\/\/[^/]+\/.{3,}/.test(u)));
    if (/^(sha|md5)/.test(k)) v = uniq(v.map(x => x.toLowerCase())).filter(x => !EMPTY_HASHES.has(x));
    if (v.length) out[k] = v;
  }
  return out;
}

// ═════════════════════════════ query building
const q = s => JSON.stringify(String(s)).replace(/[\u007f-\u009f\u2028\u2029]/g, c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
const list = a => `dynamic([${a.map(q).join(',')}])`;
const wrapList = (a, width = 150) => { // long lists on several lines, so the query stays readable
  const s = a.map(q); if (s.join(',').length <= width) return `dynamic([${s.join(',')}])`;
  const rows = []; let row = '';
  for (const x of s) { if (row && row.length + x.length > width) { rows.push(row); row = ''; } row += (row ? ',' : '') + x; }
  rows.push(row); return `dynamic([\n  ${rows.join(',\n  ')}])`;
};
const inList = a => `(${a.map(q).join(', ')})`;
const or = a => a.filter(Boolean).join(' or ');

// What each table contributes when a leg does not say otherwise.
const signin = { acct: 'UserPrincipalName', ip: 'IPAddress', ind: 'AppDisplayName', info: K`strcat(AppDisplayName, " | result ", ResultType, " | ", Location, " | ", UserAgent)` };
const BY_TABLE = {
  DeviceProcessEvents: { host: 'DeviceName', acct: 'AccountName', ind: 'FileName', info: K`strcat(InitiatingProcessFileName, " > ", ProcessCommandLine)` },
  DeviceNetworkEvents: { host: 'DeviceName', acct: 'InitiatingProcessAccountName', ip: 'RemoteIP', ind: 'coalesce(RemoteUrl, RemoteIP)', info: K`strcat(InitiatingProcessFileName, " > ", RemoteUrl, " ", RemoteIP, ":", RemotePort, " ", ActionType)` },
  DeviceFileEvents: { host: 'DeviceName', acct: 'InitiatingProcessAccountName', ind: 'FileName', info: K`strcat(InitiatingProcessFileName, " ", ActionType, " ", FolderPath)` },
  DeviceEvents: { host: 'DeviceName', acct: 'InitiatingProcessAccountName', ind: 'ActionType', info: K`strcat(ActionType, " | ", InitiatingProcessFileName, " | ", FolderPath, " ", FileName)` },
  DeviceRegistryEvents: { host: 'DeviceName', acct: 'InitiatingProcessAccountName', ind: 'RegistryValueName', info: K`strcat(InitiatingProcessFileName, " set ", RegistryKey, " ", RegistryValueName, " = ", RegistryValueData)` },
  DeviceImageLoadEvents: { host: 'DeviceName', acct: 'InitiatingProcessAccountName', ind: 'FileName', info: K`strcat(InitiatingProcessFileName, " loaded ", FolderPath)` },
  DeviceLogonEvents: { host: 'DeviceName', acct: 'AccountName', ip: 'RemoteIP', ind: 'LogonType', info: K`strcat(ActionType, " ", LogonType, " ", AccountDomain, "\\", AccountName, " from ", RemoteDeviceName, " ", RemoteIP)` },
  SecurityEvent: { host: 'Computer', acct: 'Account', info: 'Activity' },
  SigninLogs: signin, AADNonInteractiveUserSignInLogs: signin,
  AADServicePrincipalSignInLogs: { acct: 'ServicePrincipalName', ip: 'IPAddress', ind: 'ResourceDisplayName', info: K`strcat(ServicePrincipalName, " > ", ResourceDisplayName, " | result ", ResultType, " | ", Location)` },
  AuditLogs: { acct: 'coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))', ip: 'tostring(InitiatedBy.user.ipAddress)', ind: 'OperationName',
    info: K`strcat(OperationName, " > ", coalesce(tostring(TargetResources[0].userPrincipalName), tostring(TargetResources[0].displayName)), " | ", Result)` },
  OfficeActivity: { acct: 'UserId', ip: K`coalesce(extract(@"(\d{1,3}(?:\.\d{1,3}){3})", 1, ClientIP), ClientIP)`, ind: 'Operation', info: K`strcat(OfficeWorkload, " ", Operation, " ", OfficeObjectId)` },
  CloudAppEvents: { acct: 'coalesce(AccountDisplayName, AccountId)', ip: 'IPAddress', ind: 'Application', info: K`strcat(Application, " | ", ActionType, " | ", ObjectName)` },
  AzureActivity: { acct: 'Caller', ip: 'CallerIpAddress', ind: 'OperationNameValue', info: K`strcat(OperationNameValue, " | ", _ResourceId)` },
  EmailEvents: { acct: 'RecipientEmailAddress', ip: 'SenderIPv4', ind: 'SenderFromDomain', info: K`strcat(SenderFromAddress, " | ", Subject, " | ", DeliveryAction, " ", LatestDeliveryLocation)` },
  UrlClickEvents: { acct: 'AccountUpn', ip: 'IPAddress', ind: 'Url', info: K`strcat(ActionType, " ", Url, " | ", ThreatTypes, " ", Workload)` },
  W3CIISLog: { host: 'Computer', acct: 'iff(csUserName == "-", "", csUserName)', ip: 'cIP', ind: 'csUriStem', info: K`strcat(csMethod, " ", csHost, csUriStem, iff(csUriQuery == "-", "", strcat("?", csUriQuery)), " > ", scStatus, " | ", csUserAgent)` },
  CloudflareV2_CL: { host: 'ClientRequestHost', ip: 'ClientIP', ind: 'ClientRequestPath', info: K`strcat(ClientRequestMethod, " ", ClientRequestHost, ClientRequestURI, " > ", EdgeResponseStatus, " | ", ClientRequestUserAgent)` },
  CommonSecurityLog: { host: 'coalesce(DeviceName, Computer)', acct: 'coalesce(SourceUserName, DestinationUserName)', ip: 'SourceIP', ind: 'Activity', info: K`strcat(Activity, " | ", SourceIP, " > ", DestinationIP, ":", DestinationPort, " ", DeviceAction)` },
  Syslog: { host: 'Computer', ind: 'ProcessName', info: 'SyslogMessage' },
  DnsEvents: { host: 'ClientIP', ind: 'Name', info: K`strcat(Name, " > ", IPAddresses, " | DNS server ", Computer)` },
  SecurityAlert: { host: 'CompromisedEntity', ind: 'AlertName', info: K`strcat(ProductName, ": ", AlertName, " (", AlertSeverity, ")")` },
  IdentityLogonEvents: { host: 'DeviceName', acct: 'AccountUpn', ip: 'IPAddress', ind: 'Protocol', info: K`strcat(ActionType, " ", Protocol, " ", LogonType, " to ", DestinationDeviceName)` },
};
/** One leg. sec / tech / r starting with "=" are KQL expressions. cols: host, acct, ip, ind, info, agg (body already made Until and N), noTime, need[], also[] (other tables), hunt (not for rules), ext (in a rule only when its table was picked). */
const L = (t, sec, tech, r, body, cols = {}) => ({ t, sec, tech, r, body: body.trim(), ...(BY_TABLE[t] || {}), ...cols });
const val = v => (typeof v === 'number' ? String(v) : v[0] === '=' ? v.slice(1) : q(v));
function legText(l) {
  const c = [l.noTime ? 'TimeGenerated = now()' : 'TimeGenerated'];
  if (l.agg) c.push('Until', 'N');
  c.push(`R = ${val(l.r)}`, `Section = ${val(l.sec)}`, `Technique = ${val(l.tech)}`);
  for (const [k, name] of [['host', 'Host'], ['acct', 'Account'], ['ip', 'IP'], ['ind', 'Indicator'], ['info', 'Info']]) if (l[k]) c.push(l[k] === name ? name : `${name} = ${l[k]}`);
  return `(${l.t}${l.noTime ? '' : ` | where TimeGenerated > ago(${l.since || 'lookback'})`}\n${l.body ? l.body + '\n' : ''}| project ${c.join(', ')})`;
}

// Shared definitions. A leg names the ones it needs; the query contains each only once.
const LETS = {
  isPublic: K`let isPublic = (ip:string) { isnotempty(ip) and ip !in ("-", "::1") and not(ip startswith "127." or ip startswith "169.254.")
  and coalesce(ipv4_is_private(ip), ip startswith "fe80:" or ip startswith "fc" or ip startswith "fd") == false };`,
  lolbins: `let lolbins = ${list(['cmd.exe', 'powershell.exe', 'pwsh.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe', 'certutil.exe', 'bitsadmin.exe', 'msbuild.exe', 'installutil.exe', 'regasm.exe', 'msiexec.exe', 'curl.exe', 'wget.exe', 'hh.exe', 'forfiles.exe'])};`,
  userPaths: K`let userPaths = dynamic(["\\AppData\\","\\Temp\\","\\Users\\Public\\","\\ProgramData\\","\\Downloads\\","\\Desktop\\","\\PerfLogs\\","\\$Recycle.Bin\\","\\Windows\\Tasks\\","\\Windows\\Tracing\\"]);`,
  // web attack payloads, from the tuned IIS rules
  webAttack: K`let webAttack = (u:string) { case(
  u matches regex @"(?i)\$\{(jndi|lower:|upper:|env:|::-|\$\{)", "Log4Shell",
  u matches regex @"(?i)(httpcontext\.current|system\.environment|response\.(write|appendheader)|server\.execute|processstartinfo|<%|\beval\s*\(|php://(input|filter)|base64_decode\s*\()", "Code injection",
  u matches regex @"(?i)(\.\./|\.\.\\|%2e%2e|%252e|\.\.;/)", "Path traversal",
  u matches regex @"(?i)(union(\s|/\*.*?\*/)+(all\s+)?select|'\s*or\s*'?\d+'?\s*=\s*'?\d|\bor\s+1\s*=\s*1|\bsleep\s*\(\s*\d|waitfor\s+delay|xp_cmdshell|information_schema|benchmark\s*\()", "SQL injection",
  u matches regex @"(?i)(cmd(\.exe)?\s*/c|powershell|/bin/(ba)?sh|certutil|(;|\||&&)\s*(id|whoami|uname(\s+-a)?|ls(\s+-\w+)?|cat\s+/\S+)\s*(;|\||&|$)|\bnc\s+-e|wget\s+http|curl\s+http|/dev/tcp/)", "Command injection",
  u matches regex @"(?i)(/etc/passwd|win\.ini|boot\.ini|/proc/self/environ)", "OS file read",
  u matches regex @"(?i)[?&](cmd|exec|command|execute|shell)=", "Web shell parameter",
  u matches regex @"(?i)(<script|javascript:|onerror\s*=|<svg|document\.cookie)", "XSS", "") };`,
  // FortiGate log ID: native CEF has 5 digits (32001), FortiAnalyzer 10 (0100032001)
  fgId: K`let fgId = (id:string) { toint(extract(@"(\d{5})$", 1, id)) };`,
};
const SKELETON = '(datatable(TimeGenerated:datetime, Until:datetime, N:long, R:long, Section:string, Technique:string, Host:string, Account:string, IP:string, Indicator:string, Info:string)[])';
const COLUMNS = ['Severity', 'Section', 'Host', 'Account', 'IP', 'Indicator', 'Events', 'FirstSeen', 'LastSeen', 'Technique', 'Detail'];
const RULE_LIMIT = 10000; // characters in a Sentinel analytics rule

/** Join legs into one query. opt: { rule, lookback, tables (only these), exclude:{ips,hosts,accounts} } */
function assemble({ title, notes = [], lets = [], legs, opt = {}, join = '', cols = [] }) {
  const rule = !!opt.rule, only = opt.tables && opt.tables.length ? new Set(opt.tables) : null;
  const seen = new Set();
  const use = legs.filter(l => (!rule || (!l.hunt && (!l.ext || (only && only.has(l.t))))) && (!only || [l.t, ...(l.also || [])].every(t => only.has(t) || t === 'live'))).filter(l => { const k = legText(l); if (seen.has(k)) return false; seen.add(k); return true; });
  if (!use.length) return '';
  const need = uniq(use.flatMap(l => l.need || []));
  const lb = String(opt.lookback || (rule ? '1h' : '7d'));
  const ex = opt.exclude || {}, skip = [], where = [];
  const nets = (ex.ips || []).filter(x => /^[\d.]+(\/\d{1,2})?$/.test(x)), hosts = (ex.hosts || []).filter(Boolean), accts = (ex.accounts || []).filter(Boolean);
  if (nets.length) { skip.push(`let skipIPs = ${wrapList(nets)};`); where.push('coalesce(ipv4_is_in_any_range(IP, skipIPs), false) == false'); }
  if (hosts.length) { skip.push(`let skipHosts = ${wrapList(hosts)};`); where.push('Host !in~ (skipHosts) and tostring(split(Host, ".")[0]) !in~ (skipHosts)'); }
  if (accts.length) { skip.push(`let skipAccounts = ${wrapList(accts)};`); where.push('Account !in~ (skipAccounts)'); }
  return [
    `// ${oneLine(title)}`, ...notes.filter(Boolean).map(n => `// ${oneLine(n)}`),
    `let lookback = ${lb};${rule ? '' : '      // analytics rule: 1h'}`,
    ...lets.filter(Boolean), ...need.map(n => LETS[n]).filter(Boolean), ...skip,
    'union isfuzzy=true   // tables you do not have are skipped', [SKELETON, ...use.map(legText)].join(',\n'),
    ...(where.length ? [`| where ${where.join(' and ')}`] : []),
    '| summarize Events = sum(coalesce(N, 1)), FirstSeen = min(TimeGenerated), LastSeen = max(coalesce(Until, TimeGenerated)), Rank = min(R), Detail = make_set(substring(Info, 0, 400), 8)',
    '    by Section, Technique, Host, Account, IP, Indicator',
    ...(join ? [join] : []),
    '| extend Severity = case(Rank <= 1, "High", Rank == 2, "Medium", Rank == 3, "Low", "Informational")',
    '| sort by Rank asc, Events desc',
    `| project ${[...COLUMNS, ...cols].join(', ')}`,
  ].join('\n');
}

// ═════════════════════════════ IOC hunts
const BLOCKED = '("deny", "denied", "block", "blocked", "drop", "dropped", "reject", "rejected", "reset", "reset_client", "reset_server", "prevent")';
/** Legs that look for iocIPs / iocRanges / iocDomains / iocUrls / iocHashes / iocUAs / iocMails. h says which lists exist; h.many = domain list too long for has_any. */
function iocLegs(h) {
  const out = [], A = (...a) => out.push(L(...a));
  const ipIn = c => or([h.ip && `${c} in (iocIPs)`, h.range && `ipv4_is_in_any_range(${c}, iocRanges)`]);
  const ipMapped = c => or([h.ip && K`${c} in (iocIPs) or (${c} startswith "::ffff:" and substring(${c}, 7) in (iocIPs))`, h.range && `ipv4_is_in_any_range(${c}, iocRanges)`]);
  const host = c => or([h.dom && (h.many ? `isnotempty(${c})` : `${c} has_any (iocDomains)`), h.url && `${c} has_any (iocUrls)`]);
  const ua = c => h.ua && `${c} has_any (iocUAs)`;
  const hash = (cols = ['SHA256', 'SHA1', 'MD5']) => cols.filter(c => h[c.toLowerCase()]);
  const hashIn = cols => or(hash(cols).map(c => `${c} in (iocHashes)`));
  const hashOf = cols => { const c = hash(cols); return c.length === 1 ? c[0] : `case(${c.slice(0, -1).map(x => `${x} in (iocHashes), ${x}`).join(', ')}, ${c[c.length - 1]})`; };
  const IP = h.ip || h.range, NAME = h.dom || h.url, HASH = h.sha256 || h.sha1 || h.md5;
  const pick = (...a) => { const x = a.filter(Boolean); return x.length > 1 ? `coalesce(${x.join(', ')})` : x[0]; };
  const need = (...a) => a.filter(Boolean);
  const keep = '| where isnotempty(Ioc)';
  // ── endpoints
  if (IP || NAME) A('DeviceNetworkEvents', 'Endpoint connected to an IOC', 'T1071', '=iff(ActionType in ("ConnectionFailed", "ConnectionAttempt"), 2, 1)', K`
| where ${or([IP && ipMapped('RemoteIP'), NAME && host('RemoteUrl')])}
| extend Ioc = ${pick(IP && 'iocIp(RemoteIP)', NAME && 'iocHost(RemoteUrl)')} ${keep}`, { ind: 'Ioc', need: need(IP && 'iocIp', NAME && 'iocHost'), info: K`strcat(InitiatingProcessFileName, " ", ActionType, " ", RemoteUrl, " ", RemoteIP, ":", RemotePort, " | ", InitiatingProcessCommandLine)` });
  if (h.dom) A('DeviceEvents', 'Endpoint looked up an IOC domain (DNS)', 'T1071.004', 1, K`
| where ActionType == "DnsQueryResponse"${h.many ? '' : ' and AdditionalFields has_any (iocDomains)'}
| extend Q = tostring(parse_json(tostring(AdditionalFields)).DnsQueryString) | extend Ioc = iocHost(Q) ${keep}`, { ind: 'Ioc', need: ['iocHost'], info: K`strcat(InitiatingProcessFileName, " asked for ", Q)` });
  if (NAME || h.ip) A('DeviceProcessEvents', 'Command line contains an IOC', 'T1059', 1, K`
| where ${or([h.dom && !h.many && 'ProcessCommandLine has_any (iocDomains)', h.dom && h.many && 'ProcessCommandLine has_any ("http", "https")', h.url && 'ProcessCommandLine has_any (iocUrls)', h.ip && 'has_any_ipv4(ProcessCommandLine, iocIPs)'])}${h.many && h.dom ? K`
| extend Ioc = iocHost(extract(@"(https?://[^\s""']+)", 1, ProcessCommandLine)) ${keep}` : ''}`, h.many && h.dom ? { ind: 'Ioc', need: ['iocHost'] } : { need: [] });
  if (HASH) {
    A('DeviceProcessEvents', 'IOC file was executed', 'T1204.002', 1, `| where ${hashIn()}`, { ind: hashOf() });
    A('DeviceFileEvents', 'IOC file on disk', 'T1105', 2, `| where ${hashIn()}`, { ind: hashOf() });
    A('DeviceImageLoadEvents', 'IOC file loaded as DLL', 'T1574.001', 1, `| where ${hashIn()}`, { ind: hashOf() });
  }
  if (NAME) A('DeviceFileEvents', 'File downloaded from an IOC site', 'T1105', 1, K`
| where ${or([h.dom && (h.many ? 'isnotempty(FileOriginUrl)' : 'FileOriginUrl has_any (iocDomains) or FileOriginReferrerUrl has_any (iocDomains)'), h.url && 'FileOriginUrl has_any (iocUrls)'])}
| extend Ioc = coalesce(iocHost(FileOriginUrl), iocHost(FileOriginReferrerUrl)) ${keep}`, { ind: 'Ioc', need: ['iocHost'], info: K`strcat(InitiatingProcessFileName, " saved ", FolderPath, " from ", FileOriginUrl)` });
  if (h.ua) A('DeviceFileEvents', 'File name carries an attack marker', 'T1204.002', 2, '| where FileName has_any (iocUAs)');
  if (IP) A('DeviceLogonEvents', 'Device logon from an IOC IP', 'T1078', '=iff(ActionType == "LogonSuccess", 1, 2)', `| where ${ipMapped('RemoteIP')}`, { ind: 'iocIp(RemoteIP)', need: ['iocIp'] });
  // ── identity and cloud
  if (IP || h.ua) {
    for (const [t, name] of [['SigninLogs', 'Entra sign-in'], ['AADNonInteractiveUserSignInLogs', 'Entra background sign-in']])
      A(t, IP ? `${name} from an IOC` : `${name} with an attack user agent`, 'T1078.004', '=iff(ResultType == "0", 1, 2)', `| where ${or([IP && ipIn('IPAddress'), ua('UserAgent')])}`,
        { ind: IP && h.ua ? 'coalesce(iocIp(IPAddress), iocUa(UserAgent))' : IP ? 'iocIp(IPAddress)' : 'iocUa(UserAgent)', need: need(IP && 'iocIp', h.ua && 'iocUa') });
    A('CloudAppEvents', 'Cloud app activity from an IOC', 'T1078.004', 1, `| where ${or([IP && ipIn('IPAddress'), ua('UserAgent')])}`, { ind: IP ? 'IPAddress' : 'iocUa(UserAgent)', need: need(!IP && 'iocUa') });
  }
  if (IP) {
    A('AADServicePrincipalSignInLogs', 'App (service principal) sign-in from an IOC IP', 'T1078.004', '=iff(ResultType == "0", 1, 2)', `| where ${ipIn('IPAddress')}`, { ind: 'IPAddress', ext: true });
    A('AuditLogs', 'Directory change from an IOC IP', 'T1098', 1, `| extend Ip = tostring(InitiatedBy.user.ipAddress) | where ${ipIn('Ip')}`, { ip: 'Ip', ind: 'Ip', ext: true });
    A('OfficeActivity', 'Microsoft 365 activity from an IOC IP', 'T1114', 1, K`| where ${or([h.ip && 'has_any_ipv4(ClientIP, iocIPs)', h.range && 'isnotempty(ClientIP)'])}
| extend Ip = extract(@"(\d{1,3}(?:\.\d{1,3}){3})", 1, ClientIP) | where ${ipIn('Ip')}`, { ip: 'Ip', ind: 'Ip' });
    A('AzureActivity', 'Azure change from an IOC IP', 'T1078.004', 1, `| where ${ipIn('CallerIpAddress')}`, { ind: 'CallerIpAddress' });
    A('StorageBlobLogs', 'Azure storage access from an IOC IP', 'T1530', '=iff(StatusCode startswith "2", 1, 3)', `| extend Ip = tostring(split(CallerIpAddress, ":")[0]) | where ${ipIn('Ip')}`, { ext: true, host: 'AccountName', ip: 'Ip', ind: 'Ip', info: K`strcat(OperationName, " ", Uri, " ", StatusCode)` });
  }
  // ── e-mail
  if (IP || h.dom || h.mail) A('EmailEvents', 'E-mail from an IOC sender', 'T1566', '=iff(DeliveryAction == "Delivered", 1, 2)', K`
| where ${or([IP && ipIn('SenderIPv4'), h.dom && 'SenderFromDomain in~ (iocDomains) or SenderMailFromDomain in~ (iocDomains)', h.mail && 'SenderFromAddress in~ (iocMails) or SenderMailFromAddress in~ (iocMails)'])}`, { ind: IP && !h.dom && !h.mail ? 'SenderIPv4' : 'SenderFromAddress' });
  if (NAME) {
    A('EmailUrlInfo', 'E-mail carried an IOC link', 'T1566.002', 2, `| where ${or([h.dom && (h.many ? 'isnotempty(UrlDomain)' : 'UrlDomain has_any (iocDomains)'), h.url && 'Url has_any (iocUrls)'])}\n| extend Ioc = iocHost(Url) ${keep}`, { ind: 'Ioc', need: ['iocHost'], info: K`strcat(Url, " | message ", NetworkMessageId)` });
    A('UrlClickEvents', 'User clicked an IOC link', 'T1204.001', '=iff(ActionType == "ClickBlocked" and IsClickedThrough == false, 2, 1)', `| where ${host('Url')}\n| extend Ioc = iocHost(Url) ${keep}`, { ind: 'Ioc', need: ['iocHost'] });
  }
  if (h.sha256) A('EmailAttachmentInfo', 'E-mail attachment is an IOC file', 'T1566.001', 1, '| where SHA256 in (iocHashes)', { acct: 'RecipientEmailAddress', ind: 'SHA256', info: K`strcat(SenderFromAddress, " | ", FileName, " | ", ThreatNames)` });
  // ── network, web, servers
  if (IP || NAME) A('CommonSecurityLog', '=iff(isnotempty(DstIoc), "Firewall: internal host went to an IOC", "Firewall: IOC address came to you")', '=iff(isnotempty(DstIoc), "T1071", "T1190")',
    '=case(isnotempty(DstIoc) and not(Blocked), 1, isnotempty(DstIoc) or not(Blocked), 2, 3)', K`
| where ${or([IP && `${ipIn('DestinationIP')} or ${ipIn('SourceIP')}`, NAME && `${host('RequestURL')} or ${host('DestinationHostName')}`])}
| extend DstIoc = ${pick(IP && 'iocIp(DestinationIP)', NAME && 'iocHost(RequestURL)', NAME && 'iocHost(DestinationHostName)')}, SrcIoc = ${IP ? 'iocIp(SourceIP)' : '""'}, Blocked = DeviceAction has_any ${BLOCKED}
| where isnotempty(DstIoc) or isnotempty(SrcIoc)`, { host: 'iff(isnotempty(DstIoc), coalesce(SourceHostName, SourceIP), coalesce(DestinationHostName, DestinationIP))', ip: 'iff(isnotempty(DstIoc), DestinationIP, SourceIP)', ind: 'coalesce(DstIoc, SrcIoc)', need: need(IP && 'iocIp', NAME && 'iocHost'),
    info: K`strcat(SourceIP, " > ", DestinationIP, ":", DestinationPort, " ", DeviceAction, " ", RequestURL, " | ", DeviceName)` });
  if (h.dom) A('DnsEvents', 'DNS server: lookup of an IOC domain', 'T1071.004', 1, `| where ${h.many ? 'isnotempty(Name)' : 'Name has_any (iocDomains)'} | extend Ioc = iocHost(Name) ${keep}`, { ind: 'Ioc', need: ['iocHost'] });
  if (IP || h.ua) {
    const web = c => ({ ind: IP && h.ua ? `coalesce(iocIp(${c[0]}), iocUa(${c[1]}))` : IP ? `iocIp(${c[0]})` : `iocUa(${c[1]})`, need: need(IP && 'iocIp', h.ua && 'iocUa') });
    A('W3CIISLog', 'IIS request from an IOC', 'T1190', '=case(scStatus startswith "4", 3, csMethod == "POST", 1, 2)', `| where ${or([IP && ipIn('cIP'), ua('csUserAgent')])}`, web(['cIP', 'csUserAgent']));
    A('CloudflareV2_CL', 'Cloudflare request from an IOC', 'T1190', '=case(EdgeResponseStatus >= 400, 3, ClientRequestMethod == "POST", 1, 2)', `| where ${or([IP && ipIn('ClientIP'), ua('ClientRequestUserAgent')])}`, web(['ClientIP', 'ClientRequestUserAgent']));
  }
  if (IP) {
    A('SecurityEvent', 'Windows logon from an IOC IP', 'T1078', '=iff(EventID == 4624, 1, 2)', `| where EventID in (4624, 4625, 4648, 4771, 4776)\n| extend Ip = replace_string(IpAddress, "::ffff:", "") | where ${ipIn('Ip')}`, { ip: 'Ip', ind: 'Ip', info: K`strcat(Activity, " type ", LogonType)` });
    A('IdentityLogonEvents', 'Active Directory logon from an IOC IP', 'T1078.002', '=iff(ActionType == "LogonSuccess", 1, 2)', `| where ${ipIn('IPAddress')}`, { ind: 'IPAddress', ext: true });
    A('NTANetAnalytics', 'Azure network flow with an IOC IP', 'T1071', '=iff(AllowedOutFlows + AllowedInFlows > 0, 1, 3)', K`| where ${or([h.ip && 'has_any_ipv4(DestPublicIps, iocIPs) or has_any_ipv4(SrcPublicIps, iocIPs)', h.range && `${ipIn('DestIp')} or ${ipIn('SrcIp')}`])}`,
      { ext: true, host: 'coalesce(SrcVm, DestVm, SrcIp)', ip: K`extract(@"(\d{1,3}(?:\.\d{1,3}){3})", 1, coalesce(DestPublicIps, SrcPublicIps, DestIp))`, info: K`strcat(SrcIp, " > ", DestIp, ":", DestPort, " ", FlowDirection, " ", FlowStatus)` });
  }
  if (h.ip || (h.dom && !h.many)) A('Syslog', 'Syslog line contains an IOC', 'T1071', 2, `| where ${or([h.ip && 'has_any_ipv4(SyslogMessage, iocIPs)', h.dom && !h.many && 'SyslogMessage has_any (iocDomains)'])}`);
  // ── context (never in rules: a rule's own alerts would match again and again)
  if (IP || NAME || HASH) {
    if (!h.many) A('SecurityAlert', 'An alert already names this IOC', 'T1071', 2, `| where Entities has_any (iocAll)`, { hunt: true });
    A('ThreatIntelIndicators', 'Already in your threat-intel table (context)', 'T1071', 4, K`| where ObservableValue in~ (iocAll)
| summarize arg_max(TimeGenerated, *) by Id | where IsActive == true and Revoked == false and IsDeleted == false`, { since: '30d', hunt: true, host: '""', ind: 'ObservableValue', info: K`strcat(ObservableKey, " | confidence ", Confidence, " | ", tostring(Data.name))` });
  }
  return out;
}
const HOST_FN = url => K`let iocHost = (u:string) { let h = tolower(extract(@"^(?:\w+:/+)?(?:[^/@\s]*@)?([^/:?#\s]+)", 1, u)); let p = split(h, ".");
  let d2 = strcat_array(array_slice(p, -2, -1), "."); let d3 = strcat_array(array_slice(p, -3, -1), "."); let d4 = strcat_array(array_slice(p, -4, -1), ".");
  case(h in (iocDomains), h, d2 in (iocDomains), d2, d3 in (iocDomains), d3, d4 in (iocDomains), d4, ${url ? 'u has_any (iocUrls), u, ' : ''}"") };   // exact host or any sub-domain`;
/** Definitions for the IOC lists. src: list name → KQL expression (inline dynamic, watchlist or live feed). */
function iocLets(src, h) {
  const v = k => src[k] || 'dynamic([])';
  const out = [];
  if (h.ip || h.range) out.push(`let iocIPs = ${v('ips')};`);
  if (h.range) out.push(`let iocRanges = ${v('ranges')};`);
  if (h.dom || h.url) out.push(`let iocDomains = ${v('domains')};   // sub-domains match too`);
  if (h.url) out.push(`let iocUrls = ${v('urls')};   // shared hosting: only this exact link counts`);
  if (h.sha256 || h.sha1 || h.md5) out.push(`let iocHashes = ${v('hashes')};`);
  if (h.ua) out.push(`let iocUAs = ${v('uas')};`);
  if (h.mail) out.push(`let iocMails = ${v('mails')};`);
  if (h.ip || h.range) out.push(h.range ? K`let iocIp = (ip:string) { let a = replace_string(ip, "::ffff:", ""); iff(a in (iocIPs) or coalesce(ipv4_is_in_any_range(a, iocRanges), false), a, "") };`
    : K`let iocIp = (ip:string) { let a = replace_string(ip, "::ffff:", ""); iff(a in (iocIPs), a, "") };`);
  if (h.dom || h.url) out.push(HOST_FN(h.url));
  if (h.ua) out.push(K`let iocUa = (s:string) { iff(s has_any (iocUAs), tostring(iocUAs[toint(has_any_index(s, iocUAs))]), "") };`);
  return out;
}
const ALL_FLAGS = { ip: true, dom: true, url: true, sha256: true, sha1: true, md5: true, many: true };
/** IOC object → { flags, lists } (shared hosting links become URL matches, all other URLs become host matches). */
function iocPlan(iocs) {
  const i = cleanIocs(iocs);
  const urls = (i.urls || []).map(u => ({ u, h: urlHost(u) }));
  const lists = {
    ips: [...(i.ips || []), ...(i.ip6 || [])], ranges: i.cidrs || [],
    domains: uniq([...(i.domains || []), ...urls.filter(x => HOST_RE.test(x.h) && hostClass(x.h) === 'ioc').map(x => x.h)]),
    urls: uniq(urls.filter(x => hostClass(x.h) === 'shared').map(x => x.u.replace(/^\w+:\/\//, '').replace(/\/$/, '').slice(0, 300))),
    hashes: [...(i.sha256 || []), ...(i.sha1 || []), ...(i.md5 || [])],
    uas: uniq((i.userAgents || []).flatMap(x => (/ /.test(x) ? [x, x.replace(/ /g, '+')] : [x]))), mails: i.emails || [], // IIS writes a space in a user agent as +
  };
  // a longer name is redundant when its parent domain is listed too
  const dset = new Set(lists.domains);
  lists.domains = lists.domains.filter(d => { for (let p = d.slice(d.indexOf('.') + 1); p.includes('.'); p = p.slice(p.indexOf('.') + 1)) if (dset.has(p)) return false; return true; });
  const flags = { ip: !!lists.ips.length, range: !!lists.ranges.length, dom: !!lists.domains.length, url: !!lists.urls.length, ua: !!lists.uas.length, mail: !!lists.mails.length,
    sha256: !!(i.sha256 || []).length, sha1: !!(i.sha1 || []).length, md5: !!(i.md5 || []).length, many: lists.domains.length > 128 };
  return { flags, lists, any: Object.values(lists).some(a => a.length) };
}
const describeLists = l => [[l.ips.length + l.ranges.length, 'IP'], [l.domains.length + l.urls.length, 'domain / URL'], [l.hashes.length, 'file hash'], [l.uas.length, 'user agent'], [l.mails.length, 'sender']]
  .filter(x => x[0]).map(([n, w]) => `${n} ${w}${n === 1 ? '' : w.endsWith('hash') ? 'es' : 's'}`).join(', ');
function iocParts(iocs) {
  const { flags, lists, any } = iocPlan(iocs);
  if (!any) return { legs: [], lets: [], about: '', lists };
  const src = Object.fromEntries(Object.entries(lists).map(([k, v]) => [k, wrapList(v)]));
  const lets = iocLets(src, flags);
  const all = [[flags.ip || flags.range, 'iocIPs'], [flags.dom || flags.url, 'iocDomains'], [flags.sha256 || flags.sha1 || flags.md5, 'iocHashes']].filter(x => x[0]).map(x => x[1]);
  if (all.length) lets.push(`let iocAll = ${all.length > 1 ? `array_concat(${all.join(', ')})` : all[0]};`);
  return { legs: iocLegs(flags), lets, about: describeLists(lists), lists };
}
/** One hunt for a set of IOCs. */
function iocKql(iocs, label = 'IOC hunt', opt = {}) {
  const p = iocParts(iocs);
  if (!p.legs.length) return '';
  const [t, ...more] = String(label).split('\n');
  return assemble({ title: `IOC HUNT – ${t.replace(/^\/\/\s*/, '')}`, notes: [...more.map(x => x.replace(/^\/\/\s*/, '')), `Looks for ${p.about} in every log source below.`], lets: p.lets, legs: p.legs, opt });
}
/** The same hunt over a list that stays outside the query: a Sentinel watchlist, or this site's live CSV (externaldata). */
function listKql({ watchlist = '', url = '', title, notes = [], opt = {}, types = null }) {
  const flags = types ? { ...ALL_FLAGS, ...types } : ALL_FLAGS;
  const feed = watchlist ? K`let iocFeed = materialize(_GetWatchlist(${q(watchlist)}) | project V = tolower(tostring(SearchKey)), T = tostring(IndicatorType), Threat = tostring(Threat));`
    : K`let iocFeed = materialize(externaldata(IndicatorValue:string, IndicatorType:string, Threat:string, Source:string, Reference:string) [${q(url)}] with (format="csv", ignoreFirstRecord=true)
  | project V = tolower(IndicatorValue), T = IndicatorType, Threat);`;
  const from = (types2, expr = 'V') => `toscalar(iocFeed | where T in (${types2.map(q).join(', ')}) | summarize make_set(${expr}, 50000))`;
  const src = { ips: from(['ipv4', 'ipv6']), hashes: from(['sha256', 'sha1', 'md5']),
    domains: from(['domain']), urls: K`toscalar(iocFeed | where T == "url" | summarize make_set(replace_regex(V, @"^\w+://", ""), 1000))` };
  const lets = [feed, ...iocLets(src, flags), `let iocAll = array_concat(${[flags.ip && 'iocIPs', (flags.dom || flags.url) && 'iocDomains', flags.sha256 && 'iocHashes'].filter(Boolean).join(', ')});`];
  return assemble({ title, notes, lets, legs: iocLegs(flags), opt, join: '| lookup kind=leftouter (iocFeed | summarize Threat = take_any(Threat) by Indicator = V) on Indicator', cols: ['Threat'] });
}

return { K, L, q, list, wrapList, inList, or, oneLine, uniq, LETS, BLOCKED, COLUMNS, RULE_LIMIT, BY_TABLE, legText, assemble,
  extractIocs, extractCves, CVE_RE, cleanIocs, iocCount, IOC_KEYS, hostClass, ipv4Class, publicIPv4, publicIPv6, refang, urlHost,
  iocLegs, iocLets, iocPlan, iocParts, iocKql, listKql, describeLists };
});
