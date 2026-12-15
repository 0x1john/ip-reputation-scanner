'use strict';
// Cloudflare external attack trends for the Daily report tab.
//   Your zones: GraphQL Analytics API (security events last 24 h + 7-day daily requests/threats).
//   Global:     Cloudflare Radar attack summaries (same token, optional).
// Env (Vercel): CLOUDFLARE_API_TOKEN  – API token with "Zone → Analytics → Read" (+ "Zone → Zone → Read" to list zones;
//                                       Radar needs no extra zone permission)
//               CLOUDFLARE_ZONE_IDS   – optional comma list of zone IDs (default: every zone the token can read, max 10)
const API = 'https://api.cloudflare.com/client/v4';
const token = () => (process.env.CLOUDFLARE_API_TOKEN || '').trim();
const zoneIds = () => (process.env.CLOUDFLARE_ZONE_IDS || '').split(',').map(s => s.trim()).filter(Boolean);
const configured = () => !!token();

async function cf(path, opts = {}) {
  const r = await fetch(API + path, {
    ...opts,
    headers: { Authorization: `Bearer ${token()}`, 'Content-Type': 'application/json' },
    signal: AbortSignal.timeout(20000),
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok || d.success === false) throw new Error((d.errors && d.errors[0] && d.errors[0].message) || `HTTP ${r.status}`);
  return d;
}
async function gql(query, variables) {
  const d = await cf('/graphql', { method: 'POST', body: JSON.stringify({ query, variables }) });
  if (d.errors && d.errors.length) throw new Error(d.errors[0].message);
  return ((d.data && d.data.viewer && d.data.viewer.zones) || [])[0] || {};
}

async function listZones() {
  const ids = zoneIds();
  let all = [];
  try { all = (await cf('/zones?per_page=50')).result.map(z => ({ id: z.id, name: z.name })); } catch { /* token may lack Zone:Read */ }
  if (ids.length) return ids.slice(0, 10).map(id => all.find(z => z.id === id) || { id, name: id });
  return all.slice(0, 10);
}

// one GraphQL query per part, so a field a plan does not offer only blanks that part
const FW = (alias, dims, limit = 10, order = 'count_DESC') =>
  `query($zone:String!,$since:Time!,$until:Time!){viewer{zones(filter:{zoneTag:$zone}){${alias}:firewallEventsAdaptiveGroups(limit:${limit},filter:{datetime_geq:$since,datetime_leq:$until},orderBy:[${order}]){count dimensions{${dims}}}}}}`;
const PARTS = {
  actions:   FW('r', 'action'),
  products:  FW('r', 'source'),
  rules:     FW('r', 'description ruleId'),
  countries: FW('r', 'clientCountryName'),
  asns:      FW('r', 'clientAsn clientASNDescription'),
  ips:       FW('r', 'clientIP clientCountryName', 15),
  paths:     FW('r', 'clientRequestPath', 15),
  hosts:     FW('r', 'clientRequestHTTPHost'),
  hourly:    FW('r', 'datetimeHour', 100, 'datetimeHour_ASC'),
};
const DAILY = `query($zone:String!,$d7:Date!){viewer{zones(filter:{zoneTag:$zone}){r:httpRequests1dGroups(limit:8,filter:{date_geq:$d7},orderBy:[date_ASC]){dimensions{date} sum{requests threats bytes countryMap{clientCountryName requests threats}}}}}}`;

function anomalies(z) {
  const out = [];
  const d = z.daily || [];
  if (d.length >= 3) {
    const last = d[d.length - 1], prev = d.slice(0, -1);
    const avgT = prev.reduce((s, x) => s + x.threats, 0) / prev.length;
    const avgR = prev.reduce((s, x) => s + x.requests, 0) / prev.length;
    if (last.threats > 50 && last.threats > 2 * avgT) out.push(`Threats on ${last.date} (${last.threats.toLocaleString()}) are ${(last.threats / Math.max(1, avgT)).toFixed(1)}× the previous days' average`);
    if (last.requests > 1000 && last.requests > 3 * avgR) out.push(`Request volume on ${last.date} is ${(last.requests / Math.max(1, avgR)).toFixed(1)}× the previous days' average (possible DDoS or scraping)`);
  }
  const h = (z.hourly || []).map(x => x.count);
  if (h.length >= 6) {
    const sorted = [...h].sort((a, b) => a - b), med = sorted[Math.floor(sorted.length / 2)] || 0, max = sorted[sorted.length - 1];
    if (max >= 100 && max > 5 * Math.max(1, med)) {
      const at = z.hourly.find(x => x.count === max);
      out.push(`Security-event spike at ${at.key} UTC: ${max.toLocaleString()} events (hourly median ${med})`);
    }
  }
  const total = (z.actions || []).reduce((s, x) => s + x.count, 0), ip = (z.ips || [])[0];
  if (ip && total >= 100 && ip.count / total > 0.3) out.push(`One source IP (${ip.key}) caused ${Math.round(100 * ip.count / total)}% of all security events`);
  const path = (z.paths || [])[0];
  if (path && total >= 100 && path.count / total > 0.4) out.push(`${Math.round(100 * path.count / total)}% of security events target one path: ${path.key}`);
  return out;
}

async function zoneTrends(zone, hours) {
  const until = new Date(), since = new Date(until - hours * 3600e3);
  const d7 = new Date(until - 7 * 864e5).toISOString().slice(0, 10);
  const vars = { zone: zone.id, since: since.toISOString(), until: until.toISOString() };
  const z = { id: zone.id, name: zone.name, errors: {} };
  const key = (part, dims) => {
    if (part === 'asns') return `AS${dims.clientAsn} ${dims.clientASNDescription || ''}`.trim();
    if (part === 'ips') return dims.clientIP;
    if (part === 'rules') return dims.description || dims.ruleId || '(no rule name)';
    return Object.values(dims)[0];
  };
  await Promise.all([
    ...Object.entries(PARTS).map(async ([part, q]) => {
      try {
        const rows = (await gql(q, vars)).r || [];
        z[part] = rows.map(x => ({ key: String(key(part, x.dimensions) ?? ''), count: x.count, ...(part === 'ips' ? { country: x.dimensions.clientCountryName } : {}) }));
      } catch (e) { z.errors[part] = e.message; }
    }),
    (async () => {
      try {
        const rows = (await gql(DAILY, { zone: zone.id, d7 })).r || [];
        z.daily = rows.map(x => ({ date: x.dimensions.date, requests: x.sum.requests, threats: x.sum.threats, bytes: x.sum.bytes }));
        const c = {};
        rows.forEach(x => (x.sum.countryMap || []).forEach(m => { if (m.threats) c[m.clientCountryName] = (c[m.clientCountryName] || 0) + m.threats; }));
        z.threatCountries7d = Object.entries(c).sort((a, b) => b[1] - a[1]).slice(0, 10).map(([key, count]) => ({ key, count }));
      } catch (e) { z.errors.daily = e.message; }
    })(),
  ]);
  z.securityEvents = (z.actions || []).reduce((s, x) => s + x.count, 0);
  z.mitigated = (z.actions || []).filter(x => !/^(log|skip|allow)$/i.test(x.key)).reduce((s, x) => s + x.count, 0);
  z.anomalies = anomalies(z);
  return z;
}

// Cloudflare Radar (global view). Normalised to {key, value} lists so a renamed field only blanks one list.
function radarList(result) {
  const pick = o => o.originCountryName || o.targetCountryName || o.clientCountryName || o.name ||
    o.originCountryAlpha2 || o.targetCountryAlpha2 || Object.values(o).find(v => typeof v === 'string');
  const top = result && (result.top_0 || result.top || result.summary_0);
  if (Array.isArray(top)) return top.slice(0, 10).map(o => ({ key: String(pick(o)), value: Number(o.value) }));
  if (top && typeof top === 'object') return Object.entries(top).map(([k, v]) => ({ key: k, value: Number(v) })).sort((a, b) => b.value - a.value).slice(0, 10);
  return [];
}
async function radar() {
  const q = {
    l7Mitigation: '/radar/attacks/layer7/summary/mitigation_product?dateRange=1d',
    l7Origins:    '/radar/attacks/layer7/top/locations/origin?dateRange=1d&limit=10',
    l7Targets:    '/radar/attacks/layer7/top/locations/target?dateRange=1d&limit=10',
    l3Vectors:    '/radar/attacks/layer3/summary/vector?dateRange=1d',
    auOrigins:    '/radar/attacks/layer7/top/locations/origin?dateRange=7d&limit=10&location=AU',
  };
  const out = { errors: {} };
  await Promise.all(Object.entries(q).map(async ([k, path]) => {
    try { out[k] = radarList((await cf(path)).result); } catch (e) { out.errors[k] = e.message; }
  }));
  return out;
}

let memo = { at: 0, key: '', p: null };
function trends(hours = 24) {
  hours = Math.min(72, Math.max(1, hours | 0));
  if (!configured()) return Promise.resolve({ configured: false });
  const k = String(hours);
  if (memo.p && memo.key === k && Date.now() - memo.at < 10 * 60e3) return memo.p;
  memo = { at: Date.now(), key: k, p: (async () => {
    const zones = await listZones();
    const [zs, global] = await Promise.all([Promise.all(zones.map(z => zoneTrends(z, hours))), radar()]);
    return { configured: true, generated: Date.now(), hours, zones: zs, radar: global,
      note: zones.length ? '' : 'The token cannot list any zones: add "Zone → Zone → Read" or set CLOUDFLARE_ZONE_IDS.' };
  })() };
  memo.p.catch(() => { memo = { at: 0, key: '', p: null }; });
  return memo.p;
}

// Sentinel fallback: the same trends from CloudflareV2_CL (one query, Section column)
const KQL = `// Cloudflare external attack trends (Sentinel, CloudflareV2_CL) – one query, one Section per view
let lookback = 7d;
let CF = union isfuzzy=true (CloudflareV2_CL | where TimeGenerated > ago(lookback))
| extend IP = tostring(column_ifexists("ClientIP", "")), Host = tostring(column_ifexists("ClientRequestHost", "")),
         Path = tostring(column_ifexists("ClientRequestPath", "")), UA = tostring(column_ifexists("ClientRequestUserAgent", "")),
         Country = tostring(column_ifexists("ClientCountry", "")), Asn = tostring(column_ifexists("ClientASN", "")),
         Action = tolower(strcat(tostring(column_ifexists("SecurityAction", "")), " ", tostring(column_ifexists("WAFAction", "")), " ", tostring(column_ifexists("SecurityActions", "")))),
         Status = tostring(column_ifexists("EdgeResponseStatus", ""))
| extend Mitigated = Action has_any ("block", "challenge", "jschallenge", "managed_challenge", "drop");
union
(CF | summarize Requests = count(), Mitigated = countif(Mitigated) by bin(TimeGenerated, 1d)
    | project Section = "1 Daily volume", Key = format_datetime(TimeGenerated, "yyyy-MM-dd"), Events = Requests, Detail = strcat(Mitigated, " mitigated")),
(CF | where Mitigated | summarize Events = count() by Key = trim(" ", Action) | top 10 by Events | extend Section = "2 Mitigation actions", Detail = ""),
(CF | where Mitigated | summarize Events = count(), IPs = dcount(IP) by Key = Country | top 10 by Events | extend Section = "3 Top attacking countries", Detail = strcat(IPs, " IPs")),
(CF | where Mitigated | summarize Events = count(), Hosts = make_set(Host, 5) by Key = Asn | top 10 by Events | extend Section = "4 Top attacking ASNs", Detail = strcat_array(Hosts, ", ")),
(CF | where Mitigated | summarize Events = count(), Paths = make_set(Path, 5), Country = take_any(Country) by Key = IP | top 15 by Events | extend Section = "5 Top attacking IPs", Detail = strcat(Country, " | ", strcat_array(Paths, ", "))),
(CF | where Mitigated | summarize Events = count(), IPs = dcount(IP) by Key = Path | top 15 by Events | extend Section = "6 Most attacked paths", Detail = strcat(IPs, " IPs")),
(CF | where Mitigated | summarize Events = count() by Key = UA | top 10 by Events | extend Section = "7 Attacker user agents", Detail = ""),
(CF | summarize Events = count(), MitigatedEvents = countif(Mitigated) by Key = Host | top 10 by Events | extend Section = "8 Hosts", Detail = strcat(MitigatedEvents, " mitigated"))
| project Section, Key, Events, Detail
| sort by Section asc, Events desc`;

module.exports = { configured, trends, KQL };
