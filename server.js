'use strict';
const http  = require('http');
const https = require('https');
const fs    = require('fs');
const path  = require('path');
const dns   = require('dns');
const { URL } = require('url');
const auth  = require('./auth');

const PORT  = process.env.PORT || 3000;
const BUILD = 'hash-v8-multi-av';

const ALLOWED = (process.env.ALLOWED_ORIGINS || '')
  .split(',').map(s => s.trim()).filter(Boolean)
  .concat([
    'https://ip-reputation-scanner-chi.vercel.app',
    'http://localhost:3000',
    'http://127.0.0.1:3000',
  ]);

function originAllowed(origin) {
  if (!origin) return true;
  if (ALLOWED.includes(origin)) return true;
  let host = '';
  try { host = new URL(origin).hostname; } catch { return false; }
  return /\.vercel\.app$/.test(host)
      || host === 'localhost'
      || host === '127.0.0.1'
      || /\.github\.io$/.test(host) || host === 'github.io'
      || /\.onrender\.com$/.test(host);
}

const agent = new https.Agent({ keepAlive: true, maxSockets: 24 }); // one connection per source is reused for the whole scan
function req(opts, body = null, timeout = 20000) {
  opts = { agent, ...opts };
  return new Promise((resolve, reject) => {
    if (body && opts.headers && opts.headers['Content-Length'] === undefined) {
      opts.headers['Content-Length'] = Buffer.byteLength(body);
    }
    const r = https.request(opts, res => {
      const buf = [];
      res.on('data', c => buf.push(c));
      res.on('end', () => resolve({ status: res.statusCode, text: Buffer.concat(buf).toString() }));
    });
    r.setTimeout(timeout, () => r.destroy(new Error('Source did not answer in time')));
    r.on('error', reject);
    if (body) r.write(body);
    r.end();
  });
}

// the page itself (Vercel serves the same files)
const STATIC = { '/': 'index.html', '/index.html': 'index.html', '/app.css': 'app.css', '/scan.js': 'scan.js', '/ti.js': 'ti.js', '/daily.js': 'daily.js', '/kql.js': 'kql.js', '/hunts.js': 'hunts.js', '/favicon.svg': 'favicon.svg' };
const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.svg': 'image/svg+xml' };

const TALOS_LABELS = {
  favorable: 'Favorable', neutral: 'Neutral', unfavorable: 'Unfavorable',
  untrusted: 'Untrusted', poor: 'Poor', good: 'Good', bad: 'Bad',
};
function talosLabel(m) {
  if (!m) return null;
  return TALOS_LABELS[m.toLowerCase()] || (m.charAt(0).toUpperCase() + m.slice(1));
}

http.createServer(async (request, response) => {
  const u = new URL(request.url, `http://localhost:${PORT}`);

  const origin = request.headers['origin'] || '';
  if (originAllowed(origin)) {
    response.setHeader('Access-Control-Allow-Origin', origin || '*');
    response.setHeader('Vary', 'Origin');
  }
  response.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,OPTIONS');
  response.setHeader('Access-Control-Allow-Headers', 'Content-Type,Authorization,x-abuse-key,x-vt-key,x-mb-key,x-otx-key,x-malshare-key,x-ha-key,x-md-key,x-kt-key');
  response.setHeader('Access-Control-Expose-Headers', 'X-RateLimit-Backoff');
  if (request.method === 'OPTIONS') { response.writeHead(204); response.end(); return; }

  const send = (code, body, ct = 'application/json') => {
    response.setHeader('Content-Type', ct);
    response.writeHead(code);
    response.end(typeof body === 'string' ? body : JSON.stringify(body));
  };

  // ── HEALTH ──
  if (u.pathname === '/api/health') {
    return send(200, {
      ok: true,
      build: BUILD,
      endpoints: ['/api/vt','/api/abuseipdb','/api/greynoise','/api/talos','/api/resolve','/api/rdns','/api/mb','/api/tf','/api/otx','/api/circl','/api/malshare','/api/ha','/api/md','/api/kt','/api/health','/api/auth/config','/api/auth/request-otp','/api/auth/verify','/api/vault'],
      teamAuth: auth.enabled,
      time: new Date().toISOString(),
    });
  }

  // ── TEAM SIGN-IN + KEY VAULT ──
  if (await auth.handle(request, u, send)) return;

  const file = STATIC[u.pathname];
  if (file) {
    fs.readFile(path.join(__dirname, file), (err, data) => {
      if (err) return send(404, { error: `${file} not found` });
      response.setHeader('Content-Type', MIME[path.extname(file)]);
      response.setHeader('X-Content-Type-Options', 'nosniff');
      response.setHeader('X-Frame-Options', 'DENY');
      response.writeHead(200);
      response.end(data);
    });
    return;
  }

  if (u.pathname === '/api/resolve') {
    const domain = u.searchParams.get('domain');
    if (!domain) return send(400, { error: 'Missing domain' });
    dns.lookup(domain, { family: 4 }, (err, addr) => {
      if (err) dns.lookup(domain, (err2, addr2) => {
        if (err2) return send(404, { error: err2.message });
        send(200, { domain, ip: addr2 });
      });
      else send(200, { domain, ip: addr });
    });
    return;
  }

  if (u.pathname === '/api/rdns') {
    const ip = u.searchParams.get('ip');
    if (!ip) return send(400, { error: 'Missing ip' });
    const ptr = ip.split('.').reverse().join('.') + '.in-addr.arpa';
    const r = new dns.Resolver();
    r.setServers(['8.8.8.8', '1.1.1.1']);
    r.resolve(ptr, 'PTR', (err, hosts) => {
      if (err || !hosts || !hosts.length) return send(200, { ip, hostname: null });
      send(200, { ip, hostname: hosts[0].replace(/\.$/, '') });
    });
    return;
  }

  if (u.pathname === '/api/vt') {
    const target = u.searchParams.get('target');
    const key    = request.headers['x-vt-key'];
    if (!target || !key) return send(400, { error: 'Missing target or key' });
    const isHash = /^([a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$/.test(target);
    const type = isHash ? 'files'
      : /^(\d{1,3}\.){3}\d{1,3}$/.test(target) || target.includes(':') ? 'ip_addresses' : 'domains';
    try {
      const r = await req({
        hostname: 'www.virustotal.com',
        path: `/api/v3/${type}/${encodeURIComponent(target)}`,
        method: 'GET',
        headers: { 'x-apikey': key, 'Accept': 'application/json' },
      });
      if (r.status === 429) response.setHeader('X-RateLimit-Backoff', '60');
      if (!isHash || r.status !== 200) return send(r.status, r.text);

      // File reports include every engine's result (often several hundred KB).
      // Return a condensed report with just what the hash scanner scores on.
      let j; try { j = JSON.parse(r.text); } catch { return send(502, { error: 'VT bad response' }); }
      const a = j?.data?.attributes || {};
      const detections = Object.entries(a.last_analysis_results || {})
        .filter(([, v]) => v && (v.category === 'malicious' || v.category === 'suspicious'))
        .map(([engine, v]) => ({ engine: v.engine_name || engine, category: v.category, result: v.result || null }))
        .sort((x, y) => (x.category === y.category ? x.engine.localeCompare(y.engine) : x.category === 'malicious' ? -1 : 1));
      const ptc = a.popular_threat_classification || {};
      send(200, {
        condensed: true,
        stats: a.last_analysis_stats || {},
        detections,
        threatLabel: ptc.suggested_threat_label || null,
        threatCategory: (ptc.popular_threat_category || []).map(c => c.value).filter(Boolean).slice(0, 3),
        threatNames: (ptc.popular_threat_name || []).map(c => c.value).filter(Boolean).slice(0, 3),
        reputation: a.reputation ?? null,
        votes: a.total_votes || null,
        meaningfulName: a.meaningful_name || null,
        names: (a.names || []).slice(0, 5),
        typeDescription: a.type_description || null,
        typeTag: a.type_tag || null,
        size: a.size ?? null,
        firstSubmission: a.first_submission_date ?? null,
        lastAnalysis: a.last_analysis_date ?? null,
        timesSubmitted: a.times_submitted ?? null,
        tags: (a.tags || []).slice(0, 10),
        signer: a.signature_info?.signers || a.signature_info?.product || null,
        sha256: a.sha256 || null,
      });
    } catch (e) { send(502, { error: e.message }); }
    return;
  }

  if (u.pathname === '/api/abuseipdb') {
    const ip  = u.searchParams.get('ip');
    const key = request.headers['x-abuse-key'];
    if (!ip || !key) return send(400, { error: 'Missing ip or key' });
    try {
      const r = await req({
        hostname: 'api.abuseipdb.com',
        path: `/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`,
        method: 'GET',
        headers: { 'Key': key, 'Accept': 'application/json' },
      });
      send(r.status, r.text);
    } catch (e) { send(502, { error: e.message }); }
    return;
  }

  if (u.pathname === '/api/greynoise') {
    const ip = u.searchParams.get('ip');
    if (!ip) return send(400, { error: 'Missing ip' });
    try {
      const r = await req({
        hostname: 'api.greynoise.io',
        path: `/v3/community/${encodeURIComponent(ip)}`,
        method: 'GET',
        headers: { 'Accept': 'application/json', 'User-Agent': 'SOCThreatScanner/1.0' },
      });
      send(r.status, r.text);
    } catch (e) { send(502, { error: e.message }); }
    return;
  }

  if (u.pathname === '/api/talos') {
    const target = u.searchParams.get('ip') || u.searchParams.get('domain');
    if (!target) return send(400, { error: 'Missing ip or domain' });
    const isAddr = /^(\d{1,3}\.){3}\d{1,3}$/.test(target) || (target.includes(':') && /^[0-9a-fA-F:]+$/.test(target));
    if (!isAddr) return send(200, { threat_level: null, _src: 'none' });
    try {
      const r = await req({
        hostname: 'talosintelligence.com',
        path: `/cloud_intel/ip_reputation?ip=${encodeURIComponent(target)}`,
        method: 'GET',
        headers: {
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
          'Accept': 'application/json, */*',
          'Referer': 'https://talosintelligence.com/reputation_center/',
        },
      });
      if (r.status === 200 && r.text.trim().startsWith('{')) {
        const d = JSON.parse(r.text);
        const label = talosLabel(d?.reputation?.threat_level_mnemonic);
        send(200, { threat_level: label, _src: 'talos' });
      } else send(200, { threat_level: null, _src: 'talos' });
    } catch (e) { send(502, { error: e.message }); }
    return;
  }

  // ═══ HASH ENDPOINTS ═══

  if (u.pathname === '/api/mb') {
    const hash = u.searchParams.get('hash');
    if (!hash || !/^[a-fA-F0-9]{32,64}$/.test(hash)) return send(400, { error: 'Invalid hash' });
    const body = `query=get_info&hash=${encodeURIComponent(hash)}`;
    const headers = { 'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'application/json', 'User-Agent': 'SOCThreatScanner/1.0' };
    const authKey = (request.headers['x-mb-key'] || '').trim();
    if (authKey) headers['Auth-Key'] = authKey;
    try {
      const r = await req({ hostname: 'mb-api.abuse.ch', path: '/api/v1/', method: 'POST', headers }, body);
      if (r.status !== 200) return send(502, { error: `MB HTTP ${r.status}`, upstream: r.text.slice(0, 200) });
      let j; try { j = JSON.parse(r.text); } catch { return send(502, { error: 'MB bad response' }); }
      const qs = j.query_status || '';
      if (qs === 'hash_not_found' || qs === 'no_results') return send(200, { missing: true, query_status: qs });
      if (qs === 'illegal_auth_key' || qs === 'wrong_auth_key' || qs === 'missing_auth_key')
        return send(502, { error: 'MB requires Auth-Key — add it in API Keys panel', query_status: qs });
      if (qs !== 'ok') return send(502, { error: `MB query_status=${qs}`, query_status: qs });
      send(200, j);
    } catch (e) { send(502, { error: e.message }); }
    return;
  }

  if (u.pathname === '/api/tf') {
    const hash = u.searchParams.get('hash');
    if (!hash || !/^[a-fA-F0-9]{32,64}$/.test(hash)) return send(400, { error: 'Invalid hash' });
    const body = JSON.stringify({ query: 'search_hash', hash });
    const headers = { 'Content-Type': 'application/json', 'Accept': 'application/json', 'User-Agent': 'SOCThreatScanner/1.0' };
    const authKey = (request.headers['x-mb-key'] || '').trim();
    if (authKey) headers['Auth-Key'] = authKey;
    try {
      const r = await req({ hostname: 'threatfox-api.abuse.ch', path: '/api/v1/', method: 'POST', headers }, body);
      if (r.status !== 200) return send(502, { error: `TF HTTP ${r.status}`, upstream: r.text.slice(0, 200) });
      let j; try { j = JSON.parse(r.text); } catch { return send(502, { error: 'TF bad response' }); }
      const qs = j.query_status || '';
      if (qs === 'no_result' || qs === 'no_results') return send(200, { missing: true, ioc_count: 0, data: [], query_status: qs });
      if (qs === 'illegal_auth_key' || qs === 'wrong_auth_key' || qs === 'missing_auth_key')
        return send(502, { error: 'TF requires Auth-Key — add MalwareBazaar key (shared for abuse.ch)', query_status: qs });
      if (qs !== 'ok') return send(502, { error: `TF query_status=${qs}`, query_status: qs });
      send(200, j);
    } catch (e) { send(502, { error: e.message }); }
    return;
  }

  if (u.pathname === '/api/otx') {
    const hash = u.searchParams.get('hash');
    if (!hash || !/^[a-fA-F0-9]{32,64}$/.test(hash)) return send(400, { error: 'Invalid hash' });
    const headers = { 'Accept': 'application/json', 'User-Agent': 'SOCThreatScanner/1.0' };
    const otxKey = (request.headers['x-otx-key'] || '').trim();
    if (otxKey) headers['X-OTX-API-KEY'] = otxKey;
    try {
      const r = await req({
        hostname: 'otx.alienvault.com',
        path: `/api/v1/indicators/file/${encodeURIComponent(hash)}/general`,
        method: 'GET',
        headers,
      });
      if (r.status === 404) return send(200, { missing: true, pulse_count: 0, pulse_info: { count: 0, pulses: [] } });
      if (r.status === 401 || r.status === 403) return send(502, { error: 'OTX requires free API key — add it in API Keys panel', status: r.status });
      if (r.status !== 200) return send(502, { error: `OTX HTTP ${r.status}`, upstream: r.text.slice(0, 200) });
      send(200, r.text);
    } catch (e) { send(502, { error: e.message }); }
    return;
  }

  if (u.pathname === '/api/circl') {
    const hash = u.searchParams.get('hash');
    if (!hash || !/^[a-fA-F0-9]{32,64}$/.test(hash)) return send(400, { error: 'Invalid hash' });
    const algo = hash.length === 32 ? 'md5' : hash.length === 40 ? 'sha1' : 'sha256';
    try {
      const r = await req({
        hostname: 'hashlookup.circl.lu',
        path: `/lookup/${algo}/${encodeURIComponent(hash)}`,
        method: 'GET',
        headers: { 'Accept': 'application/json', 'User-Agent': 'SOCThreatScanner/1.0' },
      });
      if (r.status === 404) return send(200, { known_good: false });
      if (r.status !== 200) return send(502, { error: `CIRCL HTTP ${r.status}` });
      send(200, r.text);
    } catch (e) { send(502, { error: e.message }); }
    return;
  }

  // ── MalShare details (optional free key) ──
  if (u.pathname === '/api/malshare') {
    const hash = u.searchParams.get('hash');
    const key  = (request.headers['x-malshare-key'] || '').trim();
    if (!hash || !/^[a-fA-F0-9]{32,64}$/.test(hash)) return send(400, { error: 'Invalid hash' });
    if (!key) return send(502, { error: 'MalShare requires free API key — add it in API Keys panel' });
    try {
      const r = await req({
        hostname: 'malshare.com',
        path: `/api.php?api_key=${encodeURIComponent(key)}&action=details&hash=${encodeURIComponent(hash)}`,
        method: 'GET',
        headers: { 'Accept': 'application/json', 'User-Agent': 'SOCThreatScanner/1.0' },
      });
      if (r.status === 404) return send(200, { missing: true });
      if (r.status !== 200) return send(502, { error: `MalShare HTTP ${r.status}`, upstream: r.text.slice(0, 200) });
      let j; try { j = JSON.parse(r.text); } catch { return send(502, { error: 'MalShare bad response' }); }
      if (!j || (typeof j === 'object' && Object.keys(j).length === 0)) return send(200, { missing: true });
      send(200, j);
    } catch (e) { send(502, { error: e.message }); }
    return;
  }

  // ── Hybrid Analysis search (optional free key) ──
  if (u.pathname === '/api/ha') {
    const hash = u.searchParams.get('hash');
    const key  = (request.headers['x-ha-key'] || '').trim();
    if (!hash || !/^[a-fA-F0-9]{32,64}$/.test(hash)) return send(400, { error: 'Invalid hash' });
    if (!key) return send(502, { error: 'Hybrid Analysis requires free API key — add it in API Keys panel' });
    try {
      const r = await req({
        hostname: 'hybrid-analysis.com',
        path: `/api/v2/search/hash?hash=${encodeURIComponent(hash)}`,
        method: 'GET',
        headers: { 'api-key': key, 'Accept': 'application/json', 'User-Agent': 'Falcon Sandbox' },
      });
      if (r.status === 404) return send(200, { missing: true });
      if (r.status === 401 || r.status === 403) return send(502, { error: 'HA invalid API key' });
      if (r.status !== 200) return send(502, { error: `HA HTTP ${r.status}`, upstream: r.text.slice(0, 200) });
      let j; try { j = JSON.parse(r.text); } catch { return send(502, { error: 'HA bad response' }); }
      if (!Array.isArray(j) || !j.length) return send(200, { missing: true });
      send(200, j[0]);
    } catch (e) { send(502, { error: e.message }); }
    return;
  }

  // ── OPSWAT MetaDefender Cloud — multi-AV hash reputation (free key) ──
  if (u.pathname === '/api/md') {
    const hash = u.searchParams.get('hash');
    const key  = (request.headers['x-md-key'] || '').trim();
    if (!hash || !/^[a-fA-F0-9]{32,64}$/.test(hash)) return send(400, { error: 'Invalid hash' });
    if (!key) return send(400, { error: 'MetaDefender requires a free API key', nokey: true });
    try {
      const r = await req({ hostname: 'api.metadefender.com', path: `/v4/hash/${encodeURIComponent(hash)}`, method: 'GET',
        headers: { apikey: key, Accept: 'application/json', 'User-Agent': 'SOCThreatScanner/1.0' } });
      if (r.status === 404) return send(200, { missing: true });
      if (r.status === 401 || r.status === 403) return send(401, { error: 'MetaDefender key rejected' });
      if (r.status === 429) return send(429, { error: 'MetaDefender rate limit / daily quota reached' });
      if (r.status !== 200) return send(502, { error: `MetaDefender HTTP ${r.status}`, upstream: r.text.slice(0, 200) });
      let j; try { j = JSON.parse(r.text); } catch { return send(502, { error: 'MetaDefender bad response' }); }
      const sr = j.scan_results || {}, fi = j.file_info || {};
      if (!sr.total_avs && !j.threat_name) return send(200, { missing: true });
      const engines = Object.entries(sr.scan_details || {})
        .filter(([, v]) => v && v.threat_found)
        .map(([k, v]) => ({ engine: k, result: v.threat_found, category: v.scan_result_i === 1 || v.scan_result_i === 8 ? 'malicious' : 'suspicious' }));
      send(200, {
        detected: sr.total_detected_avs || 0, total: sr.total_avs || 0, verdict: sr.scan_all_result_a || null,
        threatName: j.threat_name || null, family: j.malware_family || null, malwareType: j.malware_type || [],
        engines, fileType: fi.file_type_description || fi.file_type_extension || null, name: fi.display_name || null,
        size: fi.file_size ?? null, scanTime: sr.start_time || null,
      });
    } catch (e) { send(502, { error: e.message }); }
    return;
  }

  // ── Kaspersky OpenTIP — hash zone / verdict (free key) ──
  if (u.pathname === '/api/kt') {
    const hash = u.searchParams.get('hash');
    const key  = (request.headers['x-kt-key'] || '').trim();
    if (!hash || !/^[a-fA-F0-9]{32,64}$/.test(hash)) return send(400, { error: 'Invalid hash' });
    if (!key) return send(400, { error: 'Kaspersky OpenTIP requires a free API key', nokey: true });
    try {
      const r = await req({ hostname: 'opentip.kaspersky.com', path: `/api/v1/search/hash?request=${encodeURIComponent(hash)}`, method: 'GET',
        headers: { 'x-api-key': key, Accept: 'application/json', 'User-Agent': 'SOCThreatScanner/1.0' } });
      if (r.status === 404) return send(200, { missing: true });
      if (r.status === 401) return send(401, { error: 'OpenTIP key rejected' });
      if (r.status === 403 || r.status === 429) return send(429, { error: 'OpenTIP daily quota reached' });
      if (r.status !== 200) return send(502, { error: `OpenTIP HTTP ${r.status}`, upstream: r.text.slice(0, 200) });
      let j; try { j = JSON.parse(r.text); } catch { return send(502, { error: 'OpenTIP bad response' }); }
      const g = j.FileGeneralInfo || {};
      if (!j.Zone && !g.FileStatus) return send(200, { missing: true });
      send(200, {
        zone: j.Zone || null, status: g.FileStatus || null,
        detections: [...new Set((j.DetectionsInfo || []).map(d => d.DetectionName).filter(Boolean))].slice(0, 8),
        fileType: g.Type || null, size: g.Size ?? null, firstSeen: g.FirstSeen || null, lastSeen: g.LastSeen || null,
        hits: g.HitsCount ?? null, signer: g.Signer || null, packer: g.Packer || null,
      });
    } catch (e) { send(502, { error: e.message }); }
    return;
  }

  send(404, { error: 'Not found', path: u.pathname, build: BUILD });
}).listen(PORT, () => {
  console.log(`SOC Threat Scanner proxy listening on :${PORT} — build ${BUILD}`);
  console.log(auth.enabled ? `Team sign-in enabled for @${auth.DOMAIN}` : `Team sign-in DISABLED — missing env: ${auth.missing.join(', ')}`);
});
