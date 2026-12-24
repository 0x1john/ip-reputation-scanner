'use strict';
// Hunt library: every leg must find its planted attack and stay silent on the look-alikes; every builder must give clean KQL.
const { test } = require('node:test'), assert = require('node:assert/strict');
const KQL = require('../kql.js'), H = require('../hunts.js'), { check, columns, execute } = require('./kqlrun.js'), { D, NOW, day, at, BAD, OK, SHA } = require('./hunts.data.js');
const clean = (name, q) => assert.deepEqual(check(q).map(x => `${name}: ${x.code} ${x.msg} | ${x.src}`), []);
const noisy = r => /zok/i.test(JSON.stringify(r)) || JSON.stringify(r).includes('99.99.99.');

const CVES = [
  { cve: 'CVE-2026-1111', vendor: 'Acme', product: 'FileCatalyst Workflow', cvss: 9.8, kev: true, epss: 0.91, priority: 'P1', families: ['web'], paths: ['/workflow/servlet/ftpservlet', '/login', '/', '/workflow/servlet/ftpservlet?x=1'] },
  { cve: 'CVE-2026-2222', vendor: 'Microsoft', product: 'Windows', cvss: 7.8, priority: 'P2', families: ['eop'] }, { cve: 'CVE-2026-3333', priority: 'P3', families: [] }];
test('CVE hunt', () => {
  for (const c of [...CVES, ...Object.keys({ web: 1, edge: 1, office: 1, browser: 1, eop: 1, rmm: 1, linux: 1, ai: 1 }).map(f => ({ cve: 'CVE-2026-9999', product: 'X', families: [f] }))]) { clean(c.cve, H.cveKql(c)); clean(c.cve + ' rule', H.cveKql(c, { rule: true })); assert.ok(H.cveKql(c, { rule: true }).length < KQL.RULE_LIMIT); }
  assert.equal(H.cveKql({ cve: 'CVE-2026-1; drop' }), '');
  assert.deepEqual(H.productWords(CVES[0]), ['FileCatalyst', 'Workflow']); assert.deepEqual(H.productWords(CVES[1]), []);
  assert.deepEqual(H.cleanPaths(CVES[0].paths), ['/workflow/servlet/ftpservlet']);
  const r = execute(H.cveKql(CVES[0]), {
    W3CIISLog: [{ Computer: 'WEB1', cIP: BAD, csMethod: 'POST', csUriStem: '/workflow/servlet/ftpservlet', scStatus: '200' }, { Computer: 'WEBZOK', cIP: OK, csMethod: 'GET', csUriStem: '/login', scStatus: '200' }],
    CommonSecurityLog: [{ DeviceVendor: 'Fortinet', SourceIP: BAD, DestinationIP: '10.0.0.5', DeviceAction: 'detected', AdditionalExtensions: 'FTNTFGTattack=Fortra.FileCatalyst.Workflow.SQL.Injection' }, { DeviceVendor: 'Fortinet', SourceIP: OK, DestinationIP: '10.0.0.6', DeviceAction: 'detected', AdditionalExtensions: 'FTNTFGTattack=Other.Zok' }, { DeviceVendor: 'Fortinet', SourceIP: BAD, DestinationIP: '10.0.0.7', DeviceAction: 'dropped', AdditionalExtensions: 'cve=CVE-2026-1111;' }],
    DeviceTvmSoftwareVulnerabilities: [{ DeviceName: 'PC1', CveId: 'CVE-2026-1111', SoftwareName: 'filecatalyst' }, { DeviceName: 'PCZOK', CveId: 'CVE-2020-1' }],
    AzureDiagnostics: [{ Category: 'ApplicationGatewayFirewallLog', Resource: 'waf1', Message: 'rule CVE-2026-1111' }, { Category: 'AuditEvent', Resource: 'zok', Message: 'CVE-2026-1111' }],
  }).rows;
  assert.deepEqual(r.filter(noisy), []);
  assert.equal(r.find(x => x.Host === 'WEB1').Severity, 'High'); assert.equal(r.find(x => /IPS saw/.test(x.Section)).Severity, 'High'); assert.equal(r.find(x => /blocked an attack on this CVE/.test(x.Section)).Severity, 'Low');
  assert.ok(r.some(x => x.Host === 'PC1')); assert.ok(r.some(x => x.Host === 'waf1'));
});
test('actor and keyword hunts', () => {
  const iocs = { ips: ['45.77.1.2'], domains: ['evil-site.top'], sha256: [SHA] };
  for (const [w, m] of [['Akira', { kind: 'ransomware', iocs, cves: ['CVE-2024-40766'] }], ['Play', { kind: 'ransomware' }], ['Scattered Spider', { kind: 'crime' }], ['APT41', { kind: 'apt', origin: 'China' }], ['XWorm', { kind: 'malware', iocs }], ['foo "bar" \n| take 1', {}]]) { clean(w, H.actorKql(w, m)); clean(w + ' rule', H.actorKql(w, m, { rule: true })); }
  assert.throws(() => H.actorKql('ab'));
  const data = { SecurityAlert: [{ CompromisedEntity: 'PC1', AlertName: 'Akira ransomware activity' }, { CompromisedEntity: 'PCZOK', AlertName: 'Sign-in from Akiraville' }], DeviceNetworkEvents: [{ DeviceName: 'PC2', RemoteIP: '45.77.1.2', ActionType: 'ConnectionSuccess' }, { DeviceName: 'PC3', RemoteIP: '45.77.9.9', ActionType: 'ConnectionSuccess' }, { DeviceName: 'PCZOK', RemoteIP: OK, ActionType: 'ConnectionSuccess' }],
    ThreatIntelIndicators: [{ Id: '1', ObservableKey: 'ipv4-addr:value', ObservableValue: '45.77.9.9', IsActive: true, Revoked: false, IsDeleted: false, Data: { name: 'Akira C2' } }, { Id: '2', ObservableKey: 'ipv4-addr:value', ObservableValue: OK, IsActive: true, Revoked: false, IsDeleted: false, Data: { name: 'Other' } }] };
  const r = execute(H.actorKql('Akira', { kind: 'ransomware', iocs }), data).rows;
  assert.deepEqual(r.filter(noisy), []); for (const h of ['PC1', 'PC2', 'PC3']) assert.ok(r.some(x => x.Host === h), h);
  const none = execute(H.actorKql('Akira', { kind: 'ransomware', iocs }), { DeviceNetworkEvents: data.DeviceNetworkEvents }).rows; assert.ok(none.some(x => x.Host === 'PC2'), 'works without a TI table');
  const play = execute(H.actorKql('Play', { kind: 'ransomware' }), { SecurityAlert: [{ CompromisedEntity: 'PC1', AlertName: 'Play ransomware' }, { CompromisedEntity: 'PCZOK', AlertName: 'Google Play app installed' }] }).rows;
  assert.deepEqual(play.map(x => x.Host), ['PC1']);
});
test('hunt-everything, daily report and AI hunts', () => {
  const items = [{ title: 'x', iocs: { ips: ['45.77.1.2'], domains: ['evil-site.top'] } }, { title: 'y', iocs: {} }];
  const all = H.huntAllKql(items, CVES); clean('all', all); clean('all empty', H.huntAllKql([], CVES)); clean('all no cve', H.huntAllKql(items, []));
  const asm = [{ asset: 'www.c.com (10.0.0.5 / .6)', exposure: 'CVE-2025-1234' }, { asset: 'WEB-01', exposure: 'open port' }];
  const rep = H.reportKql({ items, cves: ['cve-2026-1111', 'junk'], ips: ['45.77.1.9', '10.0.0.1'], asm }); clean('report', rep); assert.ok(rep.includes('CVE-2025-1234') && rep.includes('45.77.1.9') && !rep.includes('junk'));
  assert.deepEqual(H.asmAssets(asm), { ips: ['10.0.0.5', '10.0.0.6'], hosts: ['www.c.com'], names: ['WEB-01'] });
  const r = execute(rep, { W3CIISLog: [{ Computer: 'WEB-01', cIP: BAD, csUriStem: '/a', csUriQuery: 'x=../../win.ini', scStatus: '200' }, { Computer: 'WEBZOK', cIP: OK, csUriStem: '/a', csUriQuery: 'x=../../win.ini', scStatus: '200' }], CommonSecurityLog: [{ DeviceVendor: 'Fortinet', SourceIP: BAD, DestinationIP: '10.0.0.6', DeviceAction: 'detected', AdditionalExtensions: 'attack="X.Y";' }, { DeviceVendor: 'Fortinet', SourceIP: OK, DestinationIP: '10.0.9.9', DeviceAction: 'detected', AdditionalExtensions: 'attack="Zok.Y";' }] }).rows;
  assert.deepEqual(r.filter(noisy), []); assert.equal(r.length, 2);
  clean('ai', H.aiKql()); clean('ai rule', H.aiKql({ rule: true }));
});
test('recommendations follow the live reports', () => {
  const now = NOW, mk = (title, d, more = {}) => ({ title, summary: '', published: now - d * 864e5, link: 'https://x', source: 'S', type: 'news', ...more });
  const rec = H.recommend([mk('ClickFix campaign spreads Lumma via fake CAPTCHA', 0.5, { type: 'research' }), mk('Akira ransomware hits SonicWall SSL VPN', 1), mk('Old BYOVD story', 20), mk('New phone released', 0)], { now });
  assert.equal(rec[0].hunt.id, 'clickfix'); assert.ok(rec.some(x => x.hunt.id === 'fg-vpn') && rec.some(x => x.hunt.id === 'ransomware')); assert.ok(!rec.some(x => x.hunt.id === 'vuln-driver'));
  assert.equal(rec[0].why[0].source, 'S'); void day; void at;
});
