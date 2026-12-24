'use strict';
// IOC extraction and IOC hunts: every combination must parse, find the planted rows and stay silent on look-alikes.
const { test } = require('node:test'), assert = require('node:assert/strict');
const KQL = require('../kql.js'), { check, columns, execute } = require('./kqlrun.js');
const clean = (name, q) => { const d = check(q); assert.deepEqual(d.map(x => `${name}: ${x.code} ${x.msg} | ${x.src}`), []); };
const COLS = KQL.COLUMNS;
const SHA = 'ab12'.repeat(16), SHA_1 = 'cd34'.repeat(10), MD5 = 'ef56'.repeat(8);
const all = { ips: ['45.77.1.2', '185.220.101.5'], ip6: ['2a02:6b8::feed'], cidrs: ['91.92.240.0/24'], domains: ['evil-site.top', 'cdn.bad.net'], urls: ['https://pastebin.com/raw/abc123', 'https://drop.evil2.top/x.ps1'], emails: ['boss@evil-mail.top'], sha256: [SHA], sha1: [SHA_1], md5: [MD5], userAgents: ['artex', 'art tool'] };
const many = Array.from({ length: 200 }, (_, i) => `d${i}.evil.top`);
const combos = { all, ips: { ips: all.ips }, ip6: { ip6: all.ip6 }, cidr: { cidrs: all.cidrs }, dom: { domains: all.domains }, url: { urls: [all.urls[0]] }, sha256: { sha256: all.sha256 }, sha1: { sha1: all.sha1 }, md5: { md5: all.md5 }, two: { sha256: all.sha256, md5: all.md5 }, ua: { userAgents: all.userAgents }, mail: { emails: all.emails }, ipua: { ips: all.ips, userAgents: all.userAgents }, many: { domains: many, ips: all.ips }, manyOnly: { domains: many }, manyHash: { domains: many, sha256: all.sha256 }, cidrDom: { cidrs: all.cidrs, domains: all.domains } };

for (const [n, i] of Object.entries(combos)) test(`IOC hunt parses: ${n}`, () => {
  const hunt = KQL.iocKql(i, 'Test "quoted" title\n// https://x.y/z'), rule = KQL.iocKql(i, 't', { rule: true });
  clean(n, hunt); clean(n + ' rule', rule);
  assert.deepEqual(columns(hunt).map(c => c.split(':')[0]), COLS);
  assert.ok(!/\n\n/.test(hunt), 'no blank lines');
  if (!/^all$|many|cidrDom/.test(n)) assert.ok(rule.length < KQL.RULE_LIMIT, `rule ${n} is ${rule.length} characters`);
});

const T = { // [table, malicious row, look-alike row that must not match]
  DeviceNetworkEvents: [{ DeviceName: 'PC1', RemoteIP: '45.77.1.2', InitiatingProcessFileName: 'a.exe', ActionType: 'ConnectionSuccess' }, { DeviceName: 'OK1', RemoteIP: '45.77.1.20', RemoteUrl: 'notevil-site.top' }],
  DeviceEvents: [{ DeviceName: 'PC2', ActionType: 'DnsQueryResponse', AdditionalFields: { DnsQueryString: 'www.evil-site.top' } }, { DeviceName: 'OK2', ActionType: 'DnsQueryResponse', AdditionalFields: { DnsQueryString: 'evil-site.top.good.com' } }],
  DeviceProcessEvents: [{ DeviceName: 'PC3', FileName: 'curl.exe', ProcessCommandLine: 'curl https://pastebin.com/raw/abc123 -o a' }, { DeviceName: 'OK3', FileName: 'curl.exe', ProcessCommandLine: 'curl https://pastebin.com/raw/other' }],
  DeviceFileEvents: [{ DeviceName: 'PC4', FileName: 'x.dll', SHA256: SHA }, { DeviceName: 'OK4', FileName: 'y.dll', SHA256: 'ff'.repeat(32) }],
  DeviceLogonEvents: [{ DeviceName: 'PC5', RemoteIP: '::ffff:45.77.1.2', ActionType: 'LogonSuccess' }, { DeviceName: 'OK5', RemoteIP: '10.0.0.5', ActionType: 'LogonSuccess' }],
  SigninLogs: [{ UserPrincipalName: 'u1@c.com', IPAddress: '2a02:6b8::feed', ResultType: '0' }, { UserPrincipalName: 'ok@c.com', IPAddress: '2a02:6b8::fee', ResultType: '0' }],
  AADNonInteractiveUserSignInLogs: [{ UserPrincipalName: 'u2@c.com', IPAddress: '91.92.240.77', ResultType: '0' }, { UserPrincipalName: 'ok2@c.com', IPAddress: '91.92.241.77', ResultType: '0' }],
  CloudAppEvents: [{ AccountDisplayName: 'u3', IPAddress: '185.220.101.5' }, { AccountDisplayName: 'ok3', IPAddress: '185.220.101.6' }],
  AuditLogs: [{ OperationName: 'Add member to role', InitiatedBy: { user: { ipAddress: '45.77.1.2', userPrincipalName: 'adm@c.com' } } }, { OperationName: 'x', InitiatedBy: { user: { ipAddress: '8.8.8.8', userPrincipalName: 'okadm@c.com' } } }],
  OfficeActivity: [{ UserId: 'u4@c.com', ClientIP: '[45.77.1.2]:4431', Operation: 'MailItemsAccessed' }, { UserId: 'ok4@c.com', ClientIP: '145.77.1.2:55' }],
  AzureActivity: [{ Caller: 'u5@c.com', CallerIpAddress: '45.77.1.2' }, { Caller: 'ok5@c.com', CallerIpAddress: '45.77.1.3' }],
  EmailEvents: [{ RecipientEmailAddress: 'u6@c.com', SenderFromAddress: 'boss@evil-mail.top', SenderFromDomain: 'evil-mail.top', DeliveryAction: 'Delivered' }, { RecipientEmailAddress: 'ok6@c.com', SenderFromAddress: 'hr@evil-mail.top.au', SenderFromDomain: 'evil-mail.top.au' }],
  EmailUrlInfo: [{ Url: 'https://drop.evil2.top/x.ps1', UrlDomain: 'drop.evil2.top' }, { Url: 'https://evil2.top.com/', UrlDomain: 'evil2.top.com' }],
  UrlClickEvents: [{ AccountUpn: 'u7@c.com', Url: 'http://a.b.cdn.bad.net/q', ActionType: 'ClickAllowed' }, { AccountUpn: 'ok7@c.com', Url: 'https://good.com/?u=cdn.bad.net.uk', ActionType: 'ClickAllowed' }],
  EmailAttachmentInfo: [{ RecipientEmailAddress: 'u8@c.com', SHA256: SHA, FileName: 'inv.zip' }, { RecipientEmailAddress: 'ok8@c.com', SHA256: 'ee'.repeat(32) }],
  CommonSecurityLog: [{ DeviceName: 'FW', SourceIP: '10.1.1.9', SourceHostName: 'SRV9', DestinationIP: '45.77.1.2', DeviceAction: 'accept' }, { DeviceName: 'FW', SourceIP: '10.1.1.8', SourceHostName: 'OK8', DestinationIP: '45.77.12.2', DeviceAction: 'accept' }],
  DnsEvents: [{ Name: 'evil-site.top', ClientIP: '10.0.0.7', Computer: 'DC1' }, { Name: 'evil-site.topaz', ClientIP: '10.0.0.99', Computer: 'DC1' }],
  W3CIISLog: [{ Computer: 'WEB1', cIP: '1.2.3.4', csMethod: 'GET', csUriStem: '/', csUserAgent: 'art+tool/1.0', scStatus: '200' }, { Computer: 'WEBOK', cIP: '1.2.3.4', csUserAgent: 'startool', scStatus: '200' }],
  CloudflareV2_CL: [{ ClientRequestHost: 'w.c.com', ClientIP: '45.77.1.2', ClientRequestMethod: 'POST', EdgeResponseStatus: 200 }, { ClientRequestHost: 'ok.c.com', ClientIP: '45.77.1.22', EdgeResponseStatus: 200 }],
  SecurityEvent: [{ Computer: 'DC2', EventID: 4624, IpAddress: '::ffff:45.77.1.2', Account: 'C\\u9' }, { Computer: 'DCOK', EventID: 4624, IpAddress: '-' }],
  Syslog: [{ Computer: 'LX1', SyslogMessage: 'Accepted password for root from 45.77.1.2 port 22' }, { Computer: 'LXOK', SyslogMessage: 'Accepted password from 145.77.1.2 port 22' }],
  SecurityAlert: [{ CompromisedEntity: 'PCA', AlertName: 'Bad', Entities: '[{"Address":"45.77.1.2"}]' }, { CompromisedEntity: 'PCOK', AlertName: 'Ok', Entities: '[{"Address":"45.77.1.21"}]' }],
};
const data = Object.fromEntries(Object.entries(T).map(([t, r]) => [t, r]));
test('IOC hunt finds every planted row and no look-alike', () => {
  const r = execute(KQL.iocKql(all, 't'), data);
  const text = r.rows.map(x => `${x.Section} | ${x.Host} | ${x.Account} | ${x.IP} | ${x.Indicator}`);
  assert.equal(r.rows.filter(x => /OK/i.test(x.Host + x.Account) || /45\.77\.1\.2\d|145\.77/.test(x.IP)).length, 0, text.join('\n'));
  assert.equal(r.rows.length, Object.keys(T).length, text.join('\n'));
  assert.deepEqual(r.rows.map(x => x.Severity).sort((a, b) => 'HML'.indexOf(a[0]) - 'HML'.indexOf(b[0])), r.rows.map(x => x.Severity), 'sorted by severity');
  const by = (s) => r.rows.find(x => x.Section === s);
  assert.equal(by('Endpoint connected to an IOC').Indicator, '45.77.1.2');
  assert.equal(by('User clicked an IOC link').Indicator, 'cdn.bad.net');
  assert.equal(by('Command line contains an IOC').Host, 'PC3');
  assert.equal(by('Firewall: internal host went to an IOC').Host, 'SRV9');
  assert.equal(by('Firewall: internal host went to an IOC').Severity, 'High');
});
test('one leg per IOC type also finds its rows when it is the only type', () => {
  const n = (i) => execute(KQL.iocKql(i, 't'), data).rows.filter(x => !/OK/i.test(x.Host + x.Account)).length;
  assert.ok(n(combos.ips) >= 11); assert.ok(n(combos.cidr) >= 1); assert.ok(n(combos.dom) >= 3); assert.ok(n(combos.sha256) >= 2); assert.equal(n(combos.ua), 1); assert.equal(n(combos.mail), 1);
  const big = execute(KQL.iocKql(combos.many, 't'), { ...data, DeviceNetworkEvents: [{ DeviceName: 'PCM', RemoteUrl: 'x.d150.evil.top' }, { DeviceName: 'OKM', RemoteUrl: 'd1500.evil.top' }] }).rows;
  assert.ok(big.some(x => x.Host === 'PCM')); assert.ok(!big.some(x => x.Host === 'OKM'));
});
test('severity comes from the worst event, blocked traffic is lower', () => {
  const r = execute(KQL.iocKql({ ips: ['45.77.1.2'] }, 't'), { CommonSecurityLog: [...Array(20).fill(0).map(() => ({ SourceIP: '45.77.1.2', DestinationIP: '10.0.0.1', DeviceAction: 'deny' })), { SourceIP: '45.77.1.2', DestinationIP: '10.0.0.1', DeviceAction: 'accept' }] }).rows;
  assert.equal(r.length, 1); assert.equal(r[0].Severity, 'Medium'); assert.equal(r[0].Events, 21);
});
test('exclusions and the table filter', () => {
  const opt = { exclude: { ips: ['45.77.0.0/16'], hosts: ['PC1'], accounts: ['U1@c.com'] } }, qx = KQL.iocKql(all, 't', opt); clean('exclude', qx);
  const r = execute(qx, data).rows;
  assert.ok(!r.some(x => x.Host === 'PC1' || x.Account === 'u1@c.com' || x.IP === '45.77.1.2'));
  const f = KQL.iocKql(all, 't', { tables: ['SigninLogs'] }); clean('tables', f);
  assert.deepEqual([...new Set(execute(f, data).used)], ['SigninLogs']);
});
test('hunts over a watchlist and over the live CSV', () => {
  const wl = KQL.listKql({ watchlist: 'TI_FEED_IOC', title: 'wl' }), live = KQL.listKql({ url: 'https://example.com/a.csv?days=30', title: 'live' });
  clean('watchlist', wl); clean('live', live);
  assert.deepEqual(columns(live).map(c => c.split(':')[0]), [...COLS, 'Threat']);
  const _watchlist = [{ SearchKey: '45.77.1.2', IndicatorType: 'ipv4', Threat: 'Botnet X' }, { SearchKey: 'evil-site.top', IndicatorType: 'domain', Threat: 'Stealer Y' }, { SearchKey: SHA, IndicatorType: 'sha256', Threat: 'Z' }, { SearchKey: 'https://pastebin.com/raw/abc123', IndicatorType: 'url', Threat: 'Paste' }];
  const a = execute(wl, { ...data, _watchlist }).rows, b = execute(live, { ...data, _external: _watchlist.map(x => ({ IndicatorValue: x.SearchKey, ...x })) }).rows;
  assert.ok(a.length >= 14); assert.deepEqual(a, b);
  assert.equal(a.find(x => x.Host === 'PC1').Threat, 'Botnet X'); assert.ok(!a.some(x => /OK/.test(x.Host + x.Account)));
});
test('extraction: real IOCs only', () => {
  const t = KQL.extractIocs('C2 at 45.77[.]1[.]2 and hxxps://evil-site[.]top/a.exe, see https://blog.vendor.com and version 10.0.19041.1. docs 192.0.2[.]5, dns 8.8.8[.]8, microsoft[.]com, trycloudflare[.]com, foo.trycloudflare[.]com');
  assert.deepEqual(t.ips, ['45.77.1.2']); assert.deepEqual(t.domains, ['evil-site.top', 'foo.trycloudflare.com']); assert.deepEqual(t.urls, ['https://evil-site.top/a.exe']);
  const e = KQL.extractIocs(`EtherHiding contract 0x${'a1'.repeat(20)} tx ${'b2'.repeat(32)}`); assert.equal(e.sha256, undefined); assert.equal(e.sha1, undefined);
  assert.equal(KQL.extractIocs(`ja3: ${MD5}`).md5, undefined); assert.deepEqual(KQL.extractIocs(`SHA256: ${SHA}`).sha256, [SHA]);
  const l = KQL.extractIocs('45.77.1.2\nevil-site.top\nhttps://pastebin.com/raw/abc123\n10.0.0.1\n91.92.240.0/24\nbad@evil-mail.top\nreport.docx\n2a02:6b8::feed', '', { loose: true });
  assert.deepEqual([l.ips, l.cidrs, l.emails, l.ip6, l.urls], [['45.77.1.2'], ['91.92.240.0/24'], ['bad@evil-mail.top'], ['2a02:6b8::feed'], ['https://pastebin.com/raw/abc123']]);
  assert.ok(l.ignored.some(x => x.v === '10.0.0.1')); assert.ok(!(l.domains || []).includes('report.docx'));
  assert.deepEqual(KQL.cleanIocs({ domains: ['google.com', 'pastebin.com', 'evil-site.top'], ips: ['10.0.0.1', '8.8.8.8', '45.77.1.2'] }), { ips: ['45.77.1.2'], domains: ['evil-site.top'] });
});
test('a hostile article title cannot leave its comment', () => {
  const q = KQL.iocKql({ ips: ['45.77.1.2'] }, 'Bad\u2028DeviceInfo | take 1 \r| where 1==1 "'); clean('title', q);
  assert.ok(!q.split('\n').some(l => /^\s*DeviceInfo/.test(l)));
});
