'use strict';
// What is allowed into the live feed, and how its text is cleaned.
const test = require('node:test'), assert = require('node:assert');
const { _h: { parseRss, tidy, clip, tidySummary, liveWatcher } } = require('../intel.js');
const { extractCves } = require('../kql.js');
const enc = s => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const rss = items => `<rss><channel>${items.map(([t, d, l]) => `<item>${t ? `<title>${enc(t)}</title>` : ''}<link>${l || 'https://example.org/' + Math.random()}</link><pubDate>Thu, 24 Dec 2026 10:00:00 GMT</pubDate><description>${enc(d)}</description></item>`).join('')}</channel></rss>`;
const social = { name: 'Mastodon', type: 'social' }, news = { name: 'News', type: 'news' };
const titles = (feed, items) => tidy(parseRss(rss(items), feed), feed).map(i => i.title);

test('social posts: a split link is not a second CVE, no emojis, no tags', () => {
  const post = '<p>🚨 CVE-2026-155818 : Zbtlink router flaw exploited #CVE #infosec</p><p><a href="https://x.test/CVE-2026-155818"><span class="invisible">https://</span><span class="ellipsis">x.test/CVE-2026-1558</span><span class="invisible">18</span></a></p>';
  const [i] = tidy(parseRss(rss([['', post]]), social), social);
  assert.equal(i.title, 'CVE-2026-155818 : Zbtlink router flaw exploited');
  assert.deepEqual(extractCves(i.title + ' ' + i.summary), ['CVE-2026-155818']);
  assert.ok(!/[<>]|🚨/u.test(i.title + i.summary));
});
test('social posts: robots, repeats, other languages and small talk are left out', () => {
  assert.deepEqual(titles(social, [
    ['', '<p>EUVD-2026-166743</p><p>Score: 6.5/10 vulnerability</p>'],
    ['', '<p>New security advisory:</p><p>CVE-2026-1111 affects multiple systems.</p>'],
    ['', '<p>CVE-2026-2222 is exploited in the wild, patch now</p>'],
    ['', '<p>Another account: CVE-2026-2222 exploited</p>'],
    ['', '<p>iPhone, aggiorna subito: Apple corregge una falla zero-day già usata per spiare la vittima</p>'],
    ['', '<p>Happy holidays to the whole community</p>'],
  ]), ['CVE-2026-2222 is exploited in the wild, patch now']);
});
test('Hacker News: only security headlines, no Show HN', () => {
  const hn = { name: 'Hacker News (YC)', type: 'social', kind: 'hn' }, mk = title => ({ title, summary: '', source: hn.name });
  assert.deepEqual(tidy(['Experts raise alarm after FDA permits trial to treat cancer with bleach', 'Show HN: Token Gobbler, a hacking game', 'Fidelity Data Breach', 'Brake Before Reaching the Cliff', 'Critical JSON.parse Vulnerability in Node.js'].map(mk), hn).map(i => i.title), ['Fidelity Data Breach', 'Critical JSON.parse Vulnerability in Node.js']);
});
test('news: adverts and podcasts are left out, reports stay', () => {
  assert.deepEqual(titles(news, [['[Virtual Event] Zero trust day', 'x'], ['ISC Stormcast For Monday', 'x'], ['Webinar: stop ransomware', 'x'], ['Hackers register fake domains for a phishing kit', 'x']]), ['Hackers register fake domains for a phishing kit']);
});
test('AI incidents: one report for each incident, war news left out', () => {
  const ai = { name: 'AI Incident Database', type: 'news', mixed: true, only: /hack|cyber|attack/i, not: /\bdrones?\b/i };
  const out = tidy(parseRss(rss([
    ['AI agent breaks into a lender', 'An agent hacked it ... (https://incidentdatabase.ai/cite/1909#8752)'],
    ['Group traces the AI agent', 'The same hack ... (https://incidentdatabase.ai/cite/1909#8753)'],
    ['Cyberangriff auf Infomaniak', 'hacker ... (https://incidentdatabase.ai/cite/1910#1)'],
    ['Drones attack the city', 'attack by drones (https://incidentdatabase.ai/cite/1911#1)'],
  ]), ai), ai);
  assert.deepEqual(out.map(i => i.title), ['AI agent breaks into a lender']);
  assert.ok(!/incidentdatabase/.test(out[0].summary));
});
test('text is cut at the end of a word and publisher boilerplate is removed', () => {
  assert.equal(clip('one two CVE-2026-156441 three', 18), 'one two…');
  assert.equal(clip('short', 20), 'short');
  assert.equal(tidySummary('Patch now. The post Two CatDV Zero-Days appeared first on SecurityWeek .'), 'Patch now.');
  assert.equal(tidySummary('AI tools were used in the attack. [...]'), 'AI tools were used in the attack.');
  assert.equal(tidySummary('portals for parking fines, utility'), 'portals for parking fines, utility…');
});
test('a CVE number that was cut off is not read as another CVE', () => {
  assert.deepEqual(extractCves('fixed CVE-2026-1564... then CVE-2026-156441, CVE-2026-9999… and CVE-2026-1111 [...] CVE-2026-2222. End'), ['CVE-2026-156441', 'CVE-2026-2222']);
});
test('Threats Watcher words older than a day are not used', () => {
  const now = Date.now(), w = h => ({ pushedAt: now - h * 36e5, words: [{ name: 'CVE-2026-1111', posts: 5, m24: 0 }] });
  assert.equal(liveWatcher(w(45), now), null); assert.equal(liveWatcher(null), null);
  assert.equal(liveWatcher(w(2), now).words.length, 1);
});
