#!/usr/bin/env python3
"""Threats Watcher -> SOC Threat Scanner bridge (runs on the Kali VM, cron every 5 min).

Reads Thales Watcher's trending words, their source articles and the AI summaries from the
local Watcher API, and pushes them to https://ip-reputation-scanner-chi.vercel.app/api/intel/watcher
(Threat Intel tab -> Threats Watcher). Standard library only.

Author: Johnson Patel. © 2026 Johnson Patel.

Config: ~/watcher-bridge/.env (chmod 600)
  WATCHER_URL=https://192.168.191.130      # Watcher behind traefik (self-signed cert)
  PUSH_URL=https://ip-reputation-scanner-chi.vercel.app/api/intel/watcher
  PUSH_SECRET=...                          # same value as WATCHER_PUSH_SECRET on Vercel
"""
import json, os, ssl, sys, time, urllib.request
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))


def load_env(path):
    env = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith('#') and '=' in line:
                k, v = line.split('=', 1)
                env[k.strip()] = v.strip()
    return env


CFG = load_env(os.path.join(HERE, '.env'))
BASE = CFG.get('WATCHER_URL', 'https://192.168.191.130').rstrip('/')
LOCAL_TLS = ssl.create_default_context()
LOCAL_TLS.check_hostname = False
LOCAL_TLS.verify_mode = ssl.CERT_NONE  # only for the local Watcher's self-signed cert; the push to Vercel verifies TLS


def wget(path, timeout=30):
    req = urllib.request.Request(BASE + path, headers={'Accept': 'application/json'})
    with urllib.request.urlopen(req, timeout=timeout, context=LOCAL_TLS) as r:
        return json.loads(r.read().decode('utf-8'))


def main():
    t0 = time.time()
    by_volume = wget('/api/threats_watcher/trendyword/?page_size=100')
    rising = wget('/api/threats_watcher/trendyword/?page_size=40&ordering=-rising')
    words = {}
    for w in by_volume.get('results', []) + rising.get('results', []):
        words[w['id']] = w
    words = list(words.values())

    # source articles for the hottest words
    hot = sorted(words, key=lambda w: (w.get('mentions_24h') or 0, w.get('rising') or 0, w.get('occurrences') or 0), reverse=True)[:50]

    def detail(w):
        try:
            d = wget(f"/api/threats_watcher/trendyword/{int(w['id'])}/", timeout=20)
            w['posts'] = [p.get('url') for p in d.get('posts', [])[:8]]
        except Exception as e:  # keep the word without links
            print('detail failed', w.get('name'), e, file=sys.stderr)

    with ThreadPoolExecutor(8) as ex:
        list(ex.map(detail, hot))

    summaries = wget('/api/threats_watcher/summary/')
    if isinstance(summaries, dict):
        summaries = summaries.get('results', [])
    summaries = sorted(summaries, key=lambda s: s.get('created_at') or '', reverse=True)[:40]

    body = json.dumps({
        'generated': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'total': by_volume.get('count'),
        'words': words,
        'summaries': summaries,
    }).encode('utf-8')
    req = urllib.request.Request(CFG['PUSH_URL'], data=body, method='POST', headers={
        'Content-Type': 'application/json',
        'Authorization': 'Bearer ' + CFG['PUSH_SECRET'],
        'User-Agent': 'watcher-bridge/1.0',
    })
    with urllib.request.urlopen(req, timeout=60) as r:
        res = r.read().decode('utf-8')
    print(time.strftime('%F %T'), f'pushed {len(words)} words, {len(summaries)} summaries, {len(body) // 1024} KB in {time.time() - t0:.1f}s ->', res)


if __name__ == '__main__':
    try:
        main()
    except Exception as e:
        print(time.strftime('%F %T'), 'ERROR', e, file=sys.stderr)
        sys.exit(1)
