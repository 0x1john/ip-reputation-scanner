# SOC Threat Scanner

Threat intelligence, Microsoft Sentinel threat hunting, and IP, domain and file hash reputation on one page.

**Live:** https://ip-reputation-scanner-chi.vercel.app

## What it does

| Page | What you get |
|---|---|
| **Threat intel** | News, research, CISA KEV, NVD, vendor advisories and ransomware leak sites from live sources. CVEs are ranked by real risk (exploited, EPSS, public exploit), with actors, published IOCs, AI-related attacks and a daily report. |
| **Threat hunting** | 70 hunts for Microsoft Sentinel and Defender, ranked by what this week's reports describe. Tick what you want and get **one** KQL query. Paste a report or a list of IOCs to hunt for them, or use the live IOC list. |
| **IP & domain** | AbuseIPDB, OTX, GreyNoise, Talos and, if you want, VirusTotal for thousands of targets at a time. |
| **File hash** | One verdict per file from up to nine malware sources. |

Every query returns the same columns: `Severity, Section, Host, Account, IP, Indicator, Events, FirstSeen, LastSeen, Technique, Detail`.
Tables that a workspace does not have are skipped. Each query can be switched between **Hunt** (7 days by default) and **Alert rule** (1 hour); the page warns when a rule is longer than the 10,000 characters Sentinel allows.

## Files

| File | Job |
|---|---|
| `index.html`, `app.css` | The page |
| `scan.js` | Shared helpers, IP and hash scans, API keys, sign-in |
| `ti.js` | Threat intel and threat hunting |
| `daily.js` | Advisories, daily report, attack surface, Cloudflare trends |
| `kql.js` | Finds IOCs in text and builds KQL. Used by the browser and the server |
| `hunts.js` | The hunt library and the queries for CVEs, actors and reports |
| `api/intel.js`, `intel.js`, `advisory.js`, `report.js`, `cloudflare.js` | Feed, advisories, PDF, alerts |
| `api/team.js`, `auth.js` | Sign-in and the key vault |
| `server.js` | Lookup proxy on Render (the reputation services do not accept calls from a browser) |

The feed sends no KQL. The browser builds every query when it is needed, so `kql.js` and `hunts.js` must be published together with the page and the API.

## Run and test

```bash
npm install
node server.js          # lookup proxy and page on http://localhost:3000 (IP and hash scans)
npx vercel dev          # the whole site, with the Threat intel API

cd test
npm install
npm test
```

The tests check every generated query with Microsoft's own KQL parser against the documented table schemas, then run it on sample logs: each hunt must find the attack and must stay quiet on normal activity.

## Alerts

Vercel calls `/api/intel/cron` about once an hour. `vercel.json` holds 24 daily jobs for this, because the free plan runs each job once a day. `.github/workflows/intel-alerts.yml` is a second way, every six hours. New priority 1 CVEs, new reports with IOCs and new critical advisories go to everyone who switched on e-mail alerts.

The free storage plan allows 2,000 writes and 10,000 reads in 30 days and locks the store for 30 days above that, team sign-in included. So a check without news writes nothing, the Threats Watcher data is saved every three hours, and page visits never write. Keep it that way when you change `api/intel.js`.

## Privacy

API keys are never written to `localStorage`. Without sign-in they live only in the current tab (`sessionStorage`). Keys of verified team members are encrypted and kept in the team vault. Text pasted on the Threat hunting page stays in the browser.

## Team sign-in & key vault

Only addresses on the allowed company domain (or listed in `ALLOWED_EMAILS`) can sign in and save API keys. They sign in with an emailed 6-digit code (10-minute expiry, 5 attempts, 60 s resend cooldown, max 6 codes/hour); the session lasts 7 days.

- **My keys**: personal, visible only to that user.
- **Team keys**: shared by every verified user. If `TEAM_ADMINS` is set, only those emails can change them; everyone else sees them read-only.
- Scans use personal keys first, then team keys (VT/AbuseIPDB rotate across all of them).
- **Not signed in:** keys work for the current browser tab only (`sessionStorage`) and are never saved. Keys that were saved in `localStorage` by older versions are moved out of it automatically.

### How it runs
- `api/team.js` is a Vercel function that serves `/api/auth/*` and `/api/vault*` (see `vercel.json`); the logic is in `auth.js`.
- Storage is a **private** Vercel Blob store (`scanner-key-vault`). Key sets are AES-256-GCM encrypted with a key derived from `APP_SECRET`, and blob names are hashed, so the store holds no readable keys or emails. One-time codes are stored only as HMAC hashes.
- Sessions are HMAC-signed tokens (no cookies).

### Vercel environment variables
| Variable | Value |
|---|---|
| `APP_SECRET` | random 64 chars, already set. Changing it signs everyone out and makes stored keys unreadable |
| `BLOB_READ_WRITE_TOKEN` | set automatically by the linked Blob store |
| **Email, any one of:** | |
| `SMTP_USER` + `SMTP_PASS` | e.g. a Gmail/Google Workspace address + its 16-char app password (`SMTP_HOST`/`SMTP_PORT` default to Gmail 465) |
| `BREVO_API_KEY` + `OTP_FROM_EMAIL` | Brevo API key + a verified Brevo sender |
| `RESEND_API_KEY` + `OTP_FROM_EMAIL` | Resend key + sender on a verified domain |
| `TEAM_ADMINS` *(optional)* | comma-separated emails allowed to edit team keys |
| `ALLOWED_EMAIL_DOMAIN` | company email domain allowed to sign in (no default; never shown in the UI or API) |
| `ALLOWED_EMAILS` *(optional)* | extra individual addresses allowed to sign in |
| `OTP_DAILY_CAP` *(optional)* | max sign-in code e-mails per day, all addresses together (default 100) |
| `INTEL_ALERT_TO` *(optional)* | addresses that always get the threat intel alerts |
| `CRON_SECRET` *(optional)* | sent by the schedulers. Without it the alert job runs at most once every 4 minutes |
| `WATCHER_PUSH_SECRET` *(optional)* | shared secret for `tools/watcher-bridge` |
| `NVD_API_KEY` *(optional)* | higher NVD request limit |
| `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ZONE_IDS` *(optional)* | attack trends in the daily report |
| `ANTHROPIC_API_KEY` *(optional)* | turns on AI-written rules |

`GET /api/auth/config` reports only whether sign-in is enabled.
