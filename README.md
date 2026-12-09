# IP Reputation Scanner

A browser-based IP reputation scanner that checks IPs against **VirusTotal**, **AbuseIPDB**, and **Cisco Talos** simultaneously.

**[Live Demo →](https://0x1john.github.io/ip-reputation-scanner)**

## Features

- **Multi-key rotation** — up to 4 API keys per service, auto-switches on rate limit
- **Bulk scanning** — handles 4000+ IPs via a concurrent queue with pause/resume/stop
- **Flexible IP input** — paste IPs separated by comma, space, newline, quotes (`'` `"`) or upload a CSV/TXT file
- **3 services** — VirusTotal, AbuseIPDB, Cisco Talos (link-based, or via CORS proxy)
- **Real-time results** — live table with color-coded reputation scores as scans complete
- **Hash scanning with VirusTotal-style scoring** — each MD5/SHA1/SHA256 gets a detection ring (`X / Y` security vendors that flagged it), the VT popular threat label, community score, and a hover list of the flagging engines. Without a VT key (or if VT has no record) the ring falls back to `X / N` intel sources (MalwareBazaar, ThreatFox, OTX, Hybrid Analysis, MalShare, NSRL). Verdict: ≥3 vendors or a strong intel hit → malicious, 1–2 → suspicious, 0 → clean
- **Export** — download results as CSV or JSON
- **No backend** — pure browser tool, API keys stored in localStorage only

## Setup

### 1. Host on GitHub Pages

```bash
git init
git add index.html README.md
git commit -m "Add IP reputation scanner"
git remote add origin https://github.com/0x1john/ip-reputation-scanner.git
git push -u origin main
```

Then go to your repo **Settings → Pages → Source: main branch** and save.

Your tool will be live at `https://0x1john.github.io/ip-reputation-scanner`

### 2. Get API Keys

| Service | Free Tier | Link |
|---------|-----------|------|
| VirusTotal | 4 requests/min | https://www.virustotal.com/gui/user/me/apikey |
| AbuseIPDB | 1,000 checks/day | https://www.abuseipdb.com/account/api |
| Cisco Talos | No API key needed | Links provided automatically |

Enter up to **4 keys per service** in the API Keys panel. Keys auto-rotate when rate limits are hit.

## Rate Limits & Bulk Scanning

For 4,000 IPs with 4 VirusTotal keys (free tier, 4 req/min each = 16 req/min total):
- ~250 minutes to complete all VirusTotal checks
- Use **Pause/Resume** to manage the session
- Results export to CSV/JSON at any point

**Recommended settings for bulk scans:**
- Workers: 3
- VT Delay: 15000ms (free tier) or 1000ms (premium)

## Cisco Talos

Talos has no public API. The tool provides a direct link to each IP's Talos page. If you run a CORS proxy (e.g., [corsproxy.io](https://corsproxy.io)), enter the proxy URL in the Cisco Talos section to attempt live reputation fetching.

## Privacy

API keys are never written to `localStorage`. Signed-out users' keys live only in the current tab (`sessionStorage`). Verified @cybersecon.com users' keys are encrypted by the proxy and stored in the team vault (see below). Lookups go through the proxy to the reputation APIs.


## Team sign-in & key vault (@cybersecon.com)

Only `@cybersecon.com` users can save API keys. They sign in with an emailed 6-digit code (10-minute expiry, 5 attempts, 60 s resend cooldown); the session lasts 7 days. Keys are encrypted with AES-256-GCM by the proxy before being stored in Supabase.

- **My keys**: personal, visible only to that user.
- **Team keys**: shared by every verified user. If `TEAM_ADMINS` is set, only those emails can change them; everyone else sees them read-only.
- Scans use personal keys first, then team keys (VT/AbuseIPDB rotate across all of them).
- **Not signed in:** keys work for the current browser tab only (`sessionStorage`) and are never saved. Keys that were saved in `localStorage` by older versions are moved out of it automatically.

### Setup
1. **Supabase**: create a new project and run [`vault-schema.sql`](vault-schema.sql) in the SQL editor. Copy the Project URL and the `service_role` key (Settings → API).
2. **Brevo**: create a free account, verify a sender address (Senders & IP → Senders), and create an API key (SMTP & API → API keys).
3. **Render** → service → Environment, add:

| Variable | Value |
|---|---|
| `APP_SECRET` | 32+ random characters (use Render's *Generate*). Changing it signs everyone out and makes stored keys unreadable |
| `SUPABASE_URL` | `https://<project>.supabase.co` |
| `SUPABASE_SERVICE_KEY` | the `service_role` key |
| `BREVO_API_KEY` | Brevo API key |
| `OTP_FROM_EMAIL` | the verified Brevo sender |
| `TEAM_ADMINS` *(optional)* | comma-separated emails allowed to edit team keys |
| `ALLOWED_EMAIL_DOMAIN` *(optional)* | defaults to `cybersecon.com` |

`GET /api/auth/config` reports whether sign-in is enabled (and which variables are missing).
