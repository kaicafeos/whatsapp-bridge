# Kai Cafe OS — WhatsApp SERVER bridge (free, no Meta API, no laptop)

One small cloud server sends automatic WhatsApp for **many cafes**. Each cafe
pairs once and scans one QR with a **spare WhatsApp number**. Sessions are
stored encrypted in Supabase, so restarts/redeploys normally need **no QR
rescan**. Nothing runs on the cafe laptop.

> ⚠️ Unofficial linked-device sending. WhatsApp may ban the number,
> especially for bulk offers. **Spare number per cafe**, never a main
> personal number. Normal bill/salary messages are the safe use.

## Before you start (one time)

1. In Supabase SQL Editor run `server-bridge-upgrade.sql`
   (after `whatsapp-bridge-upgrade.sql`).
2. Keep these ready — you will paste them **only into the host dashboard**,
   never in chat or code:
   - `SUPABASE_URL` — `https://<your-ref>.supabase.co`
   - `SUPABASE_SERVICE_ROLE_KEY` — Supabase → Settings → API → `service_role`
     (secret; server only)
   - `BRIDGE_ADMIN_TOKEN` — any long random password you invent
     (Render can generate it; changing it later = QR rescan for every cafe)

## Option A — Render free (recommended)

Render deploys from GitHub, so:

1. Download `whatsapp-server-bridge.zip` from Message centre, unzip.
2. Create a **private** GitHub repo and upload the unzipped files
   (`index.js`, `package.json`, `Dockerfile`, `render.yaml`, `README.md`).
3. [render.com](https://render.com) → sign up free → **New + → Blueprint** →
   connect that repo. Render reads `render.yaml`.
   - No Blueprint? **New + → Web Service** → same repo → Runtime **Docker**,
     Plan **Free**, Health Check Path `/health`.
4. When asked, fill `SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY`.
   `BRIDGE_ADMIN_TOKEN` is generated — copy it from the service's
   **Environment** tab.
5. Deploy. Your server URL looks like
   `https://kai-whatsapp-bridge.onrender.com`.
6. **Keep it awake:** Render free spins down after ~15 min without inbound
   traffic and takes ~1 min to wake (queued messages wait safely and send on
   wake — nothing is lost). For near-instant sending, add a free
   [UptimeRobot](https://uptimerobot.com) monitor pinging
   `https://YOUR-SERVER/health` every 5–10 minutes. The bridge also
   self-pings every 10 minutes.
7. In Kai Cafe OS: Settings → Message centre → WhatsApp mode
   **Server bridge** → paste the server URL → Save → **Add bridge**
   (slug + 6-digit code).
8. Open `https://YOUR-SERVER/admin?token=YOUR_BRIDGE_ADMIN_TOKEN` →
   enter slug + code → scan the QR with the spare WhatsApp
   (Settings → Linked devices → Link a device).
9. Send a test WhatsApp from Message centre. Done — automatic from now on.

## Option B — Railway / Fly.io

- **Railway:** New Project → Deploy from GitHub repo (same repo) → it detects
  the Dockerfile → Variables tab: add the 3 env vars → Settings → Networking
  → Generate Domain. Trial/free credits apply; check current pricing.
- **Fly.io:** `fly launch` in this folder (uses the Dockerfile),
  `fly secrets set SUPABASE_URL=… SUPABASE_SERVICE_ROLE_KEY=… BRIDGE_ADMIN_TOKEN=…`,
  `fly deploy`. Small always-on machine; check current free allowance.

## Adding more cafes (selling to other owners)

Same server, no new deploy: each cafe owner taps **Connect WhatsApp** in
Message centre and scans the QR shown in the app with their spare number.
Nothing to install, nowhere else to go. Each cafe's queue, cap (300/day)
and session are separate. One bridge row per cafe recommended.

## How it works / safety

- Claims only its own cafe's queued WhatsApp rows, only while that cafe's
  mode is `bridge`; 3–8s random delay, one at a time, daily cap, retry
  backoff up to 5 attempts (existing outbox rules).
- Baileys auth state + bridge token: AES-256-GCM encrypted in
  `whatsapp_bridge_sessions`, RLS on, no anon/authenticated access —
  only this server's service-role key can read it.
- `/health` and `/` are public status only (counts, no numbers/tokens).
  `/admin` needs `BRIDGE_ADMIN_TOKEN`. In-app API (`/api/connect|qr|status|
  disconnect`) is CORS-locked to the Kai Cafe OS origin (env
  `ALLOWED_ORIGINS` to change), rate-limited, and QR/status need the random
  session token returned once at connect (only its hash stored, 30-min
  expiry). Pairing codes are single-use.
- Text messages only. Developer-scope WhatsApp (licence/support) is not
  covered by a cafe bridge.

## Troubleshooting

- **QR again after redeploy?** `BRIDGE_ADMIN_TOKEN` changed, or the session
  row was deleted. Rescan once; keep the token stable.
- **First message slow (~1 min):** free host was asleep. Add UptimeRobot.
- **Logged out:** phone removed the linked device, or number banned.
  /admin → Reset WhatsApp login → scan with a (new) spare number.
- **Nothing sends:** cafe mode must be Server bridge + Save; bridge must
  show Connected in Message centre; check /admin logs.
