// Kai Cafe OS — SERVER-BASED WhatsApp bridge (NO Meta API, no laptop).
// One cloud server serves MANY cafes: each cafe pairs once (slug + 6-digit
// code from Message centre), scans one QR with a SPARE WhatsApp number, and
// its queued WhatsApp messages then send automatically, slowly, one by one.
//
// Sessions survive restarts/redeploys: Baileys auth state + bridge token are
// stored AES-256-GCM-encrypted in Supabase (whatsapp_bridge_sessions),
// readable only with the service-role key held in this server's env.
// Normally NO QR rescan after restart.
//
// Required env (set in Render/Railway/Fly dashboard, NEVER in chat/code):
//   SUPABASE_URL               https://<ref>.supabase.co
//   SUPABASE_SERVICE_ROLE_KEY  service-role key (server only!)
//   BRIDGE_ADMIN_TOKEN         long random password for /admin
//                              (also the encryption key source — changing it
//                               makes saved sessions unreadable = rescan QR)
// Optional: PORT, DAILY_CAP (default 300/cafe), POLL_SECONDS (10),
//           KEEP_ALIVE_URL (defaults to RENDER_EXTERNAL_URL)
//
// Unofficial linked-device sending: WhatsApp may ban the number, especially
// for bulk/spam. Spare number per cafe, normal volumes only.
//
// IN-APP CONNECT (buyer cafe owners never leave Kai Cafe OS, never see
// Render/GitHub/admin): Message centre creates a one-time pairing code
// internally and calls, from the browser:
//   POST /api/connect    { slug, code }        -> { session, qr, state }
//   GET  /api/qr?slug&session                  -> { qr, state, number }
//   GET  /api/status?slug&session              -> { state, number }
//   POST /api/disconnect { slug, session }
// `session` is a random token returned once; only its SHA-256 hash is kept
// (memory + whatsapp_bridge_sessions.api_session_hash, 30-min expiry), so
// QR/status cannot be read by guessing a cafe slug. /admin stays as the
// developer fallback. Optional env ALLOWED_ORIGINS (comma list) overrides
// the default CORS origins.

import express from 'express'
import QRCode from 'qrcode'
import pino from 'pino'
import crypto from 'node:crypto'
import makeWASocket, {
  DisconnectReason, fetchLatestBaileysVersion, initAuthCreds, BufferJSON,
  proto,
} from '@whiskeysockets/baileys'

const PORT = Number(process.env.PORT) || 3210
const SUPABASE_URL = (process.env.SUPABASE_URL || '').replace(/\/$/, '')
const SERVICE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || ''
const ADMIN_TOKEN = process.env.BRIDGE_ADMIN_TOKEN || ''
const DAILY_CAP = Number(process.env.DAILY_CAP) || 300
const POLL_MS = (Number(process.env.POLL_SECONDS) || 10) * 1000
const configured = Boolean(SUPABASE_URL && SERVICE_KEY && ADMIN_TOKEN)
if (!configured) {
  console.error('Missing env: SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, BRIDGE_ADMIN_TOKEN are required.')
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const digits = (s) => String(s || '').replace(/\D/g, '')
const waNumber = (s) => { const d = digits(s); return d.length === 10 ? `91${d}` : d }
const esc = (s) => String(s ?? '').replace(/[&<>"']/g,
  (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]))

/* ---------- encryption (AES-256-GCM, key from BRIDGE_ADMIN_TOKEN) ---------- */
const ENC_KEY = crypto.createHash('sha256').update(ADMIN_TOKEN || 'unset').digest()
function encrypt(obj) {
  const iv = crypto.randomBytes(12)
  const cipher = crypto.createCipheriv('aes-256-gcm', ENC_KEY, iv)
  const body = Buffer.concat([
    cipher.update(JSON.stringify(obj, BufferJSON.replacer), 'utf8'), cipher.final(),
  ])
  return {
    v: 1, iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'), data: body.toString('base64'),
  }
}
function decrypt(blob) {
  if (!blob?.data) return null
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm', ENC_KEY, Buffer.from(blob.iv, 'base64'))
  decipher.setAuthTag(Buffer.from(blob.tag, 'base64'))
  const text = Buffer.concat([
    decipher.update(Buffer.from(blob.data, 'base64')), decipher.final(),
  ]).toString('utf8')
  return JSON.parse(text, BufferJSON.reviver)
}

/* ---------- Supabase (service role, server only) ---------- */
async function sb(path, options = {}) {
  const r = await fetch(`${SUPABASE_URL}${path}`, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      apikey: SERVICE_KEY, Authorization: `Bearer ${SERVICE_KEY}`,
      ...(options.headers || {}),
    },
  })
  const text = await r.text()
  let data = null
  try { data = text ? JSON.parse(text) : null } catch { /* plain */ }
  if (!r.ok) throw new Error(data?.message || data?.hint || text.slice(0, 200) || `HTTP ${r.status}`)
  return data
}
const rpc = (name, args) => sb(`/rest/v1/rpc/${name}`, {
  method: 'POST', body: JSON.stringify(args),
})
const firstRow = (d) => (Array.isArray(d) ? d[0] : d)

async function loadSessionRows() {
  return sb('/rest/v1/whatsapp_bridge_sessions?select=*') || []
}
async function saveSessionRow(s) {
  await sb('/rest/v1/whatsapp_bridge_sessions?on_conflict=bridge_id', {
    method: 'POST',
    headers: { Prefer: 'resolution=merge-duplicates,return=minimal' },
    body: JSON.stringify({
      bridge_id: s.bridgeId, cafe_id: s.cafeId, cafe_slug: s.slug,
      cafe_name: s.cafeName, bridge_name: s.bridgeName,
      wa_number: s.waNumberSelf || null,
      api_session_hash: s.apiSessionHash || null,
      api_session_expires_at: s.apiSessionExpiresAt || null,
      secret: encrypt({ bridgeToken: s.bridgeToken, auth: s.authData }),
      updated_at: new Date().toISOString(),
    }),
  })
}
async function deleteSessionRow(bridgeId) {
  await sb(`/rest/v1/whatsapp_bridge_sessions?bridge_id=eq.${bridgeId}`,
    { method: 'DELETE', headers: { Prefer: 'return=minimal' } })
}

/* ---------- per-cafe sessions ---------- */
// bridgeId -> session
const sessions = new Map()
const globalLogs = []
function log(s, m) {
  const line = `${new Date().toISOString()} [${s?.slug || 'server'}] ${m}`
  globalLogs.unshift(line); if (globalLogs.length > 150) globalLogs.pop()
  if (s) { s.logs.unshift(line); if (s.logs.length > 60) s.logs.pop() }
  console.log(line)
}

function newSession(meta) {
  return {
    bridgeId: meta.bridgeId, cafeId: meta.cafeId, slug: meta.slug,
    cafeName: meta.cafeName || '', bridgeName: meta.bridgeName || '',
    bridgeToken: meta.bridgeToken,
    authData: meta.authData || null, // { creds, keys: {type:{id:value}} }
    sock: null, state: 'starting', qrDataUrl: '',
    waNumberSelf: '', waNameSelf: '', reconnects: 0, sending: false,
    sentToday: 0, sentDay: new Date().toDateString(),
    stats: { sent: 0, failed: 0, claimed: 0, lastSentAt: null },
    apiSessionHash: meta.apiSessionHash || null,
    apiSessionExpiresAt: meta.apiSessionExpiresAt || null,
    logs: [], saveTimer: null, stopped: false,
  }
}

function scheduleSave(s) {
  clearTimeout(s.saveTimer)
  s.saveTimer = setTimeout(() => {
    saveSessionRow(s).catch((e) => log(s, `Session save failed: ${e.message}`))
  }, 1500)
}

/* Baileys auth state backed by the encrypted Supabase row (no disk). */
function authStateFor(s) {
  if (!s.authData) s.authData = { creds: initAuthCreds(), keys: {} }
  if (!s.authData.creds) s.authData.creds = initAuthCreds()
  if (!s.authData.keys) s.authData.keys = {}
  const state = {
    creds: s.authData.creds,
    keys: {
      get: async (type, ids) => {
        const out = {}
        for (const id of ids) {
          let v = s.authData.keys[type]?.[id]
          if (type === 'app-state-sync-key' && v) {
            v = proto.Message.AppStateSyncKeyData.fromObject(v)
          }
          if (v !== undefined && v !== null) out[id] = v
        }
        return out
      },
      set: async (data) => {
        for (const type of Object.keys(data)) {
          s.authData.keys[type] = s.authData.keys[type] || {}
          for (const id of Object.keys(data[type])) {
            const v = data[type][id]
            if (v === null || v === undefined) delete s.authData.keys[type][id]
            else s.authData.keys[type][id] = v
          }
        }
        scheduleSave(s)
      },
    },
  }
  const saveCreds = async () => { s.authData.creds = state.creds; scheduleSave(s) }
  return { state, saveCreds }
}

async function heartbeat(s) {
  try {
    await rpc('bridge_heartbeat', {
      p_bridge_id: s.bridgeId, p_token: s.bridgeToken,
      p_wa_number: s.waNumberSelf || null, p_wa_name: s.waNameSelf || null,
      p_wa_connected: s.state === 'connected',
    })
  } catch (e) {
    log(s, `Heartbeat failed: ${e.message}`)
    // Owner disconnected/removed this bridge in the app: drop the live
    // socket too, not just the DB row, so reconnect starts clean.
    if (/bridge not connected/i.test(e.message) && !s.stopped) {
      s.stopped = true; sessions.delete(s.bridgeId)
      try { await s.sock?.logout().catch(() => {}) } catch { /* already out */ }
      log(s, 'Bridge revoked in app — WhatsApp session stopped.')
    }
  }
}

async function connectWhatsApp(s) {
  if (s.stopped) return
  const { state, saveCreds } = authStateFor(s)
  let version
  try { ({ version } = await fetchLatestBaileysVersion()) } catch { /* default */ }
  const sock = makeWASocket({
    version, auth: state, logger: pino({ level: 'silent' }),
    browser: ['Kai Cafe OS Server Bridge', 'Chrome', '1.0'],
    markOnlineOnConnect: false,
  })
  s.sock = sock
  sock.ev.on('creds.update', saveCreds)
  sock.ev.on('connection.update', async (u) => {
    if (s.sock !== sock) return
    if (u.qr) {
      s.state = 'qr'
      s.qrDataUrl = await QRCode.toDataURL(u.qr, { width: 320, margin: 1 })
      log(s, 'QR ready — scan in /admin with the SPARE WhatsApp number.')
    }
    if (u.connection === 'connecting' && s.state !== 'qr') s.state = 'connecting'
    if (u.connection === 'open') {
      s.state = 'connected'; s.qrDataUrl = ''; s.reconnects = 0
      s.waNumberSelf = digits(sock.user?.id?.split(':')[0]?.split('@')[0] || '')
      s.waNameSelf = sock.user?.name || ''
      log(s, `WhatsApp connected: ${s.waNameSelf || 'spare number'} ${s.waNumberSelf}`)
      scheduleSave(s); void heartbeat(s)
    }
    if (u.connection === 'close') {
      const code = u.lastDisconnect?.error?.output?.statusCode
      s.waNumberSelf = ''; s.waNameSelf = ''
      if (s.stopped) return
      if (code === DisconnectReason.loggedOut) {
        s.state = 'logged_out'; s.qrDataUrl = ''
        log(s, 'WhatsApp logged out. Use "Reset WhatsApp login" in /admin and rescan QR.')
        void heartbeat(s)
        return
      }
      s.state = 'connecting'; s.reconnects += 1
      const wait = Math.min(60_000, 3_000 * s.reconnects)
      log(s, `Disconnected (code ${code || '?'}). Reconnecting in ${wait / 1000}s…`)
      setTimeout(() => void connectWhatsApp(s).catch((e) => log(s, `Reconnect error: ${e.message}`)), wait)
    }
  })
}

async function pollOnce(s) {
  if (s.sending || s.stopped || s.state !== 'connected') return
  if (new Date().toDateString() !== s.sentDay) {
    s.sentDay = new Date().toDateString(); s.sentToday = 0
  }
  if (s.sentToday >= DAILY_CAP) return
  s.sending = true
  try {
    const row = firstRow(await rpc('bridge_claim', {
      p_bridge_id: s.bridgeId, p_token: s.bridgeToken, p_limit: 1,
    }))
    if (!row) return
    s.stats.claimed += 1
    const to = waNumber(row.recipient)
    await sleep(3_000 + Math.floor(Math.random() * 5_000)) // human-like pacing
    try {
      if (!to || to.length < 11) throw new Error(`Bad WhatsApp number: ${row.recipient}`)
      let jid = `${to}@s.whatsapp.net`
      try {
        const [check] = await s.sock.onWhatsApp(to)
        if (check?.exists && check.jid) jid = check.jid
        log(s, `WhatsApp lookup ${to}: exists=${!!check?.exists} jid=${check?.jid || '-'} lid=${check?.lid || '-'}`)
        if (check?.lid) jid = check.lid
      } catch (e) { log(s, `WhatsApp lookup failed ${to}: ${e.message}`) }
      const sent = await s.sock.sendMessage(jid, { text: row.body })
      await rpc('bridge_mark', {
        p_bridge_id: s.bridgeId, p_token: s.bridgeToken, p_id: row.id,
        p_ok: true, p_error: null, p_provider_id: sent?.key?.id || 'server-bridge',
      })
      s.stats.sent += 1; s.sentToday += 1; s.stats.lastSentAt = new Date()
      log(s, `Sent WhatsApp to ${to} (${row.template_key || 'message'})`)
    } catch (e) {
      s.stats.failed += 1
      log(s, `Send failed to ${to}: ${e.message}`)
      await rpc('bridge_mark', {
        p_bridge_id: s.bridgeId, p_token: s.bridgeToken, p_id: row.id,
        p_ok: false, p_error: String(e.message || e).slice(0, 400), p_provider_id: null,
      }).catch((err) => log(s, `Mark-failed error: ${err.message}`))
    }
  } catch (e) {
    log(s, `Queue poll failed: ${e.message}`)
  } finally { s.sending = false }
}

async function startSession(s) {
  sessions.set(s.bridgeId, s)
  log(s, `Session loaded for ${s.cafeName || s.slug}.`)
  await connectWhatsApp(s).catch((e) => { s.state = 'error'; log(s, `Start error: ${e.message}`) })
  void heartbeat(s)
}

async function boot() {
  if (!configured) return
  try {
    const rows = await loadSessionRows()
    for (const row of rows || []) {
      try {
        const secret = decrypt(row.secret)
        if (!secret?.bridgeToken) throw new Error('unreadable secret (admin token changed?)')
        await startSession(newSession({
          bridgeId: row.bridge_id, cafeId: row.cafe_id, slug: row.cafe_slug,
          cafeName: row.cafe_name, bridgeName: row.bridge_name,
          bridgeToken: secret.bridgeToken, authData: secret.auth || null,
          apiSessionHash: row.api_session_hash || null,
          apiSessionExpiresAt: row.api_session_expires_at || null,
        }))
      } catch (e) {
        log(null, `Could not restore session ${row.cafe_slug}: ${e.message} — re-add it in /admin.`)
      }
    }
    log(null, `Restored ${sessions.size} cafe session(s) from Supabase.`)
  } catch (e) {
    log(null, `Boot load failed (run server-bridge-upgrade.sql?): ${e.message}`)
  }
}
setInterval(() => { for (const s of sessions.values()) void heartbeat(s) }, 30_000)
setInterval(() => { for (const s of sessions.values()) void pollOnce(s) }, POLL_MS)

/* Keep-alive: self-ping so free hosts stay awake where allowed.
   Render free still spins down after ~15 min without INBOUND traffic and
   takes ~1 min to wake; an external pinger (e.g. UptimeRobot free) hitting
   /health every 5–10 min is the reliable keep-awake. Queue is safe either
   way — messages wait and send on wake. */
const KEEP_ALIVE_URL = process.env.KEEP_ALIVE_URL || process.env.RENDER_EXTERNAL_URL || ''
if (KEEP_ALIVE_URL) {
  setInterval(() => {
    fetch(`${KEEP_ALIVE_URL.replace(/\/$/, '')}/health`).catch(() => {})
  }, 10 * 60_000)
}


/* Pair a cafe by slug + one-time code and start its WhatsApp session.
   Shared by /admin/add and POST /api/connect. The pairing code is
   single-use: pair_bridge nulls its hash on success. */
async function pairAndStart(slug, code) {
  const row = firstRow(await rpc('pair_bridge', { p_slug: slug, p_code: code }))
  if (!row?.bridge_token) throw new Error('Pairing failed — check slug and code')
  const old = sessions.get(row.bridge_id)
  if (old) { old.stopped = true; try { old.sock?.end() } catch { /* noop */ } }
  const s = newSession({
    bridgeId: row.bridge_id, cafeId: row.cafe_id, slug: row.cafe_slug || slug,
    cafeName: row.cafe_name, bridgeName: row.bridge_name,
    bridgeToken: row.bridge_token,
  })
  return s
}

/* ---------- HTTP: health + admin ---------- */
process.on('unhandledRejection', (e) => console.error('[bridge] unhandledRejection (kept alive):', e?.message || e))
process.on('uncaughtException', (e) => console.error('[bridge] uncaughtException (kept alive):', e?.message || e))
const app = express()
app.use(express.urlencoded({ extended: false }))
app.use(express.json({ limit: '16kb' }))

/* ---------- in-app connect API (CORS, rate-limited) ---------- */
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS ||
  'https://kaicafeos.vercel.app,http://localhost:5173,http://127.0.0.1:5173')
  .split(',').map((o) => o.trim()).filter(Boolean)
app.use('/api', (req, res, next) => {
  const origin = req.headers.origin || ''
  if (ALLOWED_ORIGINS.includes(origin)) {
    res.set('Access-Control-Allow-Origin', origin)
    res.set('Vary', 'Origin')
    res.set('Access-Control-Allow-Methods', 'GET,POST,OPTIONS')
    res.set('Access-Control-Allow-Headers', 'Content-Type')
    res.set('Access-Control-Max-Age', '86400')
  }
  if (req.method === 'OPTIONS') return res.sendStatus(204)
  next()
})

/* Simple in-memory rate limit per IP+route (free single instance). */
const rateHits = new Map()
function rateLimit(key, max, windowMs) {
  const now = Date.now()
  const hits = (rateHits.get(key) || []).filter((ts) => now - ts < windowMs)
  hits.push(now); rateHits.set(key, hits)
  if (rateHits.size > 5000) rateHits.clear()
  return hits.length <= max
}
const clientIp = (req) => String(req.headers['x-forwarded-for'] || req.ip || '')
  .split(',')[0].trim()

const API_SESSION_MS = 30 * 60_000
const hashToken = (tok) => crypto.createHash('sha256').update(String(tok)).digest('hex')
function apiState(s) {
  return {
    ok: true, slug: s.slug, cafeName: s.cafeName || '',
    state: s.state, connected: s.state === 'connected',
    qr: s.state === 'qr' ? s.qrDataUrl || null : null,
    number: s.state === 'connected' ? s.waNumberSelf || null : null,
    name: s.state === 'connected' ? s.waNameSelf || null : null,
  }
}
function findApiSession(slug, sessionToken) {
  if (!slug || !sessionToken) return null
  const given = Buffer.from(hashToken(sessionToken))
  for (const s of sessions.values()) {
    if (s.slug !== slug || !s.apiSessionHash) continue
    if (s.apiSessionExpiresAt && Date.parse(s.apiSessionExpiresAt) < Date.now()) continue
    const stored = Buffer.from(s.apiSessionHash)
    if (stored.length === given.length && crypto.timingSafeEqual(stored, given)) return s
  }
  return null
}
const apiError = (res, status, error) => res.status(status).json({ ok: false, error })

app.post('/api/connect', async (req, res) => {
  if (!configured) return apiError(res, 503, 'WhatsApp server is not configured yet.')
  if (!rateLimit(`connect:${clientIp(req)}`, 10, 10 * 60_000)) {
    return apiError(res, 429, 'Too many attempts. Wait a few minutes and try again.')
  }
  const slug = String(req.body?.slug || '').trim().toLowerCase()
  const code = String(req.body?.code || '').trim()
  if (!/^[a-z0-9][a-z0-9-]{0,80}$/.test(slug) || !/^\d{6}$/.test(code)) {
    return apiError(res, 400, 'Invalid cafe or pairing code.')
  }
  if (!rateLimit(`connect-slug:${slug}`, 10, 10 * 60_000)) {
    return apiError(res, 429, 'Too many attempts for this cafe. Wait a few minutes.')
  }
  try {
    const s = await pairAndStart(slug, code)
    const session = crypto.randomBytes(32).toString('hex')
    s.apiSessionHash = hashToken(session)
    s.apiSessionExpiresAt = new Date(Date.now() + API_SESSION_MS).toISOString()
    await saveSessionRow(s)
    await startSession(s)
    // Give Baileys a moment so the first response usually carries the QR.
    for (let i = 0; i < 16 && !s.qrDataUrl && s.state !== 'connected'; i++) await sleep(500)
    log(s, 'In-app connect started — QR shown inside Kai Cafe OS.')
    res.status(201).json({ ...apiState(s), session, sessionId: s.bridgeId })
  } catch (e) {
    log(null, `In-app connect failed (${slug}): ${e.message}`)
    const invalid = /invalid|expired|pairing/i.test(e.message)
    apiError(res, invalid ? 401 : 502,
      invalid ? 'Pairing code expired. Tap Connect WhatsApp again.'
        : 'WhatsApp server could not start. Try again in a minute.')
  }
})

function apiSessionOr404(req, res) {
  const slug = String(req.query.slug || req.body?.slug || '').trim().toLowerCase()
  const session = String(req.query.session || req.body?.session || '')
  const s = findApiSession(slug, session)
  if (!s) apiError(res, 401, 'Session expired. Tap Connect WhatsApp again.')
  return s
}

app.get('/api/status', (req, res) => {
  if (!rateLimit(`status:${clientIp(req)}`, 240, 60_000)) {
    return apiError(res, 429, 'Too many requests.')
  }
  const s = apiSessionOr404(req, res)
  if (s) res.json(apiState(s))
})
app.get('/api/qr', (req, res) => {
  if (!rateLimit(`status:${clientIp(req)}`, 240, 60_000)) {
    return apiError(res, 429, 'Too many requests.')
  }
  const s = apiSessionOr404(req, res)
  if (s) res.json(apiState(s))
})

app.post('/api/disconnect', async (req, res) => {
  if (!rateLimit(`disconnect:${clientIp(req)}`, 20, 10 * 60_000)) {
    return apiError(res, 429, 'Too many requests.')
  }
  const s = apiSessionOr404(req, res)
  if (!s) return
  try {
    s.stopped = true
    try { await s.sock?.logout().catch(() => {}) } catch { /* already out */ }
    sessions.delete(s.bridgeId)
    // Kill the bridge token in DB too (trigger drops the saved session row).
    await sb(`/rest/v1/whatsapp_bridges?id=eq.${s.bridgeId}`, {
      method: 'PATCH', headers: { Prefer: 'return=minimal' },
      body: JSON.stringify({
        status: 'disconnected', token_hash: null,
        pairing_code_hash: null, pairing_expires_at: null,
        revoked_at: new Date().toISOString(), updated_at: new Date().toISOString(),
      }),
    }).catch((e) => log(s, `Disconnect DB update failed: ${e.message}`))
    await deleteSessionRow(s.bridgeId).catch(() => {})
    log(s, 'WhatsApp disconnected from inside Kai Cafe OS.')
    res.json({ ok: true, state: 'disconnected', connected: false })
  } catch (e) {
    apiError(res, 502, 'Could not disconnect. Try again.')
  }
})


app.get('/', (_req, res) => res.json({
  service: 'kai-cafe-os-whatsapp-server-bridge', ok: configured,
  cafes: sessions.size,
  connected: [...sessions.values()].filter((s) => s.state === 'connected').length,
}))
app.get('/health', (_req, res) => res.json({
  ok: configured, cafes: sessions.size,
  connected: [...sessions.values()].filter((s) => s.state === 'connected').length,
  uptimeSeconds: Math.round(process.uptime()),
}))

function tokenOk(req) {
  const given = String(req.query.token || req.body?.token || req.headers['x-admin-token'] || '')
  if (!ADMIN_TOKEN || !given) return false
  const a = Buffer.from(given); const b = Buffer.from(ADMIN_TOKEN)
  return a.length === b.length && crypto.timingSafeEqual(a, b)
}
function requireAdmin(req, res, next) {
  if (!configured) return res.status(503).type('html').send(
    '<h1>Bridge not configured</h1><p>Set SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY and BRIDGE_ADMIN_TOKEN in the host dashboard, then redeploy.</p>')
  if (!tokenOk(req)) return res.status(401).type('html').send(
    '<h1>Admin token required</h1><p>Open <code>/admin?token=YOUR_BRIDGE_ADMIN_TOKEN</code></p>')
  next()
}

function adminPage(token, message = '') {
  const t = encodeURIComponent(token)
  const cards = [...sessions.values()].map((s) => `
  <div class="card"><h2>${esc(s.cafeName || s.slug)} <span class="muted">(${esc(s.slug)})</span></h2>
  <p><span class="badge">${{
    connected: '🟢 WhatsApp connected', qr: '🟡 Scan QR below',
    connecting: '🟡 Connecting…', starting: '🟡 Starting…',
    logged_out: '🔴 Logged out', error: '🔴 Error',
  }[s.state] || esc(s.state)}${s.waNumberSelf ? ` · ${esc(s.waNameSelf)} ${esc(s.waNumberSelf)}` : ''}</span>
  <span class="badge">Sent ${s.stats.sent} · Failed ${s.stats.failed} · Today ${s.sentToday}/${DAILY_CAP}</span></p>
  ${s.state === 'connected'
    ? '<p>✅ Automatic WhatsApp is ON for this cafe.</p>'
    : s.qrDataUrl
      ? `<p class="muted">Spare phone: WhatsApp → Settings → <b>Linked devices</b> → Link a device → scan:</p>
         <p style="text-align:center"><img alt="WhatsApp QR" src="${s.qrDataUrl}" width="300"></p>`
      : '<p class="muted">Waiting for QR… refresh in a few seconds.</p>'}
  <form method="post" action="/admin/reset-wa?token=${t}" style="display:inline">
    <input type="hidden" name="bridgeId" value="${esc(s.bridgeId)}">
    <button class="ghost" type="submit">Reset WhatsApp login</button></form>
  <form method="post" action="/admin/remove?token=${t}" style="display:inline"
    onsubmit="return confirm('Remove this cafe from the server bridge?')">
    <input type="hidden" name="bridgeId" value="${esc(s.bridgeId)}">
    <button class="ghost" type="submit">Remove cafe</button></form>
  <pre>${esc(s.logs.slice(0, 15).join('\n') || 'No logs yet.')}</pre></div>`).join('')
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="20">
<title>Kai Cafe OS — WhatsApp Server Bridge</title>
<style>body{font-family:system-ui,sans-serif;background:#ecf3ec;margin:0;padding:20px;color:#17352a}
.card{background:#fff;border-radius:16px;padding:20px;max-width:680px;margin:0 auto 14px;box-shadow:0 2px 10px rgba(0,0,0,.06)}
h1{font-size:20px;margin:0 0 6px}h2{font-size:16px;margin:0 0 8px}
.muted{color:#5c7267;font-size:13px}.warn{background:#fff7e6;border:1px solid #f0d9a0;border-radius:12px;padding:10px 12px;font-size:13px}
input{width:100%;padding:10px;border:1px solid #cfdcd2;border-radius:10px;margin:4px 0 10px;box-sizing:border-box}
button{background:#2e8b6e;color:#fff;border:0;border-radius:999px;padding:10px 18px;font-weight:600;cursor:pointer}
button.ghost{background:#eef3ee;color:#17352a}label{font-size:12px;font-weight:600;text-transform:uppercase;color:#5c7267}
pre{background:#f4f8f4;border-radius:12px;padding:12px;font-size:12px;white-space:pre-wrap;max-height:180px;overflow:auto}
.badge{display:inline-block;background:#e7f2ec;border-radius:999px;padding:4px 12px;font-size:13px;margin:2px}</style></head><body>
<div class="card"><h1>📱 Kai Cafe OS — WhatsApp Server Bridge</h1>
<p class="muted">Server-based automatic WhatsApp, no Meta API, no laptop.
One server, many cafes. Sessions are saved encrypted in Supabase, so
restarts/redeploys normally need <b>no QR rescan</b>.</p>
${message ? `<p class="warn">${esc(message)}</p>` : ''}
<p class="warn">⚠️ Unofficial linked-device sending. <b>Spare number per cafe</b>,
never a main personal number — WhatsApp may ban it, especially for bulk offers.</p></div>
<div class="card"><h2>Add a cafe</h2>
<p class="muted">Owner panel → Settings → Message centre → WhatsApp mode
“Server bridge” → <b>Add bridge</b>. Enter the cafe slug + 6-digit code here.</p>
<form method="post" action="/admin/add?token=${t}">
<label>Cafe slug</label><input name="slug" required placeholder="kai-cafe">
<label>6-digit pairing code</label><input name="code" required inputmode="numeric" placeholder="123456">
<button type="submit">Add cafe &amp; show QR</button></form></div>
${cards || '<div class="card"><p class="muted">No cafes added yet.</p></div>'}
</body></html>`
}

app.get('/admin', requireAdmin, (req, res) =>
  res.type('html').send(adminPage(String(req.query.token || ''))))

app.post('/admin/add', requireAdmin, async (req, res) => {
  const token = String(req.query.token || '')
  try {
    const slug = String(req.body.slug || '').trim().toLowerCase()
    const s = await pairAndStart(slug, String(req.body.code || '').trim())
    await saveSessionRow(s)
    await startSession(s)
    res.type('html').send(adminPage(token,
      `✅ ${s.cafeName || s.slug} paired. Scan its QR below with the spare WhatsApp number.`))
  } catch (e) {
    log(null, `Add cafe failed: ${e.message}`)
    res.type('html').send(adminPage(token, `Add cafe failed: ${e.message}`))
  }
})

app.post('/admin/reset-wa', requireAdmin, async (req, res) => {
  const token = String(req.query.token || '')
  const s = sessions.get(String(req.body.bridgeId || ''))
  if (s) {
    try { await s.sock?.logout().catch(() => {}) } catch { /* already out */ }
    s.authData = null; s.state = 'starting'; s.qrDataUrl = ''
    s.waNumberSelf = ''; s.waNameSelf = ''
    scheduleSave(s)
    log(s, 'WhatsApp login reset — new QR coming.')
    setTimeout(() => void connectWhatsApp(s).catch((e) => log(s, e.message)), 1_000)
  }
  res.type('html').send(adminPage(token, 'WhatsApp login reset. Wait a few seconds, then scan the new QR.'))
})

app.post('/admin/remove', requireAdmin, async (req, res) => {
  const token = String(req.query.token || '')
  const id = String(req.body.bridgeId || '')
  const s = sessions.get(id)
  if (s) {
    s.stopped = true
    try { await s.sock?.logout().catch(() => {}) } catch { /* noop */ }
    sessions.delete(id)
    await deleteSessionRow(id).catch((e) => log(s, `Delete session failed: ${e.message}`))
    log(s, 'Cafe removed from server bridge.')
  }
  res.type('html').send(adminPage(token,
    'Cafe removed from this server. Also Disconnect it in Message centre to kill its token.'))
})

app.listen(PORT, '0.0.0.0', () => {
  log(null, `WhatsApp server bridge on port ${PORT}. Admin: /admin?token=… Health: /health`)
  void boot()
})
