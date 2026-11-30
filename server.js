'use strict';
/* Zero-dependency server: public intro, Google OAuth (code + PKCE, name only), protected portfolio, admin API. */
const http = require('node:http'), fs = require('node:fs'), path = require('node:path'), crypto = require('node:crypto');
const ROOT = __dirname, MEDIA = path.join(ROOT, 'content', 'media');
try { for (const l of fs.readFileSync(path.join(ROOT, '.env'), 'utf8').split(/\r?\n/)) { const m = l.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/); if (m && !(m[1] in process.env)) process.env[m[1]] = m[2].replace(/^(['"])(.*)\1$/, '$2'); } } catch {}
const E = process.env, PORT = +E.PORT || 3000, PROD = E.NODE_ENV === 'production';
const BASE = (E.BASE_URL || `http://localhost:${PORT}`).replace(/\/$/, ''), ORIGIN = new URL(BASE).origin;
const G = { id: E.GOOGLE_CLIENT_ID || '', secret: E.GOOGLE_CLIENT_SECRET || '',
  auth: E.GOOGLE_AUTH_URL || 'https://accounts.google.com/o/oauth2/v2/auth', token: E.GOOGLE_TOKEN_URL || 'https://oauth2.googleapis.com/token',
  info: E.GOOGLE_USERINFO_URL || 'https://openidconnect.googleapis.com/v1/userinfo' };
const ADMIN_SUB = E.ADMIN_GOOGLE_SUB || '', GH_USER = E.GITHUB_USER || 'Yashwith25';
const ADMIN_USERNAME = E.ADMIN_USERNAME || '', ADMIN_PASSWORD_HASH = E.ADMIN_PASSWORD_HASH || '';
const ADMIN_HASH_PARTS = ADMIN_PASSWORD_HASH.split('$'), ADMIN_HASH_ROUNDS = Number(ADMIN_HASH_PARTS[1]);
const ADMIN_HASH_SALT = Buffer.from(ADMIN_HASH_PARTS[2] || '', 'base64url'), ADMIN_HASH_DIGEST = Buffer.from(ADMIN_HASH_PARTS[3] || '', 'base64url');
const ADMIN_LOGIN_CONFIGURED = !!ADMIN_USERNAME && ADMIN_HASH_PARTS.length === 4 && ADMIN_HASH_PARTS[0] === 'pbkdf2' &&
  Number.isInteger(ADMIN_HASH_ROUNDS) && ADMIN_HASH_ROUNDS >= 100000 && ADMIN_HASH_ROUNDS <= 1000000 && ADMIN_HASH_SALT.length >= 16 && ADMIN_HASH_DIGEST.length === 32;
const ADMIN_LOCAL_ENABLED = !PROD && ADMIN_LOGIN_CONFIGURED;
const SECRET = E.SESSION_SECRET || (PROD ? '' : 'dev-only-secret-change-me');
if (PROD && (SECRET.length < 32 || !BASE.startsWith('https://') || !G.id || !G.secret)) { console.error('Production needs an https BASE_URL, GOOGLE_CLIENT_ID/SECRET and a SESSION_SECRET of 32+ chars.'); process.exit(1); }

/* ---------- storage: one JSON file, atomic writes ---------- */
const DATA = E.DATA_FILE || path.join(ROOT, 'data', 'store.json');
let S = { visitors: {}, sessions: {} }; try { S = JSON.parse(fs.readFileSync(DATA, 'utf8')); } catch {}
let dirty = false; const save = () => { dirty = true; };
function flush() { if (!dirty) return; dirty = false; const now = Date.now(); for (const k in S.sessions) if (S.sessions[k].exp < now) delete S.sessions[k];
  fs.mkdirSync(path.dirname(DATA), { recursive: true }); const t = DATA + '.tmp'; fs.writeFileSync(t, JSON.stringify(S)); fs.renameSync(t, DATA); }
setInterval(flush, 2000).unref(); for (const sg of ['SIGINT', 'SIGTERM']) process.on(sg, () => { flush(); process.exit(0); });

/* ---------- helpers ---------- */
const sha = s => crypto.createHash('sha256').update(s).digest('hex'), rnd = n => crypto.randomBytes(n).toString('hex'), b64u = b => Buffer.from(b).toString('base64url');
const mac = p => crypto.createHmac('sha256', SECRET).update(p).digest('base64url');
const sign = v => { const p = b64u(JSON.stringify(v)); return p + '.' + mac(p); };
function unsign(s) { if (!s) return null; const [p, m] = s.split('.'); if (!p || !m) return null; const x = Buffer.from(mac(p)), y = Buffer.from(m);
  if (x.length !== y.length || !crypto.timingSafeEqual(x, y)) return null; try { return JSON.parse(Buffer.from(p, 'base64url').toString()); } catch { return null; } }
const cookies = req => Object.fromEntries((req.headers.cookie || '').split(';').map(c => c.trim().split(/=(.*)/s).slice(0, 2)).filter(a => a[0] && a[1] !== undefined));
function cookie(res, n, v, o = {}) { const c = [`${n}=${v}`, `Path=${o.path || '/'}`, 'HttpOnly', 'SameSite=Lax', `Max-Age=${o.maxAge ?? 0}`]; if (BASE.startsWith('https://')) c.push('Secure');
  res.setHeader('Set-Cookie', [].concat(res.getHeader('Set-Cookie') || [], c.join('; '))); }
const hits = new Map(); function limit(req, k, max) { const key = k + ':' + req.socket.remoteAddress, now = Date.now(), a = (hits.get(key) || []).filter(t => now - t < 6e4); a.push(now); hits.set(key, a); return a.length <= max; }
setInterval(() => hits.clear(), 3.6e6).unref();
const CSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data: https:; media-src 'self'; connect-src 'self' https://api.github.com; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
function secure(res) { res.setHeader('Content-Security-Policy', CSP); res.setHeader('X-Content-Type-Options', 'nosniff'); res.setHeader('Referrer-Policy', 'no-referrer'); res.setHeader('X-Frame-Options', 'DENY'); res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()'); if (BASE.startsWith('https://')) res.setHeader('Strict-Transport-Security', 'max-age=31536000'); }
const send = (res, code, body, type = 'text/plain; charset=utf-8') => { res.writeHead(code, { 'Content-Type': type }); res.end(body); };
const json = (res, code, o) => { res.setHeader('Cache-Control', 'no-store'); send(res, code, JSON.stringify(o), 'application/json; charset=utf-8'); };
const redirect = (res, to) => { res.writeHead(302, { Location: to, 'Cache-Control': 'no-store' }); res.end(); };
const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'text/javascript', '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.webp': 'image/webp', '.mp4': 'video/mp4', '.webm': 'video/webm', '.ico': 'image/x-icon' };
function file(res, f, priv) { fs.readFile(f, (e, b) => { if (e) return send(res, 404, 'Not found'); res.setHeader('Cache-Control', priv ? 'no-store' : 'no-cache'); send(res, 200, b, MIME[path.extname(f).toLowerCase()] || 'application/octet-stream'); }); }
function inside(dir, rel) { let r; try { r = decodeURIComponent(rel); } catch { return null; } if (r.includes('\0')) return null; const f = path.resolve(dir, '.' + path.sep + r.replace(/^\/+/, '')); return f.startsWith(dir + path.sep) ? f : null; }
const body = req => new Promise((ok, no) => { let n = 0, b = ''; req.on('data', c => { n += c.length; if (n > 8192) { no(new Error('big')); req.destroy(); } else b += c; }); req.on('end', () => ok(b)); req.on('error', no); });
function trusted(req) {
  if (req.headers['x-requested-with'] !== 'fetch') return false;
  const origin = req.headers.origin;
  if (!origin || origin === ORIGIN) return true;
  if (PROD) return false;
  try {
    const o = new URL(origin), b = new URL(ORIGIN), local = h => h === 'localhost' || h === '127.0.0.1' || h === '[::1]';
    return local(o.hostname) && local(b.hostname) && o.protocol === b.protocol && o.port === b.port;
  } catch { return false; }
}
const cleanName = n => String(n || '').replace(/[\u0000-\u001f\u007f<>]/g, '').trim().slice(0, 80);
const clean = s => String(s || '').replace(/[^\w\-./ ]/g, '').slice(0, 80);

/* ---------- sessions & visitors ---------- */
const TTL = 7 * 864e5;
function session(req) { const sid = cookies(req).sid; if (!/^[a-f0-9]{48}$/.test(sid || '')) return null; const s = S.sessions[sha(sid)]; if (!s || s.exp < Date.now()) return null; const v = S.visitors[s.vid]; return v ? { s, v } : null; }
const isAdmin = v => !!ADMIN_SUB && v.sub === ADMIN_SUB;
const ADMIN_TTL = 8 * 60 * 60 * 1000;
function localAdmin(req) { const a = unsign(cookies(req).admin_sid); return ADMIN_LOCAL_ENABLED && !!a && a.role === 'admin' && a.exp > Date.now(); }
function verifyAdminPassword(password) {
  if (!ADMIN_LOGIN_CONFIGURED || typeof password !== 'string') return false;
  const actual = crypto.pbkdf2Sync(password, ADMIN_HASH_SALT, ADMIN_HASH_ROUNDS, ADMIN_HASH_DIGEST.length, 'sha256');
  return crypto.timingSafeEqual(actual, ADMIN_HASH_DIGEST);
}
const ev = (v, type, detail) => { v.events.push({ t: Date.now(), type, detail }); if (v.events.length > 2000) v.events.shift(); const s = v.sessions[v.sessions.length - 1]; if (s) s.end = Date.now(); };
const summary = v => ({ id: v.id, name: v.name, first: v.first, last: v.last, visits: v.visits, analytics: v.analytics, sessions: v.sessions.length,
  projects: [...new Set(v.events.filter(e => e.type === 'project').map(e => e.detail))], socialClicks: v.events.filter(e => e.type === 'social').length });

/* ---------- Google OAuth: authorization code + PKCE, scope openid profile, only the display name is kept ---------- */
function authStart(req, res, u) {
  if (!limit(req, 'auth', 20)) return send(res, 429, 'Too many requests');
  if (!G.id || !G.secret) return send(res, 503, 'Google sign-in is not configured on this server.');
  const state = rnd(16), ver = b64u(crypto.randomBytes(32)), chal = crypto.createHash('sha256').update(ver).digest('base64url');
  cookie(res, 'oauth', sign({ state, ver, analytics: u.searchParams.get('analytics') === '1', exp: Date.now() + 6e5 }), { maxAge: 600, path: '/auth' });
  redirect(res, G.auth + '?' + new URLSearchParams({ client_id: G.id, redirect_uri: BASE + '/auth/callback', response_type: 'code', scope: 'openid profile', state, code_challenge: chal, code_challenge_method: 'S256', prompt: 'select_account' }));
}
async function authCallback(req, res, u) {
  const o = unsign(cookies(req).oauth); cookie(res, 'oauth', '', { maxAge: 0, path: '/auth' });
  if (u.searchParams.get('error') === 'access_denied') return redirect(res, '/exit.html');
  const code = u.searchParams.get('code'), st = u.searchParams.get('state');
  if (!o || o.exp < Date.now() || !code || !st || st !== o.state) return redirect(res, '/?auth=failed');
  try {
    const tr = await fetch(G.token, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ code, client_id: G.id, client_secret: G.secret, redirect_uri: BASE + '/auth/callback', grant_type: 'authorization_code', code_verifier: o.ver }) });
    if (!tr.ok) throw new Error('token ' + tr.status);
    const t = await tr.json(), ur = await fetch(G.info, { headers: { authorization: 'Bearer ' + t.access_token } });
    if (!ur.ok) throw new Error('userinfo ' + ur.status);
    const p = await ur.json(), sub = String(p.sub || ''), name = cleanName(p.name); /* picture/email/etc. are never read or stored */
    if (!sub || !name) throw new Error('no name');
    const now = Date.now(), id = sha(sub).slice(0, 16); let v = S.visitors[id];
    if (!v) v = S.visitors[id] = { id, sub, name, first: now, visits: 0, analytics: false, sessions: [], events: [] };
    Object.assign(v, { name, last: now, analytics: !!o.analytics }); v.visits++; v.sessions.push({ start: now, end: now }); if (v.sessions.length > 200) v.sessions.shift(); ev(v, 'login');
    const sid = rnd(24); S.sessions[sha(sid)] = { vid: id, exp: now + TTL }; save();
    cookie(res, 'sid', sid, { maxAge: TTL / 1000 });
    if (E.LOG_SUB === '1' && !PROD) console.log('[dev] signed-in sub:', sub, '| name:', name);
    redirect(res, '/portfolio');
  } catch (e) { console.error('[auth]', e.message); redirect(res, '/?auth=failed'); }
}

/* ---------- GitHub contribution graph (needs GITHUB_TOKEN; cached 1h) ---------- */
let ghCache = null;
async function contributions() {
  if (ghCache && Date.now() - ghCache.t < 36e5) return ghCache.d; if (!E.GITHUB_TOKEN) return null;
  const r = await fetch('https://api.github.com/graphql', { method: 'POST', headers: { authorization: 'bearer ' + E.GITHUB_TOKEN, 'content-type': 'application/json', 'user-agent': 'portfolio' },
    body: JSON.stringify({ query: 'query($u:String!){user(login:$u){contributionsCollection{contributionCalendar{totalContributions weeks{contributionDays{date contributionCount}}}}}}', variables: { u: GH_USER } }) });
  if (!r.ok) throw new Error('github ' + r.status); const j = await r.json(), c = j.data && j.data.user && j.data.user.contributionsCollection.contributionCalendar;
  if (!c) throw new Error('github data'); ghCache = { t: Date.now(), d: c }; return c;
}

/* ---------- router ---------- */
async function handle(req, res) {
  const u = new URL(req.url, BASE), p = u.pathname, m = req.method; secure(res);
  if (p === '/auth/google' && m === 'GET') return authStart(req, res, u);
  if (p === '/auth/callback' && m === 'GET') return authCallback(req, res, u);
  const me = session(req);
  const isLocalAdmin = localAdmin(req);
  if (p === '/portfolio' && m === 'GET') return me ? file(res, path.join(ROOT, 'portfolio.html'), true) : redirect(res, '/');
  if (p === '/admin' && m === 'GET') return file(res, path.join(ROOT, 'admin.html'), true);
  if (p === '/api/me' && m === 'GET') return json(res, 200, me ? { authenticated: true, name: me.v.name, analytics: !!me.v.analytics, isAdmin: isAdmin(me.v) } : { authenticated: false });
  if (p === '/api/admin/login' && m === 'POST') {
    if (!trusted(req)) return json(res, 403, { error: 'csrf' });
    if (!ADMIN_LOCAL_ENABLED) return json(res, 503, { error: 'not_configured' });
    if (!limit(req, 'admin-login', 5)) return json(res, 429, { error: 'rate' });
    let b; try { b = JSON.parse(await body(req)); } catch { return json(res, 400, { error: 'bad' }); }
    if (!b || b.username !== ADMIN_USERNAME || !verifyAdminPassword(b.password)) return json(res, 401, { error: 'credentials' });
    cookie(res, 'admin_sid', sign({ role: 'admin', exp: Date.now() + ADMIN_TTL }), { maxAge: ADMIN_TTL / 1000 });
    return json(res, 200, { authenticated: true, name: ADMIN_USERNAME });
  }
  if (p === '/api/admin/logout' && m === 'POST') {
    if (!trusted(req)) return json(res, 403, { error: 'csrf' });
    if (me && isAdmin(me.v)) { delete S.sessions[sha(cookies(req).sid)]; save(); cookie(res, 'sid', '', { maxAge: 0 }); }
    cookie(res, 'admin_sid', '', { maxAge: 0 });
    return json(res, 200, { ok: true });
  }
  if (p.startsWith('/api/admin/')) {
    if (p === '/api/admin/session' && m === 'GET') {
      if (isLocalAdmin) return json(res, 200, { authenticated: true, name: ADMIN_USERNAME, method: 'local' });
      if (me && isAdmin(me.v)) return json(res, 200, { authenticated: true, name: me.v.name, method: 'google' });
      return json(res, me ? 403 : 401, { error: me ? 'forbidden' : 'auth' });
    }
    if (!isLocalAdmin && !me) return json(res, 401, { error: 'auth' });
    if (!isLocalAdmin && !isAdmin(me.v)) return json(res, 403, { error: 'forbidden' });
    if (m !== 'GET' && !trusted(req)) return json(res, 403, { error: 'csrf' });
    if (p === '/api/admin/visitors' && m === 'GET') return json(res, 200, Object.values(S.visitors).sort((a, b) => b.last - a.last).map(summary));
    const id = (p.match(/^\/api\/admin\/visitors\/([a-f0-9]{16})$/) || [])[1], v = id && S.visitors[id];
    if (!id) return json(res, 404, { error: 'nf' }); if (!v) return json(res, 404, { error: 'nf' });
    if (m === 'GET') return json(res, 200, { ...summary(v), sessionList: v.sessions, events: v.events });
    if (m === 'DELETE') { for (const k in S.sessions) if (S.sessions[k].vid === id) delete S.sessions[k]; delete S.visitors[id]; save(); return json(res, 200, { ok: true }); }
    return json(res, 404, { error: 'nf' });
  }
  if (p.startsWith('/api/')) {
    if (!me) return json(res, 401, { error: 'auth' });
    if (m !== 'GET' && !trusted(req)) return json(res, 403, { error: 'csrf' });
    if (p === '/api/logout' && m === 'POST') { delete S.sessions[sha(cookies(req).sid)]; save(); cookie(res, 'sid', '', { maxAge: 0 }); return json(res, 200, { ok: true }); }
    if (p === '/api/me/delete' && m === 'POST') { for (const k in S.sessions) if (S.sessions[k].vid === me.v.id) delete S.sessions[k]; delete S.visitors[me.v.id]; save(); cookie(res, 'sid', '', { maxAge: 0 }); return json(res, 200, { ok: true }); }
    if (p === '/api/event' && m === 'POST') {
      if (!limit(req, 'ev', 120)) return json(res, 429, { error: 'rate' });
      let b; try { b = JSON.parse(await body(req)); } catch { return json(res, 400, { error: 'bad' }); }
      if (!me.v.analytics) return json(res, 202, { recorded: false }); /* optional analytics: only with the visitor's opt-in */
      if (!['view', 'project', 'social'].includes(b.type)) return json(res, 400, { error: 'type' });
      ev(me.v, b.type, clean(b.detail)); save(); return json(res, 200, { recorded: true });
    }
    if (p === '/api/content' && m === 'GET') { try { return json(res, 200, JSON.parse(fs.readFileSync(path.join(ROOT, 'social.json'), 'utf8'))); } catch { return json(res, 200, {}); } }
    if (p === '/api/github/contributions' && m === 'GET') { try { const c = await contributions(); return c ? json(res, 200, c) : json(res, 501, { error: 'GITHUB_TOKEN not set' }); } catch (e) { return json(res, 502, { error: 'github' }); } }
    return json(res, 404, { error: 'nf' });
  }
  if (m !== 'GET' && m !== 'HEAD') return send(res, 405, 'Method not allowed');
  if (p.startsWith('/media/')) { if (!me) return send(res, 401, 'Sign in required'); const f = inside(MEDIA, p.slice(7)); return f ? file(res, f, true) : send(res, 404, 'Not found'); }
  const pages = { '/': 'index.html', '/index.html': 'index.html', '/exit.html': 'exit.html' };
  const f = pages[p] && path.join(ROOT, pages[p]); return f ? file(res, f, false) : send(res, 404, 'Not found');
}
const server = http.createServer((req, res) => handle(req, res).catch(e => { console.error(e); if (!res.headersSent) send(res, 500, 'Server error'); }));
if (require.main === module) server.listen(PORT, () => console.log(`Portfolio on ${BASE} (${PROD ? 'production' : 'development'})${G.id ? '' : ' | Google sign-in NOT configured'}`));
module.exports = server;
