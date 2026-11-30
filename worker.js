'use strict';

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const TTL = 7 * 864e5;
const ADMIN_TTL = 8 * 60 * 60 * 1000;
const CSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data: https:; media-src 'self'; connect-src 'self' https://api.github.com; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
const GOOGLE = {
  auth: 'https://accounts.google.com/o/oauth2/v2/auth',
  token: 'https://oauth2.googleapis.com/token',
  info: 'https://openidconnect.googleapis.com/v1/userinfo'
};
let ghCache = null;

function bytesToBase64Url(bytes) {
  let binary = '';
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlToBytes(value) {
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/');
  const binary = atob(base64 + '='.repeat((4 - base64.length % 4) % 4));
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}

function randomHex(bytes) {
  const value = crypto.getRandomValues(new Uint8Array(bytes));
  return [...value].map(byte => byte.toString(16).padStart(2, '0')).join('');
}

async function digest(value) {
  return bytesToBase64Url(await crypto.subtle.digest('SHA-256', typeof value === 'string' ? encoder.encode(value) : value));
}

async function digestHex(value) {
  const hash = await crypto.subtle.digest('SHA-256', typeof value === 'string' ? encoder.encode(value) : value);
  return [...new Uint8Array(hash)].map(byte => byte.toString(16).padStart(2, '0')).join('');
}

async function hmacKey(secret) {
  return crypto.subtle.importKey('raw', encoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}

async function sign(value, secret) {
  const payload = bytesToBase64Url(encoder.encode(JSON.stringify(value)));
  const signature = await crypto.subtle.sign('HMAC', await hmacKey(secret), encoder.encode(payload));
  return payload + '.' + bytesToBase64Url(signature);
}

async function unsign(value, secret) {
  if (!value) return null;
  const [payload, signature] = value.split('.');
  if (!payload || !signature) return null;
  try {
    const valid = await crypto.subtle.verify('HMAC', await hmacKey(secret), base64UrlToBytes(signature), encoder.encode(payload));
    return valid ? JSON.parse(decoder.decode(base64UrlToBytes(payload))) : null;
  } catch {
    return null;
  }
}

function parseAdminPasswordHash(value) {
  if (typeof value !== 'string') return null;
  const parts = value.split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2') return null;
  const iterations = Number(parts[1]);
  if (!Number.isInteger(iterations) || iterations !== 100000 ||
      !/^[A-Za-z0-9_-]+$/.test(parts[2]) || !/^[A-Za-z0-9_-]+$/.test(parts[3])) return null;
  try {
    const salt = base64UrlToBytes(parts[2]);
    const digest = base64UrlToBytes(parts[3]);
    return salt.length >= 16 && digest.length === 32 ? { iterations, salt, digest } : null;
  } catch {
    return null;
  }
}

async function verifyAdminPassword(password, hash) {
  const candidate = typeof password === 'string' ? password : '';
  const key = await crypto.subtle.importKey('raw', encoder.encode(candidate), 'PBKDF2', false, ['deriveBits']);
  const actual = new Uint8Array(await crypto.subtle.deriveBits({
    name: 'PBKDF2',
    hash: 'SHA-256',
    salt: hash.salt,
    iterations: hash.iterations
  }, key, hash.digest.length * 8));
  let difference = 0;
  for (let i = 0; i < hash.digest.length; i++) difference |= actual[i] ^ hash.digest[i];
  return difference === 0;
}

function parseCookies(request) {
  return Object.fromEntries((request.headers.get('cookie') || '').split(';').map(part => {
    const index = part.indexOf('=');
    return index < 0 ? [] : [part.slice(0, index).trim(), part.slice(index + 1).trim()];
  }).filter(([key]) => key));
}

function appendCookie(headers, name, value, options = {}) {
  const path = options.path || '/';
  const maxAge = options.maxAge === undefined ? 0 : options.maxAge;
  headers.append('Set-Cookie', `${name}=${value}; Path=${path}; HttpOnly; SameSite=Lax; Secure; Max-Age=${maxAge}`);
}

function response(body, status = 200, headers = {}) {
  return new Response(body, { status, headers });
}

function json(data, status = 200) {
  return response(JSON.stringify(data), status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store'
  });
}

function redirect(url) {
  return response(null, 302, { Location: url, 'Cache-Control': 'no-store' });
}

function secure(response) {
  const headers = new Headers(response.headers);
  headers.set('Content-Security-Policy', CSP);
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('Referrer-Policy', 'no-referrer');
  headers.set('X-Frame-Options', 'DENY');
  headers.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  headers.set('Strict-Transport-Security', 'max-age=31536000');
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

function trusted(request, url) {
  if (request.headers.get('x-requested-with') !== 'fetch') return false;
  const origin = request.headers.get('origin');
  return !origin || origin === url.origin;
}

function cleanName(value) {
  return String(value || '').replace(/[\u0000-\u001f\u007f<>]/g, '').trim().slice(0, 80);
}

function clean(value) {
  return String(value || '').replace(/[^\w\-./ ]/g, '').slice(0, 80);
}

async function readJson(request) {
  const reader = request.body && request.body.getReader();
  if (!reader) throw new Error('bad');
  const chunks = [];
  let size = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > 8192) {
      await reader.cancel();
      throw new Error('big');
    }
    chunks.push(value);
  }
  const body = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return JSON.parse(decoder.decode(body));
}

function visitorSummary(visitor) {
  return {
    id: visitor.id,
    name: visitor.name,
    first: visitor.first,
    last: visitor.last,
    visits: visitor.visits,
    analytics: visitor.analytics,
    sessions: visitor.sessions.length,
    projects: [...new Set(visitor.events.filter(event => event.type === 'project').map(event => event.detail))],
    socialClicks: visitor.events.filter(event => event.type === 'social').length
  };
}

function recordEvent(visitor, type, detail) {
  visitor.events.push({ t: Date.now(), type, detail });
  if (visitor.events.length > 2000) visitor.events.shift();
  const session = visitor.sessions[visitor.sessions.length - 1];
  if (session) session.end = Date.now();
}

async function getVisitor(db, id) {
  const row = await db.prepare('SELECT data FROM visitors WHERE id = ?').bind(id).first();
  return row ? JSON.parse(row.data) : null;
}

async function saveVisitor(db, visitor) {
  await db.prepare(`INSERT INTO visitors (id, sub, name, first_seen, last_seen, visits, analytics, data)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET sub=excluded.sub, name=excluded.name, first_seen=excluded.first_seen,
    last_seen=excluded.last_seen, visits=excluded.visits, analytics=excluded.analytics, data=excluded.data`)
    .bind(visitor.id, visitor.sub, visitor.name, visitor.first, visitor.last, visitor.visits, visitor.analytics ? 1 : 0, JSON.stringify(visitor))
    .run();
}

async function session(request, env) {
  const sid = parseCookies(request).sid;
  if (!/^[a-f0-9]{48}$/.test(sid || '')) return null;
  const key = await digest(sid);
  const row = await env.DB.prepare('SELECT vid, expires FROM sessions WHERE sid_hash = ?').bind(key).first();
  if (!row || row.expires < Date.now()) {
    if (row) await env.DB.prepare('DELETE FROM sessions WHERE sid_hash = ?').bind(key).run();
    return null;
  }
  const visitor = await getVisitor(env.DB, row.vid);
  return visitor ? { key, visitor } : null;
}

async function adminSession(request, env) {
  const value = await unsign(parseCookies(request).admin_sid, env.SESSION_SECRET);
  return value && value.role === 'admin' && Number.isSafeInteger(value.exp) && value.exp > Date.now() ? value : null;
}

async function rateLimit(request, env, key, max) {
  const ip = request.headers.get('cf-connecting-ip') || 'unknown';
  const start = Math.floor(Date.now() / 60000) * 60000;
  await env.DB.prepare('DELETE FROM rate_limits WHERE window_start < ?').bind(start - 3600000).run();
  const result = await env.DB.prepare(`INSERT INTO rate_limits (key, window_start, hits) VALUES (?, ?, 1)
    ON CONFLICT(key) DO UPDATE SET hits = CASE WHEN window_start = ? THEN hits + 1 ELSE 1 END,
    window_start = excluded.window_start RETURNING hits`)
    .bind(`${key}:${ip}`, start, start).first();
  return result.hits <= max;
}

async function clearCookie(response, name, path = '/') {
  const headers = new Headers(response.headers);
  appendCookie(headers, name, '', { path, maxAge: 0 });
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

async function authStart(request, env, url) {
  if (!await rateLimit(request, env, 'auth', 20)) return response('Too many requests', 429);
  if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) return response('Google sign-in is not configured on this server.', 503);
  const state = randomHex(16);
  const verifier = bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32)));
  const challenge = bytesToBase64Url(await crypto.subtle.digest('SHA-256', encoder.encode(verifier)));
  const cookie = await sign({ state, verifier, analytics: url.searchParams.get('analytics') === '1', exp: Date.now() + 600000 }, env.SESSION_SECRET);
  const target = new URL(env.GOOGLE_AUTH_URL || GOOGLE.auth);
  target.search = new URLSearchParams({
    client_id: env.GOOGLE_CLIENT_ID,
    redirect_uri: url.origin + '/auth/callback',
    response_type: 'code',
    scope: 'openid profile',
    state,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    prompt: 'select_account'
  });
  const result = redirect(target.href);
  const headers = new Headers(result.headers);
  appendCookie(headers, 'oauth', cookie, { maxAge: 600, path: '/auth' });
  return new Response(null, { status: result.status, headers });
}

async function authCallback(request, env, url) {
  const oauth = await unsign(parseCookies(request).oauth, env.SESSION_SECRET);
  let result;
  if (url.searchParams.get('error') === 'access_denied') result = redirect('/exit.html');
  else {
    const code = url.searchParams.get('code');
    const state = url.searchParams.get('state');
    if (!oauth || oauth.exp < Date.now() || !code || !state || state !== oauth.state) result = redirect('/?auth=failed');
    else {
      try {
        const tokenResponse = await fetch(env.GOOGLE_TOKEN_URL || GOOGLE.token, {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            code,
            client_id: env.GOOGLE_CLIENT_ID,
            client_secret: env.GOOGLE_CLIENT_SECRET,
            redirect_uri: url.origin + '/auth/callback',
            grant_type: 'authorization_code',
            code_verifier: oauth.verifier
          })
        });
        if (!tokenResponse.ok) throw new Error(`Google token exchange failed (${tokenResponse.status}).`);
        const token = await tokenResponse.json();
        const profileResponse = await fetch(env.GOOGLE_USERINFO_URL || GOOGLE.info, {
          headers: { authorization: 'Bearer ' + token.access_token }
        });
        if (!profileResponse.ok) throw new Error(`Google profile request failed (${profileResponse.status}).`);
        const profile = await profileResponse.json();
        const sub = String(profile.sub || '');
        const name = cleanName(profile.name);
        if (!sub || !name) throw new Error('Google profile did not include a display name.');
        const id = (await digestHex(sub)).slice(0, 16);
        const now = Date.now();
        let visitor = await getVisitor(env.DB, id);
        if (!visitor) visitor = { id, sub, name, first: now, visits: 0, analytics: false, sessions: [], events: [] };
        Object.assign(visitor, { name, last: now, analytics: !!oauth.analytics });
        visitor.visits++;
        visitor.sessions.push({ start: now, end: now });
        if (visitor.sessions.length > 200) visitor.sessions.shift();
        recordEvent(visitor, 'login');
        const sid = randomHex(24);
        const sidHash = await digest(sid);
        await env.DB.batch([
          env.DB.prepare(`INSERT INTO visitors (id, sub, name, first_seen, last_seen, visits, analytics, data)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET sub=excluded.sub, name=excluded.name, first_seen=excluded.first_seen,
            last_seen=excluded.last_seen, visits=excluded.visits, analytics=excluded.analytics, data=excluded.data`)
            .bind(visitor.id, visitor.sub, visitor.name, visitor.first, visitor.last, visitor.visits, visitor.analytics ? 1 : 0, JSON.stringify(visitor)),
          env.DB.prepare('INSERT INTO sessions (sid_hash, vid, expires) VALUES (?, ?, ?)')
            .bind(sidHash, id, now + TTL)
        ]);
        result = redirect('/portfolio');
        const headers = new Headers(result.headers);
        appendCookie(headers, 'sid', sid, { maxAge: TTL / 1000 });
        result = new Response(null, { status: result.status, headers });
      } catch (error) {
        console.error('Google sign-in failed:', error.message);
        result = redirect('/?auth=failed');
      }
    }
  }
  return clearCookie(result, 'oauth', '/auth');
}

async function contributions(env) {
  if (ghCache && Date.now() - ghCache.time < 3600000) return ghCache.data;
  if (!env.GITHUB_TOKEN) return null;
  const response = await fetch('https://api.github.com/graphql', {
    method: 'POST',
    headers: {
      authorization: 'bearer ' + env.GITHUB_TOKEN,
      'content-type': 'application/json',
      'user-agent': 'portfolio'
    },
    body: JSON.stringify({
      query: 'query($u:String!){user(login:$u){contributionsCollection{contributionCalendar{totalContributions weeks{contributionDays{date contributionCount}}}}}}',
      variables: { u: env.GITHUB_USER || 'Yashwith25' }
    })
  });
  if (!response.ok) throw new Error(`GitHub returned ${response.status}.`);
  const result = await response.json();
  const data = result.data && result.data.user && result.data.user.contributionsCollection.contributionCalendar;
  if (!data) throw new Error('GitHub contribution data is unavailable.');
  ghCache = { time: Date.now(), data };
  return data;
}

async function staticAsset(request, env, url, path, cacheControl) {
  const assetUrl = new URL(path, url);
  const assetRequest = new Request(assetUrl, request);
  const asset = await env.ASSETS.fetch(assetRequest);
  if (!cacheControl) return asset;
  const headers = new Headers(asset.headers);
  headers.set('Cache-Control', cacheControl);
  return new Response(asset.body, { status: asset.status, statusText: asset.statusText, headers });
}

async function handle(request, env) {
  if (!env.DB || !env.ASSETS || !env.SESSION_SECRET || env.SESSION_SECRET.length < 32) {
    return json({ error: 'Worker is missing required D1, assets, or session-secret configuration.' }, 500);
  }
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;

  if (path === '/auth/google' && method === 'GET') return authStart(request, env, url);
  if (path === '/auth/callback' && method === 'GET') return authCallback(request, env, url);

  const current = await session(request, env);
  const passwordAdmin = await adminSession(request, env);

  if (path === '/api/me' && method === 'GET') {
    return json(current ? {
      authenticated: true,
      name: current.visitor.name,
      analytics: !!current.visitor.analytics,
      isAdmin: false
    } : { authenticated: false });
  }

  if (path === '/api/admin/login' && method === 'POST') {
    if (!trusted(request, url)) return json({ error: 'csrf' }, 403);
    const hash = parseAdminPasswordHash(env.ADMIN_PASSWORD_HASH);
    if (!env.ADMIN_USERNAME || !hash) return json({ error: 'not_configured' }, 503);
    if (!await rateLimit(request, env, 'admin-login', 5)) return json({ error: 'rate' }, 429);
    let body;
    try {
      body = await readJson(request);
    } catch {
      return json({ error: 'bad' }, 400);
    }
    const validPassword = await verifyAdminPassword(body && body.password, hash);
    if (!validPassword || !body || body.username !== env.ADMIN_USERNAME) return json({ error: 'credentials' }, 401);
    const result = json({ authenticated: true, name: env.ADMIN_USERNAME });
    const headers = new Headers(result.headers);
    appendCookie(headers, 'admin_sid', await sign({ role: 'admin', exp: Date.now() + ADMIN_TTL }, env.SESSION_SECRET), { maxAge: ADMIN_TTL / 1000 });
    return new Response(result.body, { status: result.status, headers });
  }

  if (path === '/api/admin/logout' && method === 'POST') {
    if (!trusted(request, url)) return json({ error: 'csrf' }, 403);
    const result = json({ ok: true });
    const headers = new Headers(result.headers);
    appendCookie(headers, 'admin_sid', '', { maxAge: 0 });
    return new Response(result.body, { status: result.status, headers });
  }

  if (path.startsWith('/api/admin/')) {
    if (path === '/api/admin/session' && method === 'GET') {
      if (passwordAdmin) return json({ authenticated: true, name: env.ADMIN_USERNAME, method: 'password' });
      return json({ error: 'auth' }, 401);
    }
    if (!passwordAdmin) return json({ error: 'auth' }, 401);
    if (method !== 'GET' && !trusted(request, url)) return json({ error: 'csrf' }, 403);
    if (path === '/api/admin/visitors' && method === 'GET') {
      const { results } = await env.DB.prepare('SELECT data FROM visitors ORDER BY last_seen DESC').all();
      return json(results.map(row => visitorSummary(JSON.parse(row.data))));
    }
    const match = path.match(/^\/api\/admin\/visitors\/([a-f0-9]{16})$/);
    if (!match) return json({ error: 'nf' }, 404);
    const visitor = await getVisitor(env.DB, match[1]);
    if (!visitor) return json({ error: 'nf' }, 404);
    if (method === 'GET') return json({ ...visitorSummary(visitor), sessionList: visitor.sessions, events: visitor.events });
    if (method === 'DELETE') {
      await env.DB.prepare('DELETE FROM visitors WHERE id = ?').bind(visitor.id).run();
      return json({ ok: true });
    }
    return json({ error: 'nf' }, 404);
  }

  if (path.startsWith('/api/')) {
    if (!current) return json({ error: 'auth' }, 401);
    if (method !== 'GET' && !trusted(request, url)) return json({ error: 'csrf' }, 403);
    if (path === '/api/logout' && method === 'POST') {
      await env.DB.prepare('DELETE FROM sessions WHERE sid_hash = ?').bind(current.key).run();
      const result = json({ ok: true });
      const headers = new Headers(result.headers);
      appendCookie(headers, 'sid', '', { maxAge: 0 });
      return new Response(result.body, { status: result.status, headers });
    }
    if (path === '/api/me/delete' && method === 'POST') {
      await env.DB.prepare('DELETE FROM visitors WHERE id = ?').bind(current.visitor.id).run();
      const result = json({ ok: true });
      const headers = new Headers(result.headers);
      appendCookie(headers, 'sid', '', { maxAge: 0 });
      return new Response(result.body, { status: result.status, headers });
    }
    if (path === '/api/event' && method === 'POST') {
      if (!await rateLimit(request, env, 'event', 120)) return json({ error: 'rate' }, 429);
      let body;
      try {
        body = await readJson(request);
      } catch {
        return json({ error: 'bad' }, 400);
      }
      if (!current.visitor.analytics) return json({ recorded: false }, 202);
      if (!['view', 'project', 'social'].includes(body.type)) return json({ error: 'type' }, 400);
      recordEvent(current.visitor, body.type, clean(body.detail));
      await saveVisitor(env.DB, current.visitor);
      return json({ recorded: true });
    }
    if (path === '/api/content' && method === 'GET') {
      const asset = await staticAsset(request, env, url, '/social.json');
      if (!asset.ok) return json({ error: 'content_unavailable' }, 500);
      try {
        return json(await asset.json());
      } catch {
        return json({ error: 'content_invalid' }, 500);
      }
    }
    if (path === '/api/github/contributions' && method === 'GET') {
      try {
        const data = await contributions(env);
        return data ? json(data) : json({ error: 'GITHUB_TOKEN not set' }, 501);
      } catch {
        return json({ error: 'github' }, 502);
      }
    }
    return json({ error: 'nf' }, 404);
  }

  if ((path === '/portfolio' || path === '/portfolio.html') && method !== 'GET') return response('Method not allowed', 405);
  if ((path === '/admin' || path === '/admin.html') && method !== 'GET' && method !== 'HEAD') return response('Method not allowed', 405);
  if (path === '/portfolio' || path === '/portfolio.html') {
    if (!current) return redirect('/');
    return staticAsset(request, env, url, '/portfolio', 'no-store');
  }
  if (path === '/admin' || path === '/admin.html') return staticAsset(request, env, url, '/admin', 'no-store');
  if (path === '/' || path === '/index.html' || path === '/exit.html') {
    if (method !== 'GET' && method !== 'HEAD') return response('Method not allowed', 405);
    return staticAsset(request, env, url, path === '/index.html' ? '/' : path === '/exit.html' ? '/exit' : path, 'no-cache');
  }
  if (path.startsWith('/media/')) {
    if (!current) return response('Sign in required', 401);
    if (path.split('/').some(part => part === '..')) return response('Not found', 404);
    return staticAsset(request, env, url, path);
  }
  if (method !== 'GET' && method !== 'HEAD') return response('Method not allowed', 405);
  return env.ASSETS.fetch(request);
}

export default {
  async fetch(request, env) {
    try {
      return secure(await handle(request, env));
    } catch (error) {
      console.error('Worker request failed:', error.message);
      return secure(json({ error: 'server_error' }, 500));
    }
  }
};
