// Minimal fake Google OAuth/OIDC server for tests: /auth, /token (checks PKCE + secret), /userinfo.
import http from 'node:http'; import crypto from 'node:crypto';
export function startMock(port) {
  const codes = new Map(); const st = { user: { sub: 'sub-visitor', name: 'Test Visitor', picture: 'https://example.com/p.png', email: 'private@example.com' }, deny: false, lastScope: '' };
  const srv = http.createServer(async (req, res) => {
    const u = new URL(req.url, 'http://x');
    if (u.pathname === '/auth') {
      const ru = new URL(u.searchParams.get('redirect_uri')); st.lastScope = u.searchParams.get('scope'); ru.searchParams.set('state', u.searchParams.get('state'));
      if (st.deny) ru.searchParams.set('error', 'access_denied');
      else { const c = crypto.randomBytes(8).toString('hex'); codes.set(c, { chal: u.searchParams.get('code_challenge'), user: st.user }); ru.searchParams.set('code', c); }
      res.writeHead(302, { Location: ru.href }); return res.end();
    }
    if (u.pathname === '/token') {
      let b = ''; for await (const d of req) b += d; const f = new URLSearchParams(b), c = codes.get(f.get('code'));
      const ok = c && f.get('client_secret') === 'secret' && f.get('client_id') === 'cid' && crypto.createHash('sha256').update(f.get('code_verifier') || '').digest('base64url') === c.chal;
      res.writeHead(ok ? 200 : 400, { 'content-type': 'application/json' }); return res.end(JSON.stringify(ok ? { access_token: 'tok-' + f.get('code') } : { error: 'invalid_grant' }));
    }
    if (u.pathname === '/userinfo') {
      const c = codes.get((req.headers.authorization || '').replace('Bearer tok-', ''));
      res.writeHead(c ? 200 : 401, { 'content-type': 'application/json' }); return res.end(JSON.stringify(c ? c.user : {}));
    }
    if (u.pathname === '/__set') { let b = ''; for await (const d of req) b += d; Object.assign(st, JSON.parse(b)); res.writeHead(200); return res.end('ok'); }
    res.writeHead(404); res.end();
  });
  return new Promise(ok => srv.listen(port, () => ok({ srv, st })));
}
