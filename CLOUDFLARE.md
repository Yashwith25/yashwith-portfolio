# Cloudflare deployment

The original `server.js` remains available for local Node.js use. Cloudflare runs
`worker.js` with D1-backed visitor and session storage; the generated `public/`
directory contains only the approved site pages and public content.

## One-time setup

1. Install dependencies with `npm install` and authenticate with
   `npx wrangler login`.
2. Create the database with `npx wrangler d1 create yashwith-portfolio`. Copy its
   `database_id` into `wrangler.jsonc`.
3. Apply the schema with `npx wrangler d1 migrations apply DB --remote`.
4. Set Worker secrets:

   ```powershell
   npx wrangler secret put GOOGLE_CLIENT_ID
   npx wrangler secret put GOOGLE_CLIENT_SECRET
   npx wrangler secret put SESSION_SECRET
   npx wrangler secret put ADMIN_USERNAME
   npx wrangler secret put ADMIN_PASSWORD_HASH
   ```

   `SESSION_SECRET` must be a random value of at least 32 characters.
   `ADMIN_PASSWORD_HASH` uses `pbkdf2$100000$base64url-salt$base64url-digest`
   with a 16-byte salt and a 32-byte SHA-256 digest.
   Store only the hash as a Worker secret, never the plaintext password. Optional:
   set `GITHUB_TOKEN` if the private GitHub contribution graph is enabled.
5. Deploy with `npm run cf:deploy`. Wrangler prints the public `workers.dev` URL.
6. Add `<workers.dev URL>/auth/callback` to the Google OAuth client's authorized
   redirect URIs.

The portfolio uses the existing consent and Google sign-in flow. Admin access at
`/admin` uses the configured `ADMIN_USERNAME` and PBKDF2 password hash; it does
not require Google sign-in.

For local Worker development, run `npm run cf:dev`; Wrangler creates a local D1
database and applies migrations with `npx wrangler d1 migrations apply DB --local`.
Do not upload `.env` or `data/store.json`; the Worker uses secrets and its D1
database instead.
