# Cross-domain SSO example

This fork adds cross-domain SSO via a one-time relay. A user logs in once on
the primary domain (`auth.a.com`) and can access apps on other parent domains
(`app.b.com`) without logging in again.

## How it works

Browser cookies cannot be set for an unrelated parent domain: a response from
`auth.a.com` cannot set `Domain=.b.com`. The relay solves this by serving a
relay endpoint from `auth.b.com` (the same tinyauth service, proxied under a
second hostname), which sets `Domain=.b.com` using the same session UUID.

```
app.b.com (no .b.com cookie)
  -> 401 -> 302 auth.a.com/sso/check?redirect_uri=https://app.b.com
  -> already logged in: create single-use ticket
  -> 302 auth.b.com/api/sso/relay?ticket=...&redirect_uri=...
  -> Set-Cookie Domain=.b.com -> 302 https://app.b.com
  -> auth_request forwards .b.com cookie -> 200
```

The primary domain never uses the relay: `SameRegistrableDomain` sends
`app.a.com` straight to the normal login flow.

## Configuration

```
TINYAUTH_AUTH_APPURL=https://auth.a.com
TINYAUTH_AUTH_SSOENABLED=true
TINYAUTH_AUTH_SSODOMAINS=https://auth.a.com,https://auth.b.com
TINYAUTH_AUTH_ALLOWEDREDIRECTS=https://app.a.com,https://app.b.com
```

- `ssoDomains` lists the auth entry for each parent domain. Each entry must
  point to the same tinyauth service (shared session database).
- `allowedRedirects` is the strict allowlist of post-login URLs. An entry
  covers its own hostname and all of its subdomains with a dot boundary:
  `https://app.b.com` allows `app.b.com` and `*.app.b.com`, but never
  `evilapp.b.com` or `app.b.com.evil.com`.
- Tickets are held in memory only: 30 second TTL, single use, never persisted.

## Nginx

See `nginx-multi-domain.conf`. Both `auth.a.com` and `auth.b.com` are served by
the tinyauth container. Protected apps use `auth_request` with
`proxy_set_header Cookie $http_cookie` in the internal `/tinyauth` location.

Set `TINYAUTH_AUTH_TRUSTEDPROXIES` to the Nginx IP so client IPs are trusted,
and do not expose the tinyauth port directly to the internet.

## Security notes

- The relay only sets cookies for the registrable domain derived from an
  explicitly allowed redirect URL, and verifies the ticket's domain matches.
- Tickets are single-use and short-lived, limiting replay windows.
- `ssoDomains` entries are trusted admin configuration; keep them accurate.
- Use `https` in all URLs and enable `TINYAUTH_AUTH_SECURECOOKIE=true` in
  production.
