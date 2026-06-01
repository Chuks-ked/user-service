# Security

This service holds every password hash and the signing key for every token in
the system. A compromise here is a compromise of every service that trusts its
tokens, so it is worth being explicit about what is defended and what is not.

## Reporting

This is a learning project and is not deployed anywhere. If you are reading it
and spot something wrong, open an issue — there is nothing here to disclose
responsibly, and the finding is more useful in public where it can be learned
from.

## What is defended

**Credential storage.** Passwords are bcrypt at cost 12, salted per call by the
library. There is no salt column because the salt lives inside the digest. The
plaintext exists only for the duration of a request and is never logged,
returned or stored.

**Account enumeration.** Login answers identically — same status, same code,
same body — whether the address is unknown, malformed, or the password simply
wrong. It also takes the same time: when there is no stored digest, a
comparison still runs against a throwaway hash. A suspended account is only
told why after the password has been verified.

**Token forgery.** HS256 with a signing key of at least 32 bytes, required with
no default and refused outside development if it looks like an example value.
Verification pins the algorithm, requires a matching issuer, and requires an
expiry claim.

**Privilege escalation.** Every `/users/me` route reads its user id from the
verified token. There is no path parameter or body field that could name a
different account, so horizontal escalation is unrepresentable rather than
merely prevented. Authentication is a route-group gate, so a new route added
inside the protected block is protected by default.

**Data exposure.** Wire types are separate from entities, and `userResponse`
has no field for a password hash. `GET /users/{id}` is public and returns a
display name only. Tests assert the `$2a$`/`$2b$` bcrypt prefix never appears
in any response body.

**Credential leakage through logs.** The request logger records no body, no
`Authorization` header and no query string. The log handler redacts any
attribute named like a password, hash, token or secret, and that redaction has
its own tests.

**Brute force.** `/auth/login` and `/auth/register` are rate limited per client
address. `X-Forwarded-For` is ignored, because honouring a caller-supplied
address would make the limit bypassable by anyone who varies the header.

**Transport and browser behaviour.** `nosniff`, `X-Frame-Options: DENY`,
`Referrer-Policy: no-referrer` and a `default-src 'none'` CSP on every
response. HSTS whenever `APP_ENV` is not `development`. CORS fails closed: no
origin is allowed until one is configured, and the origin is never reflected.

**Resource exhaustion.** Request bodies are capped at 1 MiB, the HTTP server
has read, write, header and idle timeouts, and each request carries a context
deadline.

**Supply chain.** `govulncheck` runs in CI and reports only vulnerabilities on
code paths this binary actually reaches.

## What is not defended

Named plainly, because a security document that only lists wins is misleading.

- **A stolen token works until it expires.** There is no revocation. A password
  change does not invalidate existing sessions.
- **The rate limiter is in-process.** N replicas allow N times the rate.
- **No email verification**, so an address can be registered by somebody who
  does not control it.
- **No password reset**, so a forgotten password means a lost account.
- **No multi-factor authentication.**
- **The common-password check is a small hard-coded list**, not a breach corpus.
- **No audit log** beyond ordinary request logging.
- **No roles or authorisation model.** Every account is equivalent.
- **TLS is assumed to terminate in front of this service.** It serves plain
  HTTP itself.

## Operational notes

- Generate a real signing key: `openssl rand -base64 48`. A key committed to a
  repository, or copied from this project's `.env.example`, is public.
- Rotating `JWT_SECRET` invalidates every token in circulation immediately.
  That is the closest thing to a revocation switch this service has.
- Raising `BCRYPT_COST` is safe: existing digests keep verifying at their own
  cost and are upgraded on the next successful login.
- Set `DB_SSLMODE=require` anywhere the database is not on the same host.
