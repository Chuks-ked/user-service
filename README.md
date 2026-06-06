# User Service

Registration, authentication and profile management for an e-commerce system,
written in Go with a Clean/Hexagonal architecture and PostgreSQL for storage.

It issues JWT access tokens, hashes passwords with bcrypt, and is the service
every other one in the system depends on to know who a caller is.

Companion to the [Product Service](https://github.com/Chuks-ked/product-service);
same stack, same conventions, its own database, its own port.

---

## Contents

- [Quick start](#quick-start)
- [API](#api)
- [Architecture](#architecture)
- [Security notes](#security-notes)
- [Configuration](#configuration)
- [Development](#development)
- [Testing](#testing)
- [Known limitations](#known-limitations)

---

## Quick start

The fastest path is Docker Compose, which brings up PostgreSQL and the API
together:

```bash
cp .env.example .env
docker compose up --build
```

The API is then on `http://localhost:8081` — not 8080, so it can run alongside
the product service.

To run it directly against a local database instead:

```bash
make db-up          # PostgreSQL in Docker, published on 5433
make migrate-up     # apply migrations (needs golang-migrate)
make run            # run the API, reading variables from .env
```

Check it is alive:

```bash
curl localhost:8081/healthz
curl localhost:8081/readyz
```

Worked examples for every endpoint, with real responses, are in
[docs/api.http](docs/api.http).

---

## API

Base path: `/api/v1`

| Method   | Endpoint              | Description                | Auth |
| -------- | --------------------- | -------------------------- | ---- |
| `POST`   | `/auth/register`      | Create an account          | No   |
| `POST`   | `/auth/login`         | Exchange credentials for a token | No |
| `GET`    | `/users/me`           | Own profile                | Yes  |
| `PUT`    | `/users/me`           | Update own profile         | Yes  |
| `PATCH`  | `/users/me/password`  | Change own password        | Yes  |
| `DELETE` | `/users/me`           | Deactivate own account     | Yes  |
| `GET`    | `/users/{id}`         | Public profile of any user | No   |

Operational endpoints sit outside the versioned path, because they belong to
the orchestrator rather than to the API:

| Method | Endpoint   | Description                              |
| ------ | ---------- | ---------------------------------------- |
| `GET`  | `/healthz` | Liveness: is the process running         |
| `GET`  | `/readyz`  | Readiness: can it reach its dependencies |

### Authentication

Send the token from `/auth/login` as a bearer credential:

```
Authorization: Bearer eyJhbGciOiJIUzI1NiIs...
```

The token carries a user id, an email and an expiry, and nothing else. Anything
that can change — roles, account status — is read from the database when it is
needed, because a claim is a copy of state frozen at issue time.

### Response shapes

A login returns the token alongside the account, so a client does not have to
immediately call `/users/me` to learn its own name:

```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIs...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "user": { "id": "...", "email": "john.doe@example.com", "full_name": "John Doe" }
}
```

Every error, on every endpoint, uses one envelope:

```json
{
  "error": {
    "code": "INVALID_CREDENTIALS",
    "message": "Email or password is incorrect"
  }
}
```

Validation failures add a `fields` array. The `code` is a stable part of the
contract and safe to branch on; the `message` is for humans and may be reworded.

| Code                   | Status | Meaning                                    |
| ---------------------- | ------ | ------------------------------------------ |
| `VALIDATION_ERROR`     | 400    | Malformed request or field                 |
| `INVALID_EMAIL`        | 400    | Address is not usable                      |
| `WEAK_PASSWORD`        | 400    | Password does not meet the policy          |
| `PASSWORD_UNCHANGED`   | 400    | New password matches the current one       |
| `INVALID_CREDENTIALS`  | 401    | Wrong password **or** unknown address      |
| `INCORRECT_PASSWORD`   | 401    | Current password wrong on a password change |
| `INVALID_TOKEN`        | 401    | Token missing, malformed or expired        |
| `ACCOUNT_INACTIVE`     | 403    | Account is suspended                       |
| `USER_NOT_FOUND`       | 404    | No such account                            |
| `ROUTE_NOT_FOUND`      | 404    | No such endpoint                           |
| `METHOD_NOT_ALLOWED`   | 405    | Endpoint exists, method does not           |
| `EMAIL_ALREADY_EXISTS` | 409    | Address is already registered              |
| `RATE_LIMITED`         | 429    | Too many attempts on `/auth`               |
| `INTERNAL_ERROR`       | 500    | Unexpected failure, details in the logs    |

---

## Architecture

```text
cmd/api                     entrypoint, wiring, graceful shutdown
internal/
  domain/                   entities, value objects, errors, port  ← no dependencies
  application/user/         use cases: register, login, profile, password
  security/                 bcrypt hashing and JWT signing
  adapter/
    http/
      handler/              DTOs, validation, JSON envelopes
      middleware/           request id, auth, logging, recovery, CORS, rate limit
      router/               chi routes and the middleware chain
    storage/postgres/       repository implementation (the only SQL)
  platform/                 connection pool, logger construction
  config/                   environment configuration
migrations/                 golang-migrate SQL
```

Dependencies point inwards. `domain` imports nothing from the project and knows
about neither HTTP, SQL, bcrypt nor JWT — it declares the interfaces it needs
and the outer layers implement them.

That buys two concrete things:

1. **The whole HTTP stack is testable without a database.** The router tests
   run the real router, real middleware, real handlers, real bcrypt and real
   JWT signing against an in-memory repository.
2. **The crypto is replaceable.** Moving from bcrypt to argon2id, or from HMAC
   to RSA signing, is a change to one package.

Request flow:

```text
HTTP → middleware → handler → application service → repository port → PostgreSQL
                       ↓            ↓         ↓
                     DTOs +    business    hasher /
                   validation   rules      token issuer
```

---

## Security notes

The decisions worth knowing about, with the reasoning in
[docs/architecture-decisions.md](docs/architecture-decisions.md):

- **Login never reveals whether an address is registered.** A wrong password,
  an unknown address and a malformed address all return the same status, the
  same code and the same body.
- **…and they all take the same time.** When no account is found, the service
  still runs a bcrypt comparison against a throwaway digest. Skipping it would
  make that path finish in microseconds against a couple of hundred
  milliseconds, and the difference is measurable from the far side of the
  internet.
- **A suspended account is only told so after the password checks out.**
  Otherwise refusing early would confirm the address exists.
- **Passwords are bcrypt at cost 12, and rehashed on login when the cost
  moves.** A digest carries its own cost, so raising the setting protects
  nobody who does not re-hash — and a stale digest also reopens the timing
  channel above, in reverse.
- **The password policy favours length over composition**, following current
  NIST guidance. `P@ssw0rd!` passes every classic complexity rule and is on
  page one of any cracking dictionary.
- **Tokens are checked strictly**: the algorithm is pinned, the issuer must
  match, and an expiry claim is required — without that last one, a token that
  simply omits `exp` never expires.
- **`/auth/login` and `/auth/register` are rate limited** per client address,
  since they are the only endpoints reachable without a token.
- **Nothing logs a credential.** The request logger deliberately records no
  body, no `Authorization` header and no query string, and the log handler
  redacts any attribute named like a password, hash or token.

---

## Configuration

Everything is read from the environment. There are no config files, so the same
binary moves between a laptop and production untouched.

| Variable                     | Default       | Notes                                    |
| ---------------------------- | ------------- | ---------------------------------------- |
| `APP_ENV`                    | `development` | Also enables HSTS and strict secret checks when not `development` |
| `HTTP_PORT`                  | `8081`        | 8081 so it can coexist with the product service |
| `LOG_LEVEL`                  | `info`        | `debug`, `info`, `warn`, `error`         |
| `SHUTDOWN_TIMEOUT`           | `15s`         | How long to drain on SIGTERM             |
| `REQUEST_TIMEOUT`            | `20s`         | Per-request bound, `0` disables          |
| `CORS_ALLOWED_ORIGINS`       | *(empty)*     | Comma separated; empty allows no origins |
| `BCRYPT_COST`                | `12`          | Minimum 10; raise as hardware improves   |
| `AUTH_RATE_LIMIT_PER_MINUTE` | `20`          | Per client address, `/auth` only         |
| `AUTH_RATE_LIMIT_BURST`      | `5`           |                                          |
| `JWT_SECRET`                 | **required**  | At least 32 bytes; `openssl rand -base64 48` |
| `JWT_EXPIRY_MINUTES`         | `60`          | Capped at 1440                           |
| `JWT_ISSUER`                 | `user-service`|                                          |
| `DB_HOST`                    | `localhost`   |                                          |
| `DB_PORT`                    | `5432`        | The compose file publishes 5433 on the host |
| `DB_USER`                    | **required**  |                                          |
| `DB_PASSWORD`                | **required**  |                                          |
| `DB_NAME`                    | **required**  |                                          |
| `DB_SSLMODE`                 | `disable`     | Use `require` anywhere real              |

The required variables have no defaults on purpose. A signing secret that falls
back to something baked into the binary is the same as no signing at all, and
outside development an example-looking secret is refused outright — shipping
with the key from your own README is the most common way a JWT service is
compromised.

---

## Development

```bash
make help              # list every target
make build             # compile to bin/
make run               # run with variables from .env
make test              # unit tests with -race
make test-integration  # tests that need a real PostgreSQL
make test-cover        # coverage report as HTML
make lint              # golangci-lint
make vulncheck         # govulncheck
make db-up / db-down   # local PostgreSQL container
make migrate-up        # apply migrations
make migrate-create name=add_refresh_tokens
```

Requires Go 1.26+, Docker, and — for the migration targets —
[golang-migrate](https://github.com/golang-migrate/migrate).

---

## Testing

Four layers, each proving something the others cannot:

- **Domain tests** cover the email and password value objects: normalisation,
  the byte-vs-rune length rule, and the case-insensitivity that makes login
  work at all.
- **Security tests** cover bcrypt and JWT against the real libraries: unique
  salts, malformed digests, expired tokens, tampered signatures, tokens signed
  with another key, and tokens with no expiry claim.
- **Application tests** drive the services against call-counting fakes. They
  prove business rules hold and, just as importantly, that invalid input never
  reaches storage — and that a login which finds no account still burns a
  verification.
- **HTTP tests** run the real router over an in-memory repository with real
  crypto: the full register → login → use → change password → delete flow,
  every protected route against seven kinds of bad token, rate limiting, CORS
  and security headers.
- **Integration tests** (behind the `integration` build tag) run against real
  PostgreSQL. They are the only place that can prove the SQL — the partial
  unique index, the case-insensitive collision, the `deleted_at` guards, and
  twenty-five goroutines racing for the same address where exactly one wins.

```bash
make test                                                # the first four
make db-up && make migrate-up && make test-integration   # all five
```

Measured across every package, with the integration tests included:

| Package                        | Functions covered |
| ------------------------------ | ----------------- |
| `internal/domain`              | 100%              |
| `internal/security`            | 100%              |
| `internal/application/user`    | 100%              |
| `internal/adapter/http/handler`| 100%              |
| `internal/adapter/storage`     | 100%              |
| `internal/adapter/http/middleware` | 96%           |
| `internal/config`              | 86%               |
| `internal/platform`            | 60%               |

**82% of statements overall.** `cmd/api` is uncovered: it is the composition
root, and the only way to exercise it is to boot the process — which is what
the smoke run against a real database and the container do instead.

The router suite is the slow one, around a minute under `-race`, because it
uses real bcrypt rather than a fake. That is deliberate: a token from one
account failing to open another, or a password change actually rewiring the
credential, only means anything with the real implementations in the loop.

---

## Known limitations

Honest about what is not done:

- **A password change does not sign other sessions out.** Tokens already issued
  stay valid until they expire, because nothing about a token depends on the
  password. Closing it needs a token version on the user, or a revocation list
  keyed on the `jti` that tokens already carry. There is a test pinning the
  current behaviour so it fails the day it changes.
- **No refresh tokens.** A session simply ends after the access token expires.
  This is why the default lifetime is an hour rather than minutes — the right
  fix is a refresh flow, not a longer-lived access token.
- **The rate limiter is in-process.** N replicas allow N times the rate. It
  still removes the cheap single-source attack, but a real deployment moves it
  to a shared store or the gateway.
- **`X-Forwarded-For` is ignored.** Correct while nothing is in front of this
  service; behind a proxy it needs to become "trust the header, but only from a
  known proxy address", which is deployment configuration this service does not
  have yet.
- **No email verification or password reset.** Both are listed in the plan as
  phase two. Registration deliberately does not issue a token, which is what
  leaves room for verification to sit between the two later.
- **The common-password list is a token gesture.** A real service checks
  against a breach corpus — Have I Been Pwned's range API does it without ever
  sending the password or its full hash.
- **No roles.** Everything is a single kind of user, and `/users/{id}` is the
  only endpoint exposing another person's data — deliberately limited to a
  display name.
