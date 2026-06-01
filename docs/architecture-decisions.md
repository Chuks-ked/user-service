# Architecture decisions

A record of the choices that were not obvious, and what was given up for each.
Written for the version of me who comes back in six months and wonders why it
is like this.

---

## 1. Clean architecture with the port in the domain

**Decision.** `internal/domain` declares `UserRepository`, and
`internal/adapter/storage/postgres` implements it. The `Hasher`, `TokenIssuer`
and `TokenVerifier` interfaces live in `internal/security` and the application
layer depends on those rather than on bcrypt or golang-jwt directly.

**Why.** The usual argument is "swappable database", which is mostly
hypothetical. The payoff that actually arrived was testing: the whole HTTP
stack runs against an in-memory repository in milliseconds, and the application
tests swap bcrypt for a sha256 fake so a suite of forty cases does not spend
ten seconds hashing.

The second payoff is real too. bcrypt will eventually be argon2id, and that is
a change to one file rather than to every layer that touches a password.

**Cost.** More packages and more indirection than a flat layout. For a service
this size that is a genuine cost, not a free win.

---

## 2. Login tells you nothing, and tells you nothing at the same speed

**Decision.** A wrong password, an unknown address and a malformed address all
return `INVALID_CREDENTIALS` with an identical body — and the two paths with no
stored digest to check still run a bcrypt comparison against a throwaway hash.

**Why.** Matching the error messages is the half everybody does. The half that
gets missed is the clock: skipping the hash comparison when no user is found
makes that request finish in a few hundred microseconds against a couple of
hundred milliseconds. That gap is trivially measurable from the far side of the
internet, and it turns the login endpoint into an oracle for which addresses
hold accounts — the first step of a credential stuffing run, and a privacy leak
in its own right, since "is this person on this site" is sometimes the sensitive
part.

Measured on a running instance with the costs aligned: 89.5ms for a registered
address against 89.8ms for an unknown one. A ratio of 1.00.

**Cost.** Every failed login for a nonexistent account burns real CPU, which is
a small denial-of-service assist. The rate limiter is the answer to that, not
skipping the work.

---

## 3. A suspended account is only told so after the password checks out

**Decision.** `AuthorizeSession` runs *after* the digest comparison, never
before.

**Why.** Refusing a deactivated account early would tell an anonymous caller
that the address is registered — the exact leak decision 2 exists to close.
Checking afterwards means only somebody who has already proved they own the
account learns why they cannot sign in, which is information they are entitled
to and which saves a support ticket.

**Cost.** A deactivated account costs a full bcrypt comparison to refuse.

---

## 4. Rehash on login when the work factor moves

**Decision.** After a successful verification, if the stored digest's cost
differs from the configured cost, re-hash and store. Failures are logged and
swallowed.

**Why.** This started as ordinary hygiene — a digest carries its own cost, so
raising `BCRYPT_COST` protects nobody whose password is never rewritten.

Then measuring a running instance turned up the real reason. `VerifyDummy`
burns work at the *configured* cost while a stored digest burns work at
whatever cost it was written with. After raising the cost from 10 to 12, an
existing account verified in 90ms and an unknown address took 348ms — a 3.9x
tell, in the opposite direction, reopening the channel that the dummy
verification was added to close. After the fix and one successful login the
same measurement gave 1.00.

Swallowing the failure is deliberate: the user typed the right password and is
entitled to their session. Refusing to sign them in because a background
upgrade failed would turn a configuration change into an outage.

**Cost.** Dormant accounts keep their old cost, so the differential survives for
anybody who never logs in successfully. Closing that fully would need a
background migration, which cannot exist — the plaintext is gone.

---

## 5. Errors carry a code, a message and a kind

**Decision.** `domain.Error` has a stable machine-readable `Code`, a
human-readable `Message`, and a `Kind`. One function in the HTTP layer maps
`Kind` to a status.

**Why.** The domain has opinions about what went wrong and should have none
about HTTP. `KindUnauthenticated` and `KindForbidden` are separate because
re-authenticating fixes the first and will never fix the second — collapsing
them sends a client with a suspended account into a login loop it cannot
escape.

Anything that is *not* a domain error becomes a generic 500. That default is
what stops a pgx error carrying the users table's contents, or a JWT parse
error describing the signing setup, reaching a client verbatim.

**Cost.** More ceremony than `errors.New`. Every new failure mode needs a
sentinel and a considered code.

---

## 6. The password policy favours length over composition

**Decision.** Twelve characters minimum, more than one character class, not a
repeated character, not on a small list of common choices. No "must contain a
symbol" rule.

**Why.** Current NIST guidance, and it matches reality: `P@ssw0rd!` satisfies
every classic complexity rule and is on the first page of any cracking
dictionary, while `correct horse battery staple` satisfies none and is far
stronger.

The 72-byte ceiling is not a strength rule at all. bcrypt silently truncates
there, so anything past it is theatre — and length is measured in bytes rather
than runes for the same reason, since ten kana are thirty bytes.

**Cost.** The common-password list is a gesture. A real service checks a breach
corpus; Have I Been Pwned's range API does it without ever sending the password
or its full hash. Named in the code and in the README rather than left to be
discovered.

---

## 7. The token carries an id, an email and nothing else

**Decision.** No roles, no permissions, no account status in the claims.

**Why.** Every claim is a copy of state frozen at issue time, and a token
outlives the request that created it. Putting a role in there means an admin
demoted at 10:00 is still an admin until their token expires. Anything that can
change is read from the database at the point it is needed.

A `jti` is included from the start even though nothing uses it. It is what a
revocation list would key on, and adding a claim later means reissuing every
token in circulation.

**Cost.** Every authenticated request costs a database read. For this service
that is one indexed primary-key lookup, which is the right trade.

---

## 8. Token verification is strict about three things

**Decision.** The algorithm is pinned to HS256, the issuer must match, and an
expiry claim is required.

**Why.** The expiry requirement was a real gap, found by testing rather than by
reading: a token signed with the correct key but simply omitting `exp` parsed
cleanly and returned no error, which would have made it valid forever. Our
issuer always sets one, but a verifier that depends on the issuer being the
only source of tokens is not doing its job.

Algorithm pinning is defence in depth rather than a hole being closed —
golang-jwt already refuses `alg=none`. But leaving it implicit means the token
gets to say how it should be verified, and relying on a library default is not
the same as stating the constraint.

---

## 9. Uniqueness is a partial index on `LOWER(email)`

**Decision.** `CREATE UNIQUE INDEX ... ON users (LOWER(email)) WHERE deleted_at IS NULL`.

**Why.** Three separate decisions in one line.

`LOWER(email)` because the domain normalises anyway, and this is the belt that
survives a future code path that forgets to. It also means `GetByEmail` has to
query `WHERE LOWER(email) = $1` to use the index — comparing the column
directly would be correct but would turn every login into a sequential scan.

`WHERE deleted_at IS NULL` because a deleted account should release its
address. A plain unique index locks that email away forever, which is a strange
thing to tell a returning customer. The old row keeps its own id, so historical
orders still point at the account that placed them.

And no `SELECT`-then-`INSERT` anywhere: a check-then-act is a race two
simultaneous registrations can both win. There is an integration test that
races twenty-five goroutines for the same address and asserts exactly one
succeeds.

**Cost.** The queries must remember to say `LOWER(email)`, which is not
obvious. It is commented at the call site.

---

## 10. Rate limiting only on `/auth`, keyed on `RemoteAddr`

**Decision.** A token bucket per client address on `/auth/login` and
`/auth/register`, ignoring `X-Forwarded-For`.

**Why.** Those two endpoints are the only ones reachable without a token, which
makes them the two a credential-stuffing or mass-signup script would aim at.
Everything else is already gated by needing a valid token.

`X-Forwarded-For` is deliberately ignored because it is caller-supplied.
Honouring it would let anyone bypass the limit by varying the header per
request — worse than having no limiter, because it looks like protection and is
not.

**Cost.** Two real ones, both named in the code. The buckets are in-process, so
N replicas allow N times the rate. And behind a proxy every request appears to
come from the proxy, so this must become "trust the header, but only from a
known proxy address" — which needs deployment configuration this service does
not have.

---

## 11. Registration does not return a token

**Decision.** `POST /auth/register` answers 201 with the account and no
credential. Signing in is a separate call.

**Why.** They are two different assertions: "this account exists" and "this
browser belongs to that person". Conflating them forecloses ever putting email
verification between the two, which is the phase-two feature most likely to be
wanted.

**Cost.** A client has to make two calls to get a signed-in user. Given the
alternative is a migration later, that is cheap.

---

## 12. HSTS is derived from `APP_ENV`, not given its own flag

**Decision.** `Strict-Transport-Security` is sent whenever `APP_ENV` is not
`development`.

**Why.** HSTS is close to irreversible. A browser that has seen it refuses
plain HTTP to that host for the whole max-age, cached locally, with no way to
reach back and undo it. Sending it from a development server on
`http://localhost` breaks every other project sharing that port, for two years.

Deriving it means the failure mode of forgetting to set it in production —
missing a header — is far milder than the failure mode of switching it on by
accident.

**Cost.** A deployment that terminates TLS elsewhere and genuinely wants HSTS
off in production cannot have that without a code change.

---

## 13. Chi over Gin or the standard library

**Decision.** `go-chi/chi/v5`, matching the product service.

**Why.** Chi handlers are `http.HandlerFunc`, so nothing in the handler package
depends on the router and the framework stays a routing detail. Gin's own
context type would appear in every signature.

The consistency across both services matters on its own: one set of middleware
conventions to learn rather than two.

**Cost.** A dependency where Go 1.22's `net/http` mux would nearly do.

---

## 14. Known problems not yet fixed

Recorded rather than quietly left.

**A password change does not sign other sessions out.** Nothing about a token
depends on the password, so tokens already issued stay valid until they expire.
The gap is the difference between "an attacker is locked out immediately" and
"an attacker is locked out within an hour". Closing it needs a token version on
the user, or a revocation list keyed on the `jti`. There is a test pinning the
current behaviour, so it fails the day it changes.

**No refresh tokens.** A session simply ends when the access token expires,
which is why the default is an hour rather than minutes. The right fix is a
refresh flow, not a longer-lived access token.

**No email verification or password reset.** Both are phase two. The shape of
registration deliberately leaves room for the first.

**No roles.** Every account is the same kind of account. `/users/{id}` is the
only endpoint that exposes another person, and it is limited to a display name
for exactly that reason.
