package security_test

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Chuks-ked/user-service/internal/config"
	"github.com/Chuks-ked/user-service/internal/domain"
	"github.com/Chuks-ked/user-service/internal/security"
)

const testSecret = "a-test-signing-secret-of-sufficient-length"

func testJWTConfig() config.JWT {
	return config.JWT{
		Secret:        testSecret,
		ExpiryMinutes: 60,
		Issuer:        "user-service-test",
	}
}

func newManager(t *testing.T, opts ...security.Option) *security.JWTManager {
	t.Helper()

	manager, err := security.NewJWTManager(testJWTConfig(), opts...)
	require.NoError(t, err)

	return manager
}

// atFixedTime pins the clock so expiry can be reasoned about exactly.
func atFixedTime(at time.Time) security.Option {
	return security.WithClock(func() time.Time { return at })
}

func TestIssueAndVerifyRoundTrip(t *testing.T) {
	manager := newManager(t)

	userID := uuid.New()

	token, err := manager.Issue(userID, "john@example.com")
	require.NoError(t, err)

	assert.Equal(t, "Bearer", token.TokenType)
	assert.Equal(t, 3600, token.ExpiresIn)
	assert.NotEmpty(t, token.Value)

	claims, err := manager.Verify(token.Value)
	require.NoError(t, err)

	assert.Equal(t, userID, claims.UserID)
	assert.Equal(t, "john@example.com", claims.Email)
}

func TestIssuedTokensAreUnique(t *testing.T) {
	manager := newManager(t)
	userID := uuid.New()

	first, err := manager.Issue(userID, "john@example.com")
	require.NoError(t, err)

	second, err := manager.Issue(userID, "john@example.com")
	require.NoError(t, err)

	// The jti differs per token, so two tokens for the same user at the same
	// second are still distinguishable. A revocation list would be useless
	// otherwise.
	assert.NotEqual(t, first.Value, second.Value)
}

func TestTokenCarriesNoSensitiveData(t *testing.T) {
	manager := newManager(t)

	token, err := manager.Issue(uuid.New(), "john@example.com")
	require.NoError(t, err)

	// A JWT payload is base64, not encryption. Anybody holding the token can
	// read every claim in it, so this asserts the obvious-but-critical
	// property that nothing secret was put in there.
	parsed, _, err := jwt.NewParser().ParseUnverified(token.Value, jwt.MapClaims{})
	require.NoError(t, err)

	claims, ok := parsed.Claims.(jwt.MapClaims)
	require.True(t, ok)

	for _, forbidden := range []string{"password", "password_hash", "hash", "secret"} {
		_, present := claims[forbidden]
		assert.False(t, present, "claim %q must never be in a token", forbidden)
	}
}

func TestVerifyRejectsExpiredTokens(t *testing.T) {
	issuedAt := time.Date(2026, time.April, 18, 12, 0, 0, 0, time.UTC)

	// Issue at noon...
	issuer := newManager(t, atFixedTime(issuedAt))

	token, err := issuer.Issue(uuid.New(), "john@example.com")
	require.NoError(t, err)

	// ...and verify two hours later, against a one hour expiry.
	verifier := newManager(t, atFixedTime(issuedAt.Add(2*time.Hour)))

	_, err = verifier.Verify(token.Value)

	require.Error(t, err)
	assert.ErrorIs(t, err, domain.ErrInvalidToken)
}

func TestVerifyAcceptsATokenInsideItsWindow(t *testing.T) {
	issuedAt := time.Date(2026, time.April, 18, 12, 0, 0, 0, time.UTC)

	issuer := newManager(t, atFixedTime(issuedAt))

	token, err := issuer.Issue(uuid.New(), "john@example.com")
	require.NoError(t, err)

	// 59 minutes in, still valid. Pins the boundary from the other side so an
	// off-by-one in the expiry cannot pass unnoticed.
	verifier := newManager(t, atFixedTime(issuedAt.Add(59*time.Minute)))

	_, err = verifier.Verify(token.Value)
	assert.NoError(t, err)
}

func TestVerifyRejectsTamperedTokens(t *testing.T) {
	manager := newManager(t)

	token, err := manager.Issue(uuid.New(), "john@example.com")
	require.NoError(t, err)

	tests := []struct {
		name  string
		token string
	}{
		{name: "empty", token: ""},
		{name: "not a jwt", token: "just-some-string"},
		{name: "two segments", token: "header.payload"},
		{name: "signature stripped", token: token.Value[:len(token.Value)-10]},
		{name: "signature replaced", token: token.Value[:len(token.Value)-4] + "AAAA"},
		// Flipping a byte in the payload invalidates the signature over it.
		{name: "payload altered", token: "x" + token.Value[1:]},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := manager.Verify(tt.token)

			require.Error(t, err)
			assert.ErrorIs(t, err, domain.ErrInvalidToken)
		})
	}
}

func TestVerifyRejectsTokensSignedWithAnotherKey(t *testing.T) {
	foreign := config.JWT{
		Secret:        "a-completely-different-signing-secret-value",
		ExpiryMinutes: 60,
		Issuer:        "user-service-test",
	}

	attacker, err := security.NewJWTManager(foreign)
	require.NoError(t, err)

	forged, err := attacker.Issue(uuid.New(), "attacker@example.com")
	require.NoError(t, err)

	// Same issuer, same shape, same algorithm — only the key differs. This is
	// the case that matters most: if it passed, anybody could mint a token for
	// any account.
	_, err = newManager(t).Verify(forged.Value)

	require.Error(t, err)
	assert.ErrorIs(t, err, domain.ErrInvalidToken)
}

func TestVerifyRejectsTokensFromAnotherIssuer(t *testing.T) {
	other := testJWTConfig()
	other.Issuer = "some-other-service"

	otherService, err := security.NewJWTManager(other)
	require.NoError(t, err)

	// Signed with the same secret but claiming a different issuer. In a system
	// where several services share a key, this is what stops one service's
	// token being replayed against another.
	token, err := otherService.Issue(uuid.New(), "john@example.com")
	require.NoError(t, err)

	_, err = newManager(t).Verify(token.Value)

	require.Error(t, err)
	assert.ErrorIs(t, err, domain.ErrInvalidToken)
}

func TestVerifyRejectsANonUUIDSubject(t *testing.T) {
	// Hand-rolled with the real key, so the signature is valid and only the
	// subject is wrong. A signed-but-malformed subject must not reach storage.
	claims := jwt.RegisteredClaims{
		Subject:   "not-a-uuid",
		Issuer:    "user-service-test",
		IssuedAt:  jwt.NewNumericDate(time.Now()),
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	}

	signed, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(testSecret))
	require.NoError(t, err)

	_, err = newManager(t).Verify(signed)

	require.Error(t, err)
	assert.ErrorIs(t, err, domain.ErrInvalidToken)
}

func TestVerifyRejectsATokenWithNoExpiry(t *testing.T) {
	// Signed with the real key and a valid issuer — only exp is missing.
	// Before WithExpirationRequired this parsed cleanly and returned no error,
	// which meant a token like this would have worked forever.
	claims := jwt.RegisteredClaims{
		Subject:  uuid.NewString(),
		Issuer:   "user-service-test",
		IssuedAt: jwt.NewNumericDate(time.Now()),
	}

	signed, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(testSecret))
	require.NoError(t, err)

	_, err = newManager(t).Verify(signed)

	require.Error(t, err)
	assert.ErrorIs(t, err, domain.ErrInvalidToken)
}

func TestVerifyRejectsUnsignedTokens(t *testing.T) {
	claims := jwt.RegisteredClaims{
		Subject:   uuid.NewString(),
		Issuer:    "user-service-test",
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	}

	// alg=none is the classic forgery: strip the signature and tell the
	// verifier none was needed.
	signed, err := jwt.NewWithClaims(jwt.SigningMethodNone, claims).
		SignedString(jwt.UnsafeAllowNoneSignatureType)
	require.NoError(t, err)

	_, err = newManager(t).Verify(signed)

	require.Error(t, err)
	assert.ErrorIs(t, err, domain.ErrInvalidToken)
}
