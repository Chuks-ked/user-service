package security_test

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Chuks-ked/user-service/internal/config"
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
