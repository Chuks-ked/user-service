package security_test

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"

	"github.com/Chuks-ked/user-service/internal/domain"
	"github.com/Chuks-ked/user-service/internal/security"
)

const testPassword = "correct horse battery staple 4"

// newTestHasher uses the minimum permitted cost. These tests care about
// behaviour, not about work factor, and the production cost would add several
// seconds to every run.
func newTestHasher(t *testing.T) *security.BcryptHasher {
	t.Helper()

	hasher, err := security.NewBcryptHasher(security.MinBcryptCost)
	require.NoError(t, err)

	return hasher
}

func TestHashAndVerifyRoundTrip(t *testing.T) {
	hasher := newTestHasher(t)

	digest, err := hasher.Hash(testPassword)
	require.NoError(t, err)

	assert.NoError(t, hasher.Verify(digest, testPassword))
}

func TestHashDoesNotContainThePassword(t *testing.T) {
	hasher := newTestHasher(t)

	digest, err := hasher.Hash(testPassword)
	require.NoError(t, err)

	// Obvious, and worth pinning: the whole point is that the digest is not
	// reversible and does not embed the input.
	assert.NotContains(t, digest, testPassword)
	assert.NotEqual(t, testPassword, digest)
	assert.True(t, strings.HasPrefix(digest, "$2"), "should be a bcrypt digest, got %q", digest)
}

func TestHashIsSaltedPerCall(t *testing.T) {
	hasher := newTestHasher(t)

	first, err := hasher.Hash(testPassword)
	require.NoError(t, err)

	second, err := hasher.Hash(testPassword)
	require.NoError(t, err)

	// Two hashes of the same password must differ. If they matched, the
	// digests would be a rainbow-table lookup, and every user who picked the
	// same password would be visibly identifiable from the table alone.
	assert.NotEqual(t, first, second)

	// Both must still verify — the salt travels inside the digest.
	assert.NoError(t, hasher.Verify(first, testPassword))
	assert.NoError(t, hasher.Verify(second, testPassword))
}

func TestVerifyRejectsWrongPasswords(t *testing.T) {
	hasher := newTestHasher(t)

	digest, err := hasher.Hash(testPassword)
	require.NoError(t, err)

	tests := []struct {
		name     string
		attempt  string
		password string
	}{
		{name: "completely different", attempt: "something else entirely"},
		{name: "one character off", attempt: "correct horse battery staple 5"},
		{name: "case changed", attempt: "Correct horse battery staple 4"},
		{name: "trailing space", attempt: "correct horse battery staple 4 "},
		{name: "empty", attempt: ""},
		{name: "prefix of the real password", attempt: "correct horse"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := hasher.Verify(digest, tt.attempt)

			require.Error(t, err)
			// The same error as an unknown account, on purpose.
			assert.ErrorIs(t, err, domain.ErrInvalidCredentials)
		})
	}
}

func TestVerifyTreatsAMalformedDigestAsInternal(t *testing.T) {
	hasher := newTestHasher(t)

	tests := []struct {
		name   string
		digest string
	}{
		{name: "empty", digest: ""},
		{name: "not a hash at all", digest: "definitely-not-a-bcrypt-digest"},
		{name: "truncated", digest: "$2a$12$abc"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := hasher.Verify(tt.digest, testPassword)

			require.Error(t, err)
			// Not ErrInvalidCredentials. A corrupt stored digest is our bug,
			// and reporting it as a failed login sends the user resetting a
			// password that was never wrong.
			assert.NotErrorIs(t, err, domain.ErrInvalidCredentials)
			assert.Equal(t, domain.KindInternal, domain.AsError(err).Kind)
		})
	}
}

func TestHashUsesTheExpectedCost(t *testing.T) {
	hasher := newTestHasher(t)

	digest, err := hasher.Hash(testPassword)
	require.NoError(t, err)

	// The cost is recorded in the digest, which is what allows it to be raised
	// later without invalidating anything already stored.
	cost, err := bcrypt.Cost([]byte(digest))
	require.NoError(t, err)
	assert.Equal(t, security.MinBcryptCost, cost)
}

func TestNewBcryptHasherRejectsWeakCosts(t *testing.T) {
	tests := []struct {
		name string
		cost int
	}{
		// bcrypt's own minimum. Under a millisecond to compute, which is no
		// protection at all against an offline attack.
		{name: "bcrypt minimum", cost: 4},
		{name: "one under our floor", cost: security.MinBcryptCost - 1},
		{name: "zero", cost: 0},
		{name: "negative", cost: -1},
		{name: "absurdly high", cost: 40},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := security.NewBcryptHasher(tt.cost)
			assert.Error(t, err, "cost %d should be refused", tt.cost)
		})
	}

	// The production default and our floor must both be acceptable.
	_, err := security.NewBcryptHasher(security.DefaultBcryptCost)
	assert.NoError(t, err)
}

func TestHashRejectsOverlongPasswords(t *testing.T) {
	hasher := newTestHasher(t)

	// bcrypt cannot read past 72 bytes. Older versions silently truncated,
	// which meant two different long passwords could open the same account;
	// current versions return an error, and the domain policy rejects these
	// before they ever get here.
	_, err := hasher.Hash(strings.Repeat("a", 73))
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "aaaa", "the password must not appear in the error")
}

func TestVerifyDummyDoesRealWork(t *testing.T) {
	hasher := newTestHasher(t)

	start := time.Now()
	hasher.VerifyDummy("whatever the caller typed")
	elapsed := time.Since(start)

	// The threshold is deliberately far below a real bcrypt comparison, which
	// is tens of milliseconds even at the minimum cost. It is here to catch
	// the failure that matters: VerifyDummy quietly becoming a no-op, which
	// would reopen the timing side channel without breaking any other test.
	assert.Greater(t, elapsed, time.Millisecond,
		"VerifyDummy must actually run a comparison, or login timing leaks which addresses exist")
}

func TestVerifyDummyCostsAboutTheSameAsARealMiss(t *testing.T) {
	hasher := newTestHasher(t)

	digest, err := hasher.Hash(testPassword)
	require.NoError(t, err)

	const attempt = "not the right password"

	start := time.Now()
	_ = hasher.Verify(digest, attempt)
	realMiss := time.Since(start)

	start = time.Now()
	hasher.VerifyDummy(attempt)
	dummyMiss := time.Since(start)

	// A generous bound: this is a shared, noisy machine and the point is not
	// to measure bcrypt precisely. It is to prove the two paths are the same
	// order of magnitude rather than differing by a factor of a thousand.
	ratio := float64(dummyMiss) / float64(realMiss)
	assert.Greater(t, ratio, 0.2, "dummy verification is suspiciously fast")
	assert.Less(t, ratio, 5.0, "dummy verification is suspiciously slow")
}
