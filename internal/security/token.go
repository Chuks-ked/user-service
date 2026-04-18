package security

import (
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/Chuks-ked/user-service/internal/config"
)

// TokenTypeBearer is the scheme clients put in the Authorization header.
const TokenTypeBearer = "Bearer"

// Claims is what a verified token tells us about its bearer.
//
// It carries an id and an email and nothing else. Every claim is a copy of
// state frozen at issue time, and a token outlives the request that made it —
// so putting a role or a permission set in here means an admin demoted at
// 10:00 is still an admin until their token expires. Anything that can change
// is read from the database at the point it is needed.
type Claims struct {
	UserID uuid.UUID
	Email  string
}

// Token is a freshly issued access token and the metadata a client needs to
// use it.
type Token struct {
	Value     string
	TokenType string
	ExpiresIn int // seconds, matching the OAuth 2.0 convention
}

// TokenIssuer mints access tokens.
type TokenIssuer interface {
	Issue(userID uuid.UUID, email string) (Token, error)
}

// accessClaims is the on-the-wire claim set.
//
// Email is a private claim; everything else is registered. Standard claims are
// used wherever one exists rather than inventing "user_id" and "expiry",
// because every JWT library already knows how to validate the registered ones.
type accessClaims struct {
	Email string `json:"email"`

	jwt.RegisteredClaims
}

// JWTManager issues and verifies HS256 access tokens.
type JWTManager struct {
	secret []byte
	expiry time.Duration
	issuer string

	// now is injectable so tests can move time forward without sleeping.
	now func() time.Time
}

var _ TokenIssuer = (*JWTManager)(nil)

// Option customises a JWTManager.
type Option func(*JWTManager)

// WithClock replaces the manager's source of time. Tests use it to issue a
// token in the past and watch it expire, which is otherwise a test that has to
// sleep for an hour.
func WithClock(now func() time.Time) Option {
	return func(m *JWTManager) { m.now = now }
}

// NewJWTManager builds a manager from the signing configuration.
func NewJWTManager(cfg config.JWT, opts ...Option) (*JWTManager, error) {
	// Revalidate rather than assume. This constructor is reachable from tests
	// and from any future caller that did not come through config.Load.
	if err := cfg.Validate(true); err != nil {
		return nil, err
	}

	manager := &JWTManager{
		secret: []byte(cfg.Secret),
		expiry: cfg.Expiry(),
		issuer: cfg.Issuer,
		now:    time.Now,
	}

	for _, opt := range opts {
		opt(manager)
	}

	return manager, nil
}

// Issue mints a signed access token for a user.
func (m *JWTManager) Issue(userID uuid.UUID, email string) (Token, error) {
	issuedAt := m.now()
	expiresAt := issuedAt.Add(m.expiry)

	claims := accessClaims{
		Email: email,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   userID.String(),
			Issuer:    m.issuer,
			IssuedAt:  jwt.NewNumericDate(issuedAt),
			NotBefore: jwt.NewNumericDate(issuedAt),
			ExpiresAt: jwt.NewNumericDate(expiresAt),

			// A unique id per token. Nothing uses it yet, but it is what a
			// revocation list would key on, and adding a claim later means
			// reissuing every token in circulation.
			ID: uuid.NewString(),
		},
	}

	signed, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(m.secret)
	if err != nil {
		return Token{}, fmt.Errorf("sign access token: %w", err)
	}

	return Token{
		Value:     signed,
		TokenType: TokenTypeBearer,
		ExpiresIn: int(m.expiry.Seconds()),
	}, nil
}
