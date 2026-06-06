package router_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/Chuks-ked/user-service/internal/adapter/http/handler"
	"github.com/Chuks-ked/user-service/internal/adapter/http/router"
	"github.com/Chuks-ked/user-service/internal/application/user"
	"github.com/Chuks-ked/user-service/internal/config"
	"github.com/Chuks-ked/user-service/internal/domain"
	"github.com/Chuks-ked/user-service/internal/security"
)

// These tests run the whole service minus its database: real router, real
// middleware, real handlers, real services, real bcrypt and real JWT signing,
// against an in-memory repository.
//
// The crypto is deliberately not faked. Half of what is worth testing here —
// that a token from one account cannot read another, that a tampered token is
// refused, that a password change invalidates the old password — only means
// something if the real implementations are in the loop.

// inMemUserRepo is an in-memory implementation of the port, including the
// behaviour that comes from the schema: soft deletes are invisible, and the
// unique email constraint covers live rows only.
type inMemUserRepo struct {
	mu    sync.Mutex
	items map[uuid.UUID]domain.User
	clock time.Time

	failWith error
}

var _ domain.UserRepository = (*inMemUserRepo)(nil)

func newInMemUserRepo() *inMemUserRepo {
	return &inMemUserRepo{
		items: make(map[uuid.UUID]domain.User),
		clock: time.Date(2026, time.May, 12, 12, 0, 0, 0, time.UTC),
	}
}

// tick returns a monotonically increasing timestamp so ordering is
// deterministic rather than dependent on how fast the test runs.
func (r *inMemUserRepo) tick() time.Time {
	r.clock = r.clock.Add(time.Second)

	return r.clock
}

func (r *inMemUserRepo) Create(_ context.Context, in domain.NewUser) (domain.User, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.failWith != nil {
		return domain.User{}, r.failWith
	}

	// The partial unique index: a live account holds its address, a deleted
	// one releases it.
	for _, existing := range r.items {
		if existing.IsDeleted() {
			continue
		}

		if strings.EqualFold(existing.Email.String(), in.Email.String()) {
			return domain.User{}, domain.ErrEmailAlreadyExists
		}
	}

	now := r.tick()
	created := domain.User{
		ID:           uuid.New(),
		Email:        in.Email,
		PasswordHash: in.PasswordHash,
		FirstName:    in.FirstName,
		LastName:     in.LastName,
		Phone:        in.Phone,
		IsActive:     true,
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	r.items[created.ID] = created

	return created, nil
}

// get assumes the lock is held. Soft-deleted rows are invisible, matching the
// deleted_at IS NULL guard in every real query.
func (r *inMemUserRepo) get(id uuid.UUID) (domain.User, error) {
	found, ok := r.items[id]
	if !ok || found.IsDeleted() {
		return domain.User{}, domain.ErrUserNotFound
	}

	return found, nil
}

func (r *inMemUserRepo) GetByID(_ context.Context, id uuid.UUID) (domain.User, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	return r.get(id)
}

func (r *inMemUserRepo) GetByEmail(_ context.Context, email domain.Email) (domain.User, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	for _, found := range r.items {
		if found.IsDeleted() {
			continue
		}

		if strings.EqualFold(found.Email.String(), email.String()) {
			return found, nil
		}
	}

	return domain.User{}, domain.ErrUserNotFound
}

func (r *inMemUserRepo) UpdateProfile(_ context.Context, id uuid.UUID, in domain.UpdateProfileInput) (domain.User, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	found, err := r.get(id)
	if err != nil {
		return domain.User{}, err
	}

	if in.FirstName != nil {
		found.FirstName = *in.FirstName
	}

	if in.LastName != nil {
		found.LastName = *in.LastName
	}

	if in.Phone != nil {
		found.Phone = in.Phone
	}

	found.UpdatedAt = r.tick()
	r.items[id] = found

	return found, nil
}

func (r *inMemUserRepo) UpdatePasswordHash(_ context.Context, id uuid.UUID, hash string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	found, err := r.get(id)
	if err != nil {
		return err
	}

	found.PasswordHash = hash
	found.UpdatedAt = r.tick()
	r.items[id] = found

	return nil
}

func (r *inMemUserRepo) SoftDelete(_ context.Context, id uuid.UUID) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	found, err := r.get(id)
	if err != nil {
		return err
	}

	now := r.tick()
	found.DeletedAt = &now
	r.items[id] = found

	return nil
}

func (r *inMemUserRepo) ExistsByEmail(ctx context.Context, email domain.Email) (bool, error) {
	_, err := r.GetByEmail(ctx, email)

	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, domain.ErrUserNotFound):
		return false, nil
	default:
		// Anything other than not-found is a real failure and must not be
		// reported as "no such account" — that would turn an outage into a
		// duplicate registration.
		return false, err
	}
}

// stubPinger stands in for the connection pool behind the readiness probe.
type stubPinger struct{ err error }

func (s stubPinger) Ping(context.Context) error { return s.err }

// testEnv is the assembled service under test.
type testEnv struct {
	handler http.Handler
	repo    *inMemUserRepo
	tokens  *security.JWTManager
}

const testJWTSecret = "an-http-test-signing-secret-long-enough"

func testConfig() config.JWT {
	return config.JWT{
		Secret:        testJWTSecret,
		ExpiryMinutes: 60,
		Issuer:        "user-service-test",
	}
}

// The hasher is built once for the whole package rather than per test.
//
// NewBcryptHasher computes a dummy digest at construction, so a fresh one per
// test env was paying a full bcrypt on top of whatever the test actually did —
// and under -race bcrypt is roughly eight times slower again. It is safe to
// share: BcryptHasher holds only a cost and a precomputed digest, and is
// documented as safe for concurrent use.
var (
	sharedHasherOnce sync.Once
	sharedHasher     *security.BcryptHasher
	sharedHasherErr  error
)

func testHasher(t *testing.T) *security.BcryptHasher {
	t.Helper()

	sharedHasherOnce.Do(func() {
		// The minimum permitted cost. These tests exercise behaviour, not work
		// factor, and the production cost would add minutes to the run.
		sharedHasher, sharedHasherErr = security.NewBcryptHasher(security.MinBcryptCost)
	})

	require.NoError(t, sharedHasherErr)

	return sharedHasher
}

func newTestEnv(t *testing.T, opts ...func(*router.Dependencies)) *testEnv {
	t.Helper()

	repo := newInMemUserRepo()
	hasher := testHasher(t)

	tokens, err := security.NewJWTManager(testConfig())
	require.NoError(t, err)

	service := user.NewService(repo, hasher, tokens)

	deps := router.Dependencies{
		// Logs are discarded rather than silenced with a nil logger, so the
		// logging middleware is still exercised on every request.
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth:     handler.NewAuthHandler(service),
		Users:    handler.NewUserHandler(service),
		Health:   handler.NewHealthHandler(stubPinger{}),
		Verifier: tokens,

		// Effectively unlimited unless a test asks otherwise; the rate limiter
		// has its own tests and should not make every other one flaky.
		AuthRateLimitPerMinute: 100000,
		AuthRateLimitBurst:     100000,
	}

	for _, opt := range opts {
		opt(&deps)
	}

	return &testEnv{handler: router.New(deps), repo: repo, tokens: tokens}
}

// do issues a request against the router and returns the recorded response.
func (e *testEnv) do(t *testing.T, method, target string, body any, token string) *httptest.ResponseRecorder {
	t.Helper()

	var reader io.Reader

	if body != nil {
		switch typed := body.(type) {
		case string:
			// Raw strings let a test send deliberately malformed JSON.
			reader = bytes.NewBufferString(typed)
		default:
			encoded, err := json.Marshal(typed)
			require.NoError(t, err)
			reader = bytes.NewReader(encoded)
		}
	}

	req := httptest.NewRequestWithContext(t.Context(), method, target, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)

	return rec
}

func decode(t *testing.T, rec *httptest.ResponseRecorder, dst any) {
	t.Helper()
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), dst),
		"response was not valid JSON: %s", rec.Body.String())
}

// errorCode pulls the machine-readable code out of the error envelope.
func errorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()

	var envelope struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}

	decode(t, rec, &envelope)

	return envelope.Error.Code
}

const (
	testPassword = "correct horse battery staple 4"
	testEmail    = "john@example.com"
)

func registrationBody(email string) map[string]any {
	return map[string]any{
		"email":      email,
		"password":   testPassword,
		"first_name": "John",
		"last_name":  "Doe",
	}
}

// registerAndLogin creates an account and returns its id and a live token.
func (e *testEnv) registerAndLogin(t *testing.T, email string) (string, string) {
	t.Helper()

	rec := e.do(t, http.MethodPost, "/api/v1/auth/register", registrationBody(email), "")
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

	var created struct {
		ID string `json:"id"`
	}

	decode(t, rec, &created)

	rec = e.do(t, http.MethodPost, "/api/v1/auth/login", map[string]any{
		"email": email, "password": testPassword,
	}, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var session struct {
		AccessToken string `json:"access_token"`
	}

	decode(t, rec, &session)
	require.NotEmpty(t, session.AccessToken)

	return created.ID, session.AccessToken
}
