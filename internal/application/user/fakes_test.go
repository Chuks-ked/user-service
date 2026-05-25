package user_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Chuks-ked/user-service/internal/domain"
	"github.com/Chuks-ked/user-service/internal/security"
)

// fakeUserRepo is a hand-written stub rather than a generated mock. Each
// behaviour is a function field, so a test overrides only the method it cares
// about and leaves the rest inert. calls counts every method entered, which is
// how the validation tests prove bad input was rejected before it ever reached
// storage.
type fakeUserRepo struct {
	createFn        func(context.Context, domain.NewUser) (domain.User, error)
	getByIDFn       func(context.Context, uuid.UUID) (domain.User, error)
	getByEmailFn    func(context.Context, domain.Email) (domain.User, error)
	updateProfileFn func(context.Context, uuid.UUID, domain.UpdateProfileInput) (domain.User, error)
	updateHashFn    func(context.Context, uuid.UUID, string) error
	softDeleteFn    func(context.Context, uuid.UUID) error
	existsFn        func(context.Context, domain.Email) (bool, error)

	calls int
}

var _ domain.UserRepository = (*fakeUserRepo)(nil)

func (f *fakeUserRepo) Create(ctx context.Context, in domain.NewUser) (domain.User, error) {
	f.calls++
	if f.createFn != nil {
		return f.createFn(ctx, in)
	}

	return domain.User{ID: uuid.New(), Email: in.Email, IsActive: true}, nil
}

func (f *fakeUserRepo) GetByID(ctx context.Context, id uuid.UUID) (domain.User, error) {
	f.calls++
	if f.getByIDFn != nil {
		return f.getByIDFn(ctx, id)
	}

	return domain.User{ID: id, IsActive: true}, nil
}

func (f *fakeUserRepo) GetByEmail(ctx context.Context, email domain.Email) (domain.User, error) {
	f.calls++
	if f.getByEmailFn != nil {
		return f.getByEmailFn(ctx, email)
	}

	return domain.User{}, domain.ErrUserNotFound
}

func (f *fakeUserRepo) UpdateProfile(ctx context.Context, id uuid.UUID, in domain.UpdateProfileInput) (domain.User, error) {
	f.calls++
	if f.updateProfileFn != nil {
		return f.updateProfileFn(ctx, id, in)
	}

	return domain.User{ID: id}, nil
}

func (f *fakeUserRepo) UpdatePasswordHash(ctx context.Context, id uuid.UUID, hash string) error {
	f.calls++
	if f.updateHashFn != nil {
		return f.updateHashFn(ctx, id, hash)
	}

	return nil
}

func (f *fakeUserRepo) SoftDelete(ctx context.Context, id uuid.UUID) error {
	f.calls++
	if f.softDeleteFn != nil {
		return f.softDeleteFn(ctx, id)
	}

	return nil
}

func (f *fakeUserRepo) ExistsByEmail(ctx context.Context, email domain.Email) (bool, error) {
	f.calls++
	if f.existsFn != nil {
		return f.existsFn(ctx, email)
	}

	return false, nil
}

// fakeHasher is a deterministic stand-in for bcrypt.
//
// Using the real hasher here would add a couple of hundred milliseconds to
// every case for no extra coverage — the bcrypt behaviour is already covered
// in the security package. What this fake adds is a count of VerifyDummy
// calls, which is the only practical way to assert that the login path burns
// equivalent work when no account exists.
type fakeHasher struct {
	mu sync.Mutex

	hashErr   error
	verifyErr error

	dummyCalls  int
	verifyCalls int

	// stale makes NeedsRehash report true, as a raised work factor would.
	stale bool
}

var _ security.Hasher = (*fakeHasher)(nil)

const fakeHashPrefix = "hashed:"

// fakeDigest is deterministic like bcrypt is not, but it shares the property
// that actually matters for these tests: the output does not contain the
// input. A fake that just prefixed the plaintext would make
// "the password is never stored" pass vacuously.
func fakeDigest(password string) string {
	sum := sha256.Sum256([]byte(password))

	return fakeHashPrefix + hex.EncodeToString(sum[:])
}

func (f *fakeHasher) Hash(password string) (string, error) {
	if f.hashErr != nil {
		return "", f.hashErr
	}

	return fakeDigest(password), nil
}

func (f *fakeHasher) Verify(hash, password string) error {
	f.mu.Lock()
	f.verifyCalls++
	f.mu.Unlock()

	if f.verifyErr != nil {
		return f.verifyErr
	}

	if hash != fakeDigest(password) {
		return domain.ErrInvalidCredentials
	}

	return nil
}

// needsRehash lets a test drive the upgrade-on-login path.
func (f *fakeHasher) NeedsRehash(string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.stale
}

func (f *fakeHasher) VerifyDummy(string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.dummyCalls++
}

func (f *fakeHasher) dummyCallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.dummyCalls
}

// fakeIssuer records what it was asked to sign.
type fakeIssuer struct {
	err error

	issuedFor   uuid.UUID
	issuedEmail string
	issueCalls  int
}

var _ security.TokenIssuer = (*fakeIssuer)(nil)

func (f *fakeIssuer) Issue(userID uuid.UUID, email string) (security.Token, error) {
	f.issueCalls++

	if f.err != nil {
		return security.Token{}, f.err
	}

	f.issuedFor = userID
	f.issuedEmail = email

	return security.Token{
		Value:     "test-token-" + userID.String(),
		TokenType: security.TokenTypeBearer,
		ExpiresIn: int(time.Hour.Seconds()),
	}, nil
}

// storedUser builds a user whose hash matches the fake hasher's scheme.
func storedUser(email, password string) domain.User {
	return domain.User{
		ID:           uuid.New(),
		Email:        domain.Email(email),
		PasswordHash: fakeDigest(password),
		FirstName:    "John",
		LastName:     "Doe",
		IsActive:     true,
	}
}

func ptr[T any](v T) *T { return &v }
