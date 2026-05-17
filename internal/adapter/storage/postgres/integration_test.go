//go:build integration

// These tests need a real PostgreSQL instance and are excluded from the normal
// build by the tag above. Run them with:
//
//	make db-up && make migrate-up && make test-integration
//
// The unit tests prove the repository is wired correctly. Only these prove the
// SQL is: the partial unique index, the case-insensitive collision, the
// deleted_at guards and the behaviour under concurrent inserts are all things
// a fake cannot model without reimplementing PostgreSQL.
package postgres_test

import (
	"context"
	"fmt"
	"os"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Chuks-ked/user-service/internal/adapter/storage/postgres"
	"github.com/Chuks-ked/user-service/internal/domain"
)

const testHash = "$2a$10$abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQ"

// newTestPool connects to the throwaway database named by TEST_DATABASE_URL
// and empties it, so each test starts from a known state.
func newTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()

	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}

	ctx := context.Background()

	pool, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	require.NoError(t, pool.Ping(ctx), "database unreachable; is it migrated?")

	_, err = pool.Exec(ctx, `TRUNCATE users RESTART IDENTITY CASCADE`)
	require.NoError(t, err)

	t.Cleanup(pool.Close)

	return pool
}

func newUser(email string) domain.NewUser {
	return domain.NewUser{
		Email:        domain.Email(email),
		PasswordHash: testHash,
		FirstName:    "John",
		LastName:     "Doe",
	}
}

func TestUserRepositoryRoundTrip(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	users := postgres.NewUserRepository(pool)

	phone := "+2348000000000"

	in := newUser("john@example.com")
	in.Phone = &phone

	created, err := users.Create(ctx, in)
	require.NoError(t, err)

	assert.NotEqual(t, uuid.Nil, created.ID)
	assert.True(t, created.IsActive)
	assert.False(t, created.CreatedAt.IsZero())
	assert.Nil(t, created.DeletedAt)
	require.NotNil(t, created.Phone)
	assert.Equal(t, phone, *created.Phone)

	byID, err := users.GetByID(ctx, created.ID)
	require.NoError(t, err)
	assert.Equal(t, created.ID, byID.ID)
	assert.Equal(t, testHash, byID.PasswordHash, "the digest must survive the round trip byte for byte")

	byEmail, err := users.GetByEmail(ctx, domain.Email("john@example.com"))
	require.NoError(t, err)
	assert.Equal(t, created.ID, byEmail.ID)
}

func TestEmailUniquenessIsCaseInsensitive(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	users := postgres.NewUserRepository(pool)

	_, err := users.Create(ctx, newUser("john@example.com"))
	require.NoError(t, err)

	// The unique index is on LOWER(email). The domain lowercases before it
	// gets here, but this proves the database would catch it regardless.
	_, err = users.Create(ctx, newUser("JOHN@EXAMPLE.COM"))

	require.Error(t, err)
	assert.ErrorIs(t, err, domain.ErrEmailAlreadyExists,
		"a unique violation must arrive as a domain error, not a raw driver error")
}

// TestConcurrentRegistrationsCannotBothWin is the reason there is no
// select-then-insert in the repository.
func TestConcurrentRegistrationsCannotBothWin(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	users := postgres.NewUserRepository(pool)

	const attempts = 25

	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		succeeded int
		conflicts int
		other     []error
	)

	// Twenty-five goroutines race to claim the same address. A check-then-act
	// in Go would let several of them see "not taken" before any of them
	// inserted, and several would succeed. The unique index cannot be raced:
	// exactly one wins and the rest come back as conflicts.
	for i := range attempts {
		wg.Add(1)

		go func() {
			defer wg.Done()

			_, err := users.Create(ctx, newUser("contested@example.com"))

			mu.Lock()
			defer mu.Unlock()

			switch {
			case err == nil:
				succeeded++
			case assert.ObjectsAreEqual(domain.ErrEmailAlreadyExists.Code, domain.AsError(err).Code):
				conflicts++
			default:
				other = append(other, fmt.Errorf("attempt %d: %w", i, err))
			}
		}()
	}

	wg.Wait()

	assert.Empty(t, other, "no attempt should fail for an unexpected reason")
	assert.Equal(t, 1, succeeded, "exactly one registration may win")
	assert.Equal(t, attempts-1, conflicts)

	var stored int
	require.NoError(t, pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM users WHERE LOWER(email) = 'contested@example.com'`).Scan(&stored))
	assert.Equal(t, 1, stored)
}

func TestSoftDeleteHidesRowsFromEveryReadPath(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	users := postgres.NewUserRepository(pool)

	created, err := users.Create(ctx, newUser("leaving@example.com"))
	require.NoError(t, err)

	require.NoError(t, users.SoftDelete(ctx, created.ID))

	_, err = users.GetByID(ctx, created.ID)
	assert.ErrorIs(t, err, domain.ErrUserNotFound)

	_, err = users.GetByEmail(ctx, domain.Email("leaving@example.com"))
	assert.ErrorIs(t, err, domain.ErrUserNotFound)

	exists, err := users.ExistsByEmail(ctx, domain.Email("leaving@example.com"))
	require.NoError(t, err)
	assert.False(t, exists)

	// A second delete finds nothing live, thanks to the deleted_at guard.
	assert.ErrorIs(t, users.SoftDelete(ctx, created.ID), domain.ErrUserNotFound)

	// The row is still there; it is only invisible.
	var count int
	require.NoError(t, pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM users WHERE id = $1`, created.ID).Scan(&count))
	assert.Equal(t, 1, count)
}

// TestDeletingAnAccountReleasesItsAddress exercises the partial index.
func TestDeletingAnAccountReleasesItsAddress(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	users := postgres.NewUserRepository(pool)

	first, err := users.Create(ctx, newUser("returning@example.com"))
	require.NoError(t, err)

	require.NoError(t, users.SoftDelete(ctx, first.ID))

	// WHERE deleted_at IS NULL on the unique index is what makes this work. A
	// plain unique index would lock the address away forever.
	second, err := users.Create(ctx, newUser("returning@example.com"))
	require.NoError(t, err, "a released address must be re-registrable")

	assert.NotEqual(t, first.ID, second.ID,
		"the returning user gets a fresh id, so old records still point at the old account")
}

func TestUpdateProfileIsPartial(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	users := postgres.NewUserRepository(pool)

	created, err := users.Create(ctx, newUser("john@example.com"))
	require.NoError(t, err)

	newFirst := "Johnny"

	updated, err := users.UpdateProfile(ctx, created.ID, domain.UpdateProfileInput{
		FirstName: &newFirst,
	})
	require.NoError(t, err)

	assert.Equal(t, "Johnny", updated.FirstName)
	// Untouched columns must survive a partial update.
	assert.Equal(t, "Doe", updated.LastName)
	assert.Equal(t, testHash, updated.PasswordHash)

	// The trigger keeps updated_at honest without the application setting it.
	assert.True(t, updated.UpdatedAt.After(created.UpdatedAt),
		"the updated_at trigger should have fired")
}

func TestUpdateProfileWithNothingSetIsANoOp(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	users := postgres.NewUserRepository(pool)

	created, err := users.Create(ctx, newUser("john@example.com"))
	require.NoError(t, err)

	// An empty update is not an error; it simply has nothing to write, and the
	// repository must not build a SET clause with no assignments.
	unchanged, err := users.UpdateProfile(ctx, created.ID, domain.UpdateProfileInput{})
	require.NoError(t, err)

	assert.Equal(t, created.FirstName, unchanged.FirstName)
	assert.Equal(t, created.UpdatedAt, unchanged.UpdatedAt)
}

func TestUpdatePasswordHash(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	users := postgres.NewUserRepository(pool)

	created, err := users.Create(ctx, newUser("john@example.com"))
	require.NoError(t, err)

	const replacement = "$2a$10$ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"

	require.NoError(t, users.UpdatePasswordHash(ctx, created.ID, replacement))

	found, err := users.GetByID(ctx, created.ID)
	require.NoError(t, err)
	assert.Equal(t, replacement, found.PasswordHash)
}

func TestWritesToAMissingUserReportNotFound(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	users := postgres.NewUserRepository(pool)

	unknown := uuid.New()

	_, err := users.GetByID(ctx, unknown)
	assert.ErrorIs(t, err, domain.ErrUserNotFound)

	assert.ErrorIs(t, users.UpdatePasswordHash(ctx, unknown, testHash), domain.ErrUserNotFound)
	assert.ErrorIs(t, users.SoftDelete(ctx, unknown), domain.ErrUserNotFound)

	_, err = users.UpdateProfile(ctx, unknown, domain.UpdateProfileInput{FirstName: &[]string{"X"}[0]})
	assert.ErrorIs(t, err, domain.ErrUserNotFound)
}

func TestEmailIsStoredExactlyAsGiven(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	users := postgres.NewUserRepository(pool)

	// The repository does not normalise — the domain does, before it gets
	// here. This pins that division: storage stores what it is handed.
	created, err := users.Create(ctx, newUser("john.doe@example.com"))
	require.NoError(t, err)

	var stored string
	require.NoError(t, pool.QueryRow(ctx,
		`SELECT email FROM users WHERE id = $1`, created.ID).Scan(&stored))

	assert.Equal(t, "john.doe@example.com", stored)
}
