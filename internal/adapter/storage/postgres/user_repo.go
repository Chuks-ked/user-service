// Package postgres implements the domain repository port on top of
// PostgreSQL. It is the only package in the service allowed to contain SQL.
package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Chuks-ked/user-service/internal/domain"
)

// codeUniqueViolation is the SQLSTATE PostgreSQL raises when a unique index
// rejects a row.
const codeUniqueViolation = "23505"

// Querier is the slice of pgx the repository actually uses. Depending on the
// interface rather than on *pgxpool.Pool means the same code runs against a
// pool or inside a transaction without any changes.
type Querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// scanner is satisfied by both pgx.Row and pgx.Rows.
type scanner interface {
	Scan(dest ...any) error
}

// isPGCode reports whether err is a PostgreSQL server error with the given
// SQLSTATE code.
func isPGCode(err error, code string) bool {
	var pgErr *pgconn.PgError

	return errors.As(err, &pgErr) && pgErr.Code == code
}

// Compile-time proof that this adapter still satisfies the port. If a method
// signature drifts, the build breaks here rather than at the call site in
// main, where the reason would be much less obvious.
var _ domain.UserRepository = (*UserRepository)(nil)

// UserRepository is the PostgreSQL implementation of domain.UserRepository.
type UserRepository struct {
	db Querier
}

// NewUserRepository returns a repository backed by db.
func NewUserRepository(db Querier) *UserRepository {
	return &UserRepository{db: db}
}

// Listed explicitly rather than with SELECT * so that adding a column to the
// table cannot silently break the scan order.
const userColumns = `id, email, password_hash, first_name, last_name, phone,
	is_active, created_at, updated_at, deleted_at`

func scanUser(s scanner) (domain.User, error) {
	var (
		user  domain.User
		email string
	)

	// Email is scanned as a plain string and converted, rather than scanned
	// straight into domain.Email. The driver has no idea what that type is,
	// and the conversion is the honest place to admit the value came from
	// outside the domain's guarantees.
	err := s.Scan(
		&user.ID,
		&email,
		&user.PasswordHash,
		&user.FirstName,
		&user.LastName,
		&user.Phone,
		&user.IsActive,
		&user.CreatedAt,
		&user.UpdatedAt,
		&user.DeletedAt,
	)
	if err != nil {
		return domain.User{}, err
	}

	user.Email = domain.Email(email)

	return user, nil
}

// Create inserts a user and returns the stored row.
func (r *UserRepository) Create(ctx context.Context, in domain.NewUser) (domain.User, error) {
	const query = `
		INSERT INTO users (email, password_hash, first_name, last_name, phone)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING ` + userColumns

	user, err := scanUser(r.db.QueryRow(ctx, query,
		string(in.Email), in.PasswordHash, in.FirstName, in.LastName, in.Phone,
	))
	if err != nil {
		// Rely on the unique index rather than checking for an existing row
		// first: a SELECT-then-INSERT is a race that two simultaneous
		// registrations can both win, and the index is not.
		if isPGCode(err, codeUniqueViolation) {
			return domain.User{}, domain.ErrEmailAlreadyExists.Wrap(err)
		}

		return domain.User{}, fmt.Errorf("insert user: %w", err)
	}

	return user, nil
}

// GetByID returns the live user with the given id. Soft-deleted rows are
// treated as absent.
func (r *UserRepository) GetByID(ctx context.Context, id uuid.UUID) (domain.User, error) {
	const query = `
		SELECT ` + userColumns + `
		FROM users
		WHERE id = $1 AND deleted_at IS NULL`

	user, err := scanUser(r.db.QueryRow(ctx, query, id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.User{}, domain.ErrUserNotFound.Wrap(err)
		}

		return domain.User{}, fmt.Errorf("select user by id: %w", err)
	}

	return user, nil
}

// GetByEmail returns the live user with the given address.
//
// The predicate is LOWER(email) rather than email so that it matches the
// functional unique index. Comparing the column directly would be correct —
// stored addresses are already lowercase — but PostgreSQL could not use the
// index for it, turning every login into a sequential scan.
func (r *UserRepository) GetByEmail(ctx context.Context, email domain.Email) (domain.User, error) {
	const query = `
		SELECT ` + userColumns + `
		FROM users
		WHERE LOWER(email) = $1 AND deleted_at IS NULL`

	user, err := scanUser(r.db.QueryRow(ctx, query, string(email)))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// Not-found rather than invalid-credentials: this is a repository
			// and it should describe what it found. Deciding that a missing
			// account and a wrong password look identical to the outside is
			// the application layer's job, and it is easier to get right when
			// it happens in exactly one place.
			return domain.User{}, domain.ErrUserNotFound.Wrap(err)
		}

		return domain.User{}, fmt.Errorf("select user by email: %w", err)
	}

	return user, nil
}

// ExistsByEmail reports whether a live account holds the address.
func (r *UserRepository) ExistsByEmail(ctx context.Context, email domain.Email) (bool, error) {
	const query = `
		SELECT EXISTS (
			SELECT 1 FROM users WHERE LOWER(email) = $1 AND deleted_at IS NULL
		)`

	var exists bool
	if err := r.db.QueryRow(ctx, query, string(email)).Scan(&exists); err != nil {
		return false, fmt.Errorf("check user exists: %w", err)
	}

	return exists, nil
}

// UpdateProfile applies a partial update to a live user.
//
// The SET clause is assembled at runtime so that a field the caller never
// mentioned is not overwritten. Only column names — literals from this file —
// are interpolated; every value still travels as a bound parameter.
func (r *UserRepository) UpdateProfile(ctx context.Context, id uuid.UUID, in domain.UpdateProfileInput) (domain.User, error) {
	set := make([]string, 0, 3)
	args := make([]any, 0, 4)
	args = append(args, id)

	assign := func(column string, value any) {
		args = append(args, value)
		set = append(set, fmt.Sprintf("%s = $%d", column, len(args)))
	}

	if in.FirstName != nil {
		assign("first_name", *in.FirstName)
	}

	if in.LastName != nil {
		assign("last_name", *in.LastName)
	}

	if in.Phone != nil {
		assign("phone", *in.Phone)
	}

	// An empty update is not an error; it simply has nothing to write.
	if len(set) == 0 {
		return r.GetByID(ctx, id)
	}

	query := `UPDATE users SET ` + strings.Join(set, ", ") + `
		WHERE id = $1 AND deleted_at IS NULL
		RETURNING ` + userColumns

	user, err := scanUser(r.db.QueryRow(ctx, query, args...))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.User{}, domain.ErrUserNotFound.Wrap(err)
		}

		return domain.User{}, fmt.Errorf("update profile: %w", err)
	}

	return user, nil
}

// UpdatePasswordHash writes a new digest for a live user.
//
// It returns nothing but an error. The caller has no business doing anything
// with the account afterwards, and handing back a freshly-read user would be
// an invitation to serialise the hash by accident.
func (r *UserRepository) UpdatePasswordHash(ctx context.Context, id uuid.UUID, hash string) error {
	const query = `
		UPDATE users
		SET password_hash = $2
		WHERE id = $1 AND deleted_at IS NULL`

	tag, err := r.db.Exec(ctx, query, id, hash)
	if err != nil {
		return fmt.Errorf("update password hash: %w", err)
	}

	if tag.RowsAffected() == 0 {
		return domain.ErrUserNotFound
	}

	return nil
}

// SoftDelete stamps deleted_at on a live user.
//
// The deleted_at IS NULL guard makes this report not-found on a second call
// rather than silently refreshing the timestamp — and, because the unique
// email index only covers live rows, releases the address for re-use.
func (r *UserRepository) SoftDelete(ctx context.Context, id uuid.UUID) error {
	const query = `
		UPDATE users
		SET deleted_at = NOW()
		WHERE id = $1 AND deleted_at IS NULL`

	tag, err := r.db.Exec(ctx, query, id)
	if err != nil {
		return fmt.Errorf("soft delete user: %w", err)
	}

	if tag.RowsAffected() == 0 {
		return domain.ErrUserNotFound
	}

	return nil
}
