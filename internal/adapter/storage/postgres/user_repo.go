// Package postgres implements the domain repository port on top of
// PostgreSQL. It is the only package in the service allowed to contain SQL.
package postgres

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Chuks-ked/user-service/internal/domain"
)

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
		return domain.User{}, fmt.Errorf("insert user: %w", err)
	}

	return user, nil
}
