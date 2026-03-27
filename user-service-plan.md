# User Service – Detailed Implementation Plan
**E-commerce Microservices (Go)**

This document contains a complete, ready-to-implement plan for the **User Service**.  
It follows the same style and architecture as the Product Service so both services stay consistent.

---

## 1. Overview

The User Service is responsible for:
- User registration and authentication
- Profile management
- Issuing and validating JWT tokens

This is a foundational service. Most other services (especially Order Service) will depend on it.

**Goals:**
- Independent deployable microservice
- Own database (Database-per-service pattern)
- Clean Architecture / Hexagonal style
- Secure password handling + JWT authentication
- Consistent with the Product Service structure

---

## 2. MVP Features

### Phase 1 (Must Have)
- User registration (email + password)
- User login (returns JWT access token)
- Get current user profile (`/me`)
- Update profile (name, phone, etc.)
- Change password
- Input validation
- Proper error handling
- Password hashing with bcrypt

### Phase 2 (Nice to Have)
- Refresh tokens
- Email verification
- Password reset flow
- Soft delete / deactivate account
- Role-based access (customer, admin)

---

## 3. API Design (REST)

**Base Path:** `/api/v1`

| Method | Endpoint                        | Description                        | Auth Required |
|--------|---------------------------------|------------------------------------|---------------|
| POST   | `/auth/register`                | Register a new user                | No            |
| POST   | `/auth/login`                   | Login and receive JWT              | No            |
| GET    | `/users/me`                     | Get current user profile           | Yes           |
| PUT    | `/users/me`                     | Update current user profile        | Yes           |
| PATCH  | `/users/me/password`            | Change password                    | Yes           |
| GET    | `/users/{id}`                   | Get user by ID (public info only)  | Optional      |

### Request / Response Examples

**Register**
```json
POST /api/v1/auth/register
{
  "email": "john@example.com",
  "password": "secret123",
  "first_name": "John",
  "last_name": "Doe"
}
```

**Login**
```json
POST /api/v1/auth/login
{
  "email": "john@example.com",
  "password": "secret123"
}

Response:
{
  "access_token": "eyJhbGciOiJIUzI1NiIs...",
  "token_type": "Bearer",
  "expires_in": 3600
}
```

---

## 4. Database Schema (PostgreSQL)

```sql
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email           VARCHAR(255) NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    first_name      VARCHAR(100) NOT NULL,
    last_name       VARCHAR(100) NOT NULL,
    phone           VARCHAR(30),
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at      TIMESTAMPTZ
);

CREATE INDEX idx_users_email ON users(email);
CREATE INDEX idx_users_deleted_at ON users(deleted_at);
```

---

## 5. Recommended Tech Stack

**We continue using the same stack as the Product Service for consistency.**

| Purpose              | Library / Tool                       | Notes                              |
|----------------------|--------------------------------------|------------------------------------|
| HTTP Router          | `go-chi/chi/v5`                       | **Required** – do not use Gin      |
| Database Driver      | `jackc/pgx/v5`                        | -                                  |
| SQL Code Generation  | `sqlc`                                | Recommended                        |
| Validation           | `go-playground/validator/v10`         | -                                  |
| Password Hashing     | `golang.org/x/crypto/bcrypt`          | Standard                           |
| JWT                  | `github.com/golang-jwt/jwt/v5`        | -                                  |
| Config               | `caarlos0/env/v11`                    | Prefer this                        |
| UUID                 | `google/uuid`                         | -                                  |
| Logging              | `log/slog`                            | -                                  |
| Migrations           | `golang-migrate/migrate`              | -                                  |

---

## 6. Project Structure

```text
user-service/
├── cmd/
│   └── api/
│       └── main.go
├── internal/
│   ├── config/
│   │   └── config.go
│   ├── domain/
│   │   ├── user.go
│   │   └── errors.go
│   ├── application/
│   │   └── user/
│   │       └── service.go
│   ├── adapter/
│   │   ├── http/
│   │   │   ├── handler/
│   │   │   │   ├── auth.go
│   │   │   │   ├── user.go
│   │   │   │   └── response.go
│   │   │   ├── middleware/
│   │   │   │   ├── auth.go          # JWT middleware
│   │   │   │   └── logging.go
│   │   │   └── router.go
│   │   └── storage/
│   │       └── postgres/
│   │           ├── user_repo.go
│   │           └── db.go
│   └── platform/
│       └── database.go
├── migrations/
│   ├── 000001_init.up.sql
│   └── 000001_init.down.sql
├── go.mod
├── go.sum
├── Dockerfile
├── docker-compose.yml
├── Makefile
└── README.md
```

---

## 7. Domain Layer

### `internal/domain/user.go`

```go
package domain

import "time"

type User struct {
	ID           string
	Email        string
	PasswordHash string
	FirstName    string
	LastName     string
	Phone        *string
	IsActive     bool
	CreatedAt    time.Time
	UpdatedAt    time.Time
	DeletedAt    *time.Time
}

type RegisterInput struct {
	Email     string
	Password  string
	FirstName string
	LastName  string
	Phone     *string
}

type LoginInput struct {
	Email    string
	Password string
}

type UpdateProfileInput struct {
	FirstName *string
	LastName  *string
	Phone     *string
}

type ChangePasswordInput struct {
	CurrentPassword string
	NewPassword     string
}
```

---

## 8. Implementation Order (Step-by-step)

1. Initialize project and folder structure
2. Config management (include `JWT_SECRET`)
3. Database connection + migrations
4. Domain entities + repository interface
5. Postgres repository implementation
6. Application layer (Register, Login, Profile logic)
7. Password hashing helpers (bcrypt)
8. JWT generation & validation helpers
9. HTTP handlers
10. Auth middleware (protect `/users/me` routes)
11. Router setup
12. Main entrypoint
13. Docker + docker-compose
14. Unit tests + integration tests

---

## 9. Key Design Rules

- Never store plain text passwords
- Use bcrypt with a proper cost factor (default 10–12)
- JWT should contain at least: `sub` (user ID), `email`, `exp`
- Keep JWT secret in environment variables (never hardcode)
- Handlers must stay thin
- All business logic stays in the application layer
- Use soft delete (`deleted_at`)
- Return consistent error format:

```json
{
  "error": {
    "code": "INVALID_CREDENTIALS",
    "message": "Email or password is incorrect"
  }
}
```

- Common error codes:
  - `EMAIL_ALREADY_EXISTS`
  - `INVALID_CREDENTIALS`
  - `USER_NOT_FOUND`
  - `INVALID_TOKEN`
  - `VALIDATION_ERROR`

---

## 10. Suggested Environment Variables

```env
APP_ENV=development
HTTP_PORT=8081
DB_HOST=localhost
DB_PORT=5432
DB_USER=user_service
DB_PASSWORD=secret
DB_NAME=user_service
DB_SSLMODE=disable
JWT_SECRET=super-secret-key-change-me-in-production
JWT_EXPIRY_MINUTES=60
LOG_LEVEL=debug
```

> **Note:** Run this service on a different port (e.g. 8081) so it can run side-by-side with the Product Service (8080).

---

## 11. Security Checklist

- [ ] Passwords hashed with bcrypt
- [ ] JWT secret is strong and stored in env
- [ ] Tokens have reasonable expiry
- [ ] Email is normalized (lowercase + trim)
- [ ] Rate limiting on `/auth/login` and `/auth/register` (can be added later)
- [ ] HTTPS in production

---

## 12. Notes for AI Coding Assistants

When generating code:
- **Use `go-chi/chi/v5` as the HTTP router. Do not use Gin.**
- Follow the folder structure strictly
- Use `context.Context` in all layers
- Hash passwords with `bcrypt.GenerateFromPassword`
- Compare passwords with `bcrypt.CompareHashAndPassword`
- Keep handlers thin
- Put all business logic in the application layer
- Write table-driven tests
- Never log passwords or tokens

---

## 13. Next Steps After This Service

Once the User Service is working:

1. Build a simple **API Gateway** that routes to both Product and User services
2. Protect some Product routes later if needed
3. Move on to the **Order Service**

---

**End of Plan**
