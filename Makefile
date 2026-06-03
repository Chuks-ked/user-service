BINARY      := user-service
MAIN_PKG    := ./cmd/api
MIGRATE_DIR := migrations
DB_URL      ?= postgres://user_service:secret@localhost:5433/user_service?sslmode=disable

.PHONY: help build run test test-integration test-cover lint vulncheck tidy db-up db-down db-logs \
        migrate-up migrate-down migrate-create docker-build docker-run

help: ## Show the available targets
	@grep -hE '^[a-z-]+:.*##' $(MAKEFILE_LIST) | sort | \
		awk 'BEGIN {FS = ":.*##"}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

build: ## Compile the API binary into bin/
	go build -o bin/$(BINARY) $(MAIN_PKG)

run: ## Run the API with variables from .env
	set -a && . ./.env && set +a && go run $(MAIN_PKG)

test: ## Run unit tests with the race detector
	go test -race ./...

test-integration: ## Run tests that need a real Postgres (see db-up, migrate-up)
	TEST_DATABASE_URL="$(DB_URL)" go test -race -tags=integration -count=1 ./internal/adapter/storage/...

test-cover: ## Run tests and open the coverage report
	go test -race -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out -o coverage.html

lint: ## Run golangci-lint
	golangci-lint run ./...

vulncheck: ## Report vulnerabilities on code paths this binary reaches
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

tidy: ## Sync go.mod and go.sum
	go mod tidy

db-up: ## Start the local Postgres container
	docker compose up -d postgres

db-down: ## Stop the local Postgres container and drop its volume
	docker compose down -v

db-logs: ## Tail the Postgres logs
	docker compose logs -f postgres

migrate-up: ## Apply all pending migrations
	migrate -path $(MIGRATE_DIR) -database "$(DB_URL)" up

migrate-down: ## Roll back the most recent migration
	migrate -path $(MIGRATE_DIR) -database "$(DB_URL)" down 1

migrate-create: ## Create a migration pair, e.g. make migrate-create name=add_roles
	@test -n "$(name)" || (echo "usage: make migrate-create name=<name>" && exit 1)
	migrate create -ext sql -dir $(MIGRATE_DIR) -seq $(name)

docker-build: ## Build the production container image
	docker build -t $(BINARY):local .

docker-run: ## Run the built image against the local Postgres
	docker run --rm -p 8081:8081 \
		-e APP_ENV=development \
		-e DB_HOST=host.docker.internal -e DB_PORT=5433 \
		-e DB_USER=user_service -e DB_PASSWORD=secret -e DB_NAME=user_service \
		-e JWT_SECRET=a-local-development-signing-secret-value \
		$(BINARY):local
