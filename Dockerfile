# ---- build stage ----------------------------------------------------------
FROM golang:1.26-alpine AS build

WORKDIR /src

# Dependencies are copied and downloaded before the source. Docker caches each
# layer against the files it was built from, so this layer is only rebuilt when
# go.mod or go.sum change — not on every edit to a .go file.
COPY go.mod go.sum ./
RUN go mod download

COPY . .

# CGO_ENABLED=0 produces a statically linked binary, which is what lets the
# final image contain no libc at all.
# -trimpath strips local filesystem paths, so the binary is reproducible and
# does not leak the build machine's directory layout.
# -s -w drop the symbol table and DWARF data, dead weight in a container that
# nobody is going to attach a debugger to.
RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -ldflags="-s -w" \
    -o /out/api ./cmd/api

# ---- runtime stage --------------------------------------------------------
# distroless carries no shell, no package manager and no busybox. That matters
# more for this service than most: it holds the signing key for every token in
# the system, so anybody who gets code execution here can mint access to any
# account. There is nothing in here for them to run.
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=build /out/api /api

# An explicit non-root user. Containers run as root by default, and a container
# escape from root is a much shorter path to owning the host.
USER nonroot:nonroot

EXPOSE 8081

ENTRYPOINT ["/api"]
