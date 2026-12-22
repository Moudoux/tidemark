# syntax=docker/dockerfile:1.7
#
# Multi-arch build for Tidemark. Every build stage runs natively on the build
# machine ($BUILDPLATFORM); the Rust binary is cross-compiled to a static musl
# executable with tonistiigi/xx, so no slow QEMU emulation is needed.
#
#   docker buildx build --platform linux/amd64,linux/arm64 -t tidemark .

# Rust as in rust-toolchain.toml (which the image doesn't read).
ARG RUST_VERSION=1.100.1
ARG NODE_VERSION=24
ARG XX_VERSION=1.10.0

# ---------- frontend ----------
FROM --platform=$BUILDPLATFORM node:${NODE_VERSION}-alpine AS web
WORKDIR /web
RUN npm install -g pnpm@12.29.0
COPY frontend/package.json frontend/pnpm-lock.yaml frontend/pnpm-workspace.yaml ./
RUN --mount=type=cache,id=pnpm-store,target=/root/.local/share/pnpm/store \
    pnpm install --frozen-lockfile
COPY frontend/ ./
RUN pnpm build

# ---------- backend ----------
FROM --platform=$BUILDPLATFORM tonistiigi/xx:${XX_VERSION} AS xx

FROM --platform=$BUILDPLATFORM rust:${RUST_VERSION}-alpine AS build
COPY --from=xx / /
# clang (through xx) also compiles the C in SQLite and AWS-LC (aws-lc-rs, the
# TLS and JWT crypto) for the target.
RUN apk add --no-cache clang lld file
ARG TARGETPLATFORM
RUN xx-apk add --no-cache musl-dev gcc
WORKDIR /src
# Dependencies first, in their own layer: it only changes with Cargo.toml or
# Cargo.lock, so CI's layer cache (type=gha) skips recompiling ~300 crates on
# every push. No cache mounts here on purpose: the gha cache doesn't save them.
COPY backend/Cargo.toml backend/Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs \
 && xx-cargo build --release --locked \
 && rm -rf src
COPY backend/src ./src
# COPY keeps the files' own times, which can be older than the placeholder's
# build: touch main.rs so cargo builds the real binary, whatever cargo's
# build directory layout.
RUN touch src/main.rs \
 && xx-cargo build --release --locked \
 && xx-verify --static target/$(xx-cargo --print-target-triple)/release/tidemark \
 && cp target/$(xx-cargo --print-target-triple)/release/tidemark /tidemark \
 && mkdir -p /data

# ---------- runtime ----------
FROM gcr.io/distroless/static-debian13:nonroot
LABEL org.opencontainers.image.title="Tidemark" \
      org.opencontainers.image.description="A private, passkey-protected, encrypted mood diary with MCP support"
COPY --from=build /tidemark /app/tidemark
COPY --from=web /web/dist /app/static
COPY --from=build --chown=65532:65532 /data /data
ENV TIDEMARK_BIND=0.0.0.0:8080 \
    TIDEMARK_DATABASE_URL=sqlite:///data/tidemark.db \
    TIDEMARK_STATIC_DIR=/app/static \
    RUST_LOG=tidemark=info,tower_http=warn
VOLUME ["/data"]
EXPOSE 8080
USER nonroot:nonroot
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["/app/tidemark", "healthcheck"]
ENTRYPOINT ["/app/tidemark"]
CMD ["serve"]
