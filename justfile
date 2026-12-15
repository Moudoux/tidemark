set dotenv-load

# List recipes
default:
    @just --list

# Create a local dev encryption key (once)
dev-key:
    mkdir -p secrets
    test -f secrets/dev.key || cargo run --quiet --manifest-path backend/Cargo.toml -- gen-key secrets/dev.key

# Run the backend (expects .env, see .env.example)
backend: dev-key
    cargo run --manifest-path backend/Cargo.toml

# Run the Vite dev server with API proxy (open http://localhost:5173)
frontend:
    cd frontend && pnpm install && pnpm dev

# Run backend + frontend together, restarting the backend on changes
dev: dev-key
    #!/usr/bin/env bash
    set -euo pipefail
    trap 'kill 0' EXIT
    watchexec -w backend/src -r -- cargo run --manifest-path backend/Cargo.toml &
    (cd frontend && pnpm install && pnpm dev) &
    wait

# Lint and test everything
check:
    cd backend && cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked
    cd frontend && pnpm lint && pnpm build

# Check the backend's dependencies against the RustSec advisory database
audit:
    cd backend && cargo audit -D warnings

# Build the multi-arch image locally (not pushed)
image:
    docker buildx build --platform linux/amd64,linux/arm64 -t tidemark:dev .

# Build and load a single-arch image for this machine
image-local:
    docker buildx build --load -t tidemark:dev .
