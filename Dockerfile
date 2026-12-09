# Stage 1: Build Preact PWA static assets
FROM node:24-alpine AS ui-builder
WORKDIR /app/web-ui
RUN corepack enable
COPY web-ui/package.json web-ui/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY web-ui/ ./
RUN pnpm build

# Stage 2: Build single Rust binary with embedded Web UI
FROM rust:1-bookworm AS rust-builder
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends cmake build-essential pkg-config && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY migrations/ ./migrations/
COPY src/ ./src/
COPY --from=ui-builder /app/web-ui/dist ./web-ui/dist
RUN cargo build --release --locked

# Stage 3: Minimal runtime image (no OpenSSL/libcurl required)
FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates tzdata && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10001 -m -d /var/lib/bastion bastion
WORKDIR /var/lib/bastion
COPY --from=rust-builder /app/target/release/bastion-mcp /usr/local/bin/bastion-mcp
USER bastion
EXPOSE 8787
ENTRYPOINT ["/usr/local/bin/bastion-mcp"]
CMD ["serve", "--config-dir", "/etc/bastion"]
