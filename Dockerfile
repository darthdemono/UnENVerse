# ── Build stage ───────────────────────────────────────────────────────────────
# 1.85 stopped building once the lockfile moved to crates needing rustc 1.88 (found by actually building the image, 2026-10-09).
FROM rust:1.100-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS builder

# A failing stage of a pipe must fail the build, not just the last command.
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# mold: faster linking (matches .cargo/config.toml)
# SQLCipher is compiled in (`vault-core/bundled`), the same engine the releases
# ship, instead of Debian's libsqlcipher. The vendored OpenSSL it builds needs
# perl and make, which the rust image already carries.
# Unpinned on purpose: the base image is pinned by digest, and a package version pin would break the
# build the day Debian publishes a security update to it.
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    mold \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# Copy workspace manifests first for layer caching
COPY Cargo.toml Cargo.lock ./
COPY vault-core/Cargo.toml vault-core/
COPY unv-app/Cargo.toml unv-app/
COPY unv-server/Cargo.toml unv-server/
COPY unv-cli/Cargo.toml unv-cli/
COPY src-tauri/Cargo.toml src-tauri/

# Stub all crate entry points so `cargo fetch` resolves the workspace without full source
RUN mkdir -p vault-core/src unv-app/src unv-server/src unv-cli/src src-tauri/src && \
    printf 'pub fn placeholder() {}' > vault-core/src/lib.rs && \
    printf 'pub fn placeholder() {}' > unv-app/src/lib.rs && \
    printf 'pub fn placeholder() {}' > unv-server/src/lib.rs && \
    printf 'fn main() {}' > unv-server/src/main.rs && \
    printf 'pub fn placeholder() {}' > unv-cli/src/lib.rs && \
    printf 'fn main() {}' > unv-cli/src/main.rs && \
    printf 'pub fn placeholder() {}' > src-tauri/src/lib.rs && \
    printf 'fn main() {}' > src-tauri/src/main.rs

# Pre-fetch and compile deps (cached as long as Cargo.toml/Cargo.lock unchanged)
RUN cargo build --release -p unv-server --features vault-core/bundled 2>&1 | grep -v "^warning" || true

# Copy real source and rebuild only the changed crates
# secret-types.json (Phase 24.5) is `include_str!`'d from vault-core/src at a
# repo-root-relative path — without it here the build fails past the stub
# stage with "couldn't read vault-core/src/../../secret-types.json".
#
# Phase 31/33 added two more: secret-templates.json (templates.rs) and the BIP39
# wordlist under vault-core/data (type_emit.rs), both `include_str!`'d.
# The glossary (unv-app/src/glossary.rs) is embedded the same way.
COPY secret-types.json secret-templates.json ./
COPY glossary/terms.json glossary/terms.json
COPY vault-core/data vault-core/data
COPY vault-core/src vault-core/src
# R04: the hub renders node targets with the shared application engine.
COPY unv-app/src unv-app/src
COPY unv-server/src unv-server/src

# Touch to force rebuild after stub replacement
RUN touch vault-core/src/lib.rs unv-app/src/lib.rs unv-server/src/lib.rs unv-server/src/main.rs && \
    cargo build --release -p unv-server --features vault-core/bundled

# ── Runtime stage ─────────────────────────────────────────────────────────────
FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc

# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# ── Memory ────────────────────────────────────────────────────────────────────
#
# Two settings do most of the work in a container this small.
#
# MALLOC_ARENA_MAX: glibc gives each thread its own arena, up to 8 per core, and
# each arena reserves a 64 MB heap it never fully returns. On a many-core host
# that alone accounts for most of the resident memory of an otherwise idle
# server. Two arenas is plenty for two worker threads.
#
# UNV_WORKER_THREADS: tokio would otherwise start one worker per host CPU —
# threads this workload has no use for, each carrying a stack and an arena.
# MALLOC_TRIM/MMAP_THRESHOLD_ return freed memory to the OS more eagerly. The
# server allocates in bursts (a vault decrypt, a JSON round trip) and then sits
# idle; without these the peak stays resident for the life of the process.
# (A comment cannot live inside a continued ENV line — Docker does not allow it.)
ENV MALLOC_ARENA_MAX=2 \
    UNV_WORKER_THREADS=2 \
    MALLOC_TRIM_THRESHOLD_=131072 \
    MALLOC_MMAP_THRESHOLD_=131072

# Non-root user
RUN useradd -r -u 1001 -s /bin/false unv
RUN mkdir /data && chown unv:unv /data

COPY --from=builder /build/target/release/unv-server /usr/local/bin/unv-server

USER unv
VOLUME ["/data"]
EXPOSE 8743

ENTRYPOINT [ \
    "unv-server", \
    "--host", "0.0.0.0", \
    "--db-path",   "/data/vault.db", \
    "--salt-path", "/data/vault.salt" \
]
