# Stage 1: Prepare Rust musl toolchain & compile path-remapped `#![no_std]` WASM micro-probe (`< 16 KiB`)
FROM rust:1-alpine AS wasm-builder
RUN apk add --no-cache binutils build-base cmake linux-headers musl-dev perl && \
    rustup target add wasm32-unknown-unknown
WORKDIR /build/silkgate-workspace
COPY .cargo ./.cargo
COPY Cargo.toml Cargo.lock clippy.toml ./
COPY crates ./crates
COPY xtask ./xtask
RUN cargo xtask build-wasm

# Stage 2: Build & test bilingual Web Admin UI (`< 100 KiB` gzipped) & Challenge HTML/SDK against fresh WASM
FROM node:22-alpine AS ui-builder
WORKDIR /build/silkgate-workspace/web
COPY --from=wasm-builder /build/silkgate-workspace/crates/silkgate/assets/silkgate_wasm.wasm /build/silkgate-workspace/crates/silkgate/assets/silkgate_wasm.wasm
COPY web/challenge ./challenge
COPY web/admin ./admin
RUN corepack enable && pnpm --dir ./admin install --frozen-lockfile && pnpm --dir ./admin run build

# Stage 3: Compile stripped, path-remapped, 100% static musl Rust gateway binary (`mimalloc` + embedded WASM & UI assets)
FROM wasm-builder AS rust-builder
COPY deploy ./deploy
COPY --from=ui-builder /build/silkgate-workspace/web ./web
RUN HOST_TRIPLE="$(rustc -vV | sed -n 's/^host: //p')" && \
    RUSTFLAGS="-C target-feature=+crt-static" cargo xtask release --skip-assets --target "$HOST_TRIPLE" && \
    mkdir -p /out && \
    cp "target/${HOST_TRIPLE}/release/silkgate" /out/silkgate

# Stage 4: Minimal rootless runtime image (`UID 1000:1000`, `< 20 MiB` idle RAM, `:443` capable via file cap)
FROM alpine:3.21
COPY --from=rust-builder /out/silkgate /usr/local/bin/silkgate
COPY LICENSE THIRD_PARTY_NOTICES.md /usr/share/licenses/silkgate/
RUN apk add --no-cache ca-certificates libcap && \
    setcap 'cap_net_bind_service=+ep' /usr/local/bin/silkgate && \
    apk del libcap && \
    addgroup -g 1000 -S silkgate && \
    adduser -u 1000 -S -G silkgate -h /var/lib/silkgate silkgate && \
    mkdir -p /var/lib/silkgate/data /etc/silkgate && \
    chown -R 1000:1000 /var/lib/silkgate /etc/silkgate

COPY --chown=1000:1000 deploy/silkgate.container.toml /etc/silkgate/silkgate.toml

WORKDIR /var/lib/silkgate
VOLUME ["/var/lib/silkgate/data"]
USER 1000:1000
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/silkgate", "healthcheck", "--config", "/etc/silkgate/silkgate.toml"]
ENTRYPOINT ["/usr/local/bin/silkgate"]
CMD ["serve", "--config", "/etc/silkgate/silkgate.toml"]
