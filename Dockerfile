# Stage 1: Build native Rust binaries + OPSEC-clean WebAssembly module
FROM rust:1-bookworm AS rust-builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN rustup target add wasm32-unknown-unknown \
    && cargo install wasm-bindgen-cli --version 0.2.130 --locked

WORKDIR /src
COPY Cargo.toml ./
COPY .cargo ./.cargo
COPY crates ./crates
COPY scripts ./scripts

RUN RUSTFLAGS="--remap-path-prefix=/src=/src --remap-path-prefix=/usr/local/cargo=/cargo" \
    cargo build --release -p shiftgate-keygen -p shiftgate-daemon \
    && python3 scripts/build_wasm.py

# Stage 2: Build React + TypeScript Institutional Admin Console
FROM node:22-bookworm-slim AS web-builder
WORKDIR /src/web
COPY web/package.json ./
RUN npm install
COPY web/ ./
COPY --from=rust-builder /src/web/src/wasm ./src/wasm
RUN npm run build

# Stage 3: Minimal Hardened Runtime (Nginx + Unix-Socket shiftgate-daemon)
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    nginx ca-certificates gosu \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system shiftgate \
    && useradd --system --gid shiftgate --groups www-data --no-create-home --shell /usr/sbin/nologin shiftgate \
    && usermod -a -G shiftgate www-data

COPY --from=rust-builder /src/target/release/shiftgate-keygen /usr/local/bin/shiftgate-keygen
COPY --from=rust-builder /src/target/release/shiftgate-daemon /usr/local/bin/shiftgate-daemon
COPY --from=web-builder /src/web/dist /usr/share/nginx/html
COPY docker/nginx.conf /etc/nginx/nginx.conf
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh

EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

