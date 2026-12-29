# Stage 1: Build OPSEC-remapped native Rust binaries
FROM rust:1-bookworm AS rust-builder

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY .cargo ./.cargo
COPY crates ./crates

RUN RUSTFLAGS="--remap-path-prefix=/src=/src --remap-path-prefix=/usr/local/cargo=/cargo" \
    cargo build --release -p shiftgate-keygen -p shiftgate-daemon

# Stage 2: Minimal Hardened Runtime (Zero-Log Nginx + Unix-Socket shiftgate-daemon)
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    nginx ca-certificates gosu \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system shiftgate \
    && useradd --system --gid shiftgate --groups www-data --no-create-home --shell /usr/sbin/nologin shiftgate \
    && usermod -a -G shiftgate www-data

COPY --from=rust-builder /src/target/release/shiftgate-keygen /usr/local/bin/shiftgate-keygen
COPY --from=rust-builder /src/target/release/shiftgate-daemon /usr/local/bin/shiftgate-daemon
COPY docker/nginx.conf /etc/nginx/nginx.conf
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh

EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
