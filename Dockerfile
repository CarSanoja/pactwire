FROM rust:1.95-slim-bookworm AS builder

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src

RUN cargo build --release --locked

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 pactwire \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin pactwire

WORKDIR /app
COPY --from=builder /build/target/release/pactwire /usr/local/bin/pactwire
COPY LICENSE NOTICE README.md ./

RUN mkdir -p /var/lib/pactwire \
    && chown -R pactwire:pactwire /app /var/lib/pactwire

USER pactwire

EXPOSE 8799

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/8799 && printf 'GET /healthz HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n' >&3 && grep -q '\"status\":\"ok\"' <&3"]

ENTRYPOINT ["pactwire"]
CMD ["relay", "--host", "0.0.0.0", "--port", "8799"]
