FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS builder

WORKDIR /build
COPY pyproject.toml LICENSE README.md ./
COPY src ./src

RUN python3 -m pip install --no-cache-dir --prefix=/install .

FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --gid 10001 pactwire \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin pactwire

WORKDIR /app
COPY --from=builder /install /usr/local
COPY LICENSE NOTICE README.md ./

RUN mkdir -p /var/lib/pactwire \
    && chown -R pactwire:pactwire /app /var/lib/pactwire

USER pactwire

EXPOSE 8799

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8799/v1/health', timeout=3)"

ENTRYPOINT ["pactwire"]
CMD ["relay", "--host", "0.0.0.0", "--port", "8799"]
