# Silent Receipts: reproducible build and demo runtime.
# Build:  docker compose build      (or: docker build -t silent-receipts .)
# Run:    DEMO_PASSWORD=... docker compose up   → http://localhost:8552

FROM rust:1.85-bookworm AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p silent-receipts-cli

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && python3 -m venv /opt/ots \
 && /opt/ots/bin/pip install --no-cache-dir opentimestamps-client==0.7.2 \
 && useradd --create-home --uid 10001 receipts
WORKDIR /app
COPY --from=builder /build/target/release/receipt /usr/local/bin/receipt
COPY web ./web
COPY scripts ./scripts
RUN mkdir -p /app/data && chown receipts /app/data
USER receipts
ENV RECEIPT_BIN=/usr/local/bin/receipt \
    DATA_DIR=/app/data \
    OTS_BIN=/opt/ots/bin/ots \
    BIND=0.0.0.0 \
    PORT=8552
EXPOSE 8552
CMD ["python3", "web/serve.py"]
