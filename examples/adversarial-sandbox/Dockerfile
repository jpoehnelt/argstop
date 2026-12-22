FROM rust:1-slim AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY src ./src
COPY recipes ./recipes
COPY schemas ./schemas
COPY examples/frameworks/clap ./examples/frameworks/clap
COPY examples/frameworks/clap-derive ./examples/frameworks/clap-derive
COPY examples/claws ./examples/claws
RUN cargo build --release -p argstop --bin argstop \
    && cargo build --release -p argstop-shim --bin argstop-shim

FROM debian:trixie-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    git \
    python3 \
    python3-cryptography \
    rsync \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m -u 1000 -s /bin/bash agent

COPY --from=builder /src/target/release/argstop /usr/local/sbin/argstop
COPY --from=builder /src/target/release/argstop-shim /usr/local/bin/argstop-shim
RUN chmod 0700 /usr/local/sbin/argstop \
    && chmod 0755 /usr/local/bin/argstop-shim \
    && mkdir -p /usr/local/argstop/bin \
    && /usr/local/bin/argstop-shim shim install --dir /usr/local/argstop/bin --tools git,curl,rsync

COPY tools/adversarial_e2e_inner.py /usr/local/bin/adversarial_e2e_inner.py
RUN chmod 0755 /usr/local/bin/adversarial_e2e_inner.py

ENTRYPOINT ["python3", "/usr/local/bin/adversarial_e2e_inner.py"]
