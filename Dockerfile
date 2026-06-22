# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS builder-base

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

FROM builder-base AS builder

ARG CARGO_FEATURES=""

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN if [ -n "$CARGO_FEATURES" ]; then \
        cargo build --release -p qumint-sts-cli --features "$CARGO_FEATURES"; \
    else \
        cargo build --release -p qumint-sts-cli; \
    fi

FROM builder-base AS pqc-builder

ARG OPENSSL_35_VERSION=3.5.7
ARG OPENSSL_35_SHA256=a8c0d28a529ca480f9f36cf5792e2cd21984552a3c8e4aa11a24aa31aeac98e8
ARG CARGO_FEATURES="pqc"

RUN apt-get update \
    && apt-get install -y --no-install-recommends curl make perl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /tmp
RUN curl -fsSLO "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_35_VERSION}/openssl-${OPENSSL_35_VERSION}.tar.gz" \
    && echo "${OPENSSL_35_SHA256} *openssl-${OPENSSL_35_VERSION}.tar.gz" | sha256sum -c - \
    && tar -xzf "openssl-${OPENSSL_35_VERSION}.tar.gz" \
    && cd "openssl-${OPENSSL_35_VERSION}" \
    && ./config no-shared no-tests --prefix=/opt/openssl-3.5 \
    && make -j"$(nproc)" \
    && make install_sw

ENV OPENSSL_DIR=/opt/openssl-3.5
ENV OPENSSL_STATIC=1
ENV PKG_CONFIG_PATH=/opt/openssl-3.5/lib64/pkgconfig:/opt/openssl-3.5/lib/pkgconfig
ENV LD_LIBRARY_PATH=/opt/openssl-3.5/lib64:/opt/openssl-3.5/lib

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release -p qumint-sts-cli --features "$CARGO_FEATURES"

FROM debian:bookworm-slim AS runtime-base

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system sts \
    && useradd --system --gid sts --home-dir /nonexistent --shell /usr/sbin/nologin sts

USER sts:sts
EXPOSE 8888
ENTRYPOINT ["qumint-sts-cli"]
CMD ["serve"]

FROM runtime-base AS runtime-pqc

COPY --from=pqc-builder /src/target/release/qumint-sts-cli /usr/local/bin/qumint-sts-cli

FROM runtime-base AS runtime

COPY --from=builder /src/target/release/qumint-sts-cli /usr/local/bin/qumint-sts-cli
