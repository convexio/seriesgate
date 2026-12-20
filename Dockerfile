# syntax=docker/dockerfile:1

FROM docker.io/library/rust:1.100-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS builder
WORKDIR /src

COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates

ENV CARGO_INCREMENTAL=0 \
    CARGO_PROFILE_RELEASE_STRIP=symbols

RUN cargo build --locked --release -p seriesgate

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
LABEL org.opencontainers.image.title="Seriesgate" \
      org.opencontainers.image.description="Workload-aware Thanos query router, LDAP/OIDC LBAC proxy, and Grafana alert backfeed bridge" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /src/target/release/seriesgate /usr/local/bin/seriesgate

USER 65532:65532
EXPOSE 9090 9091
ENTRYPOINT ["/usr/local/bin/seriesgate"]
CMD ["serve", "--config", "/etc/seriesgate/config.toml"]
