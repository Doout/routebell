FROM rust:1.99.0-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
# Build dependencies from the lockfile before adding application source.
RUN mkdir src \
    && printf '%s\n' 'fn main() {}' > src/main.rs \
    && cargo build --locked --release \
    && cargo clean --release -p routebell
COPY src/ src/
RUN cargo build --locked --release

FROM docker:29-cli AS docker-cli

FROM debian:bookworm-slim
LABEL org.opencontainers.image.source="https://github.com/Doout/routebell" \
      org.opencontainers.image.licenses="Apache-2.0"
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libcap2-bin openssl python3 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/routebell /usr/local/bin/routebell
RUN setcap cap_net_bind_service=ep /usr/local/bin/routebell
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker-cli /usr/local/libexec/docker/cli-plugins/docker-compose /usr/local/libexec/docker/cli-plugins/docker-compose
COPY scripts/compose_lifecycle.py scripts/docker_candidate.py scripts/metrics_api.py /usr/local/lib/routebell/
COPY LICENSE NOTICE /usr/share/doc/routebell/
ENV PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/routebell"]
CMD ["serve", "/etc/routebell/config.json"]
