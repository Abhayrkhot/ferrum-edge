# syntax=docker/dockerfile:1
FROM rust:1-bookworm AS build
WORKDIR /src
# Build dependencies first so source edits do not invalidate the dependency layer.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs && echo '' > src/lib.rs \
    && cargo build --release --locked --features mimalloc \
    && rm -rf src target/release/.fingerprint/ferrum-edge-*
COPY src ./src
COPY proxy.example.toml ./
COPY examples ./examples
RUN cargo build --release --locked --features mimalloc

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/ferrum /usr/local/bin/ferrum
COPY proxy.example.toml /etc/ferrum/proxy.toml
EXPOSE 8080 9090
USER nonroot
ENTRYPOINT ["/usr/local/bin/ferrum"]
CMD ["--config", "/etc/ferrum/proxy.toml"]
