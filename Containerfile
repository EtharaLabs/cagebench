FROM rust:1.92-slim AS builder
WORKDIR /src
COPY Cargo.toml ./
COPY src ./src
RUN cargo build --release --locked 2>/dev/null || cargo build --release

FROM debian:bookworm-slim
WORKDIR /bench
COPY --from=builder /src/target/release/cagebench /usr/local/bin/cagebench
COPY adapters ./adapters
COPY tasks ./tasks
COPY disputes ./disputes
ENTRYPOINT ["/usr/local/bin/cagebench"]
CMD ["doctor", "--json"]
