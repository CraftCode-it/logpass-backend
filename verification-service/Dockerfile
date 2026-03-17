FROM rust:1.94-bookworm AS builder
WORKDIR /app

COPY logpass-tx-builder/Cargo.toml logpass-tx-builder/Cargo.toml
RUN mkdir -p logpass-tx-builder/src && echo 'pub fn stub(){}' > logpass-tx-builder/src/lib.rs

COPY verification-service/Cargo.toml verification-service/Cargo.lock* verification-service/
RUN mkdir -p verification-service/src && echo 'fn main(){}' > verification-service/src/main.rs \
    && cd verification-service && cargo build --release && cd .. && rm -rf verification-service/src

COPY logpass-tx-builder/src logpass-tx-builder/src
COPY verification-service/src verification-service/src
RUN touch logpass-tx-builder/src/lib.rs verification-service/src/main.rs \
    && cd verification-service && cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/verification-service/target/release/logpass-verification-service /usr/local/bin/
EXPOSE 8080
CMD ["logpass-verification-service"]
