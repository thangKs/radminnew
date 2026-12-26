FROM rust:1.88-slim AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock* ./
COPY crates ./crates
RUN cargo build --release -p radminnew-server

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/radminnew-server /usr/local/bin/radminnew-server
EXPOSE 7331/tcp
EXPOSE 7332/udp
ENTRYPOINT ["radminnew-server"]
