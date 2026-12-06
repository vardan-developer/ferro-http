FROM rust:1.93-slim-bookworm AS builder
WORKDIR /build
COPY . /build/
ENV RUSTFLAGS="-C target-cpu=native"
RUN cargo build --release

FROM debian:bookworm-slim
COPY --from=builder /build/target/release/ferro-tfb /usr/local/bin/ferro-tfb
EXPOSE 8080
CMD ["/usr/local/bin/ferro-tfb"]
