# AA4C 无界面常开设备与自建中转站镜像（S16）
# 构建: docker build -t aa4c:latest .
# 运行: docker compose -f docker-compose.relay.yml up -d

FROM rust:1.88-slim AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY apps/aa4c ./apps/aa4c
COPY apps/aa4c-desktop ./apps/aa4c-desktop
COPY ffi ./ffi
COPY xtask ./xtask

RUN cargo build --release -p aa4c --locked

FROM debian:bookworm-slim AS runtime

RUN useradd --system --uid 10001 --create-home --home-dir /data aa4c \
    && mkdir -p /data \
    && chown -R aa4c:aa4c /data

COPY --from=builder /src/target/release/aa4c /usr/local/bin/aa4c

USER aa4c
WORKDIR /data
ENV AA4C_HOME=/data
ENV AA4C_DEVICE_NAME="AA4C-Relay-NAS"

VOLUME ["/data"]
EXPOSE 41234/udp
EXPOSE 41234/tcp

ENTRYPOINT ["/usr/local/bin/aa4c"]
CMD ["up", "--home", "/data", "--bind", "0.0.0.0:41234", "--relay"]
