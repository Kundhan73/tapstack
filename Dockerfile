# Linux box with a TAP device, for building and testing tapstack.
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential iproute2 iputils-ping curl tcpdump procps python3-matplotlib \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
