FROM debian:bookworm-slim
RUN apt-get -o Acquire::Retries=3 update -qq && \
    DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=3 install -y -qq \
      gcc libc6-dev python3 openssh-client perl procps curl openssl haproxy sudo iproute2 iptables && \
    rm -rf /var/lib/apt/lists/*
