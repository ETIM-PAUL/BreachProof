# Linux x86_64 image with the RISC Zero toolchain and native Groth16 prover.
FROM --platform=linux/amd64 ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl ca-certificates build-essential pkg-config libssl-dev git clang cmake \
    && rm -rf /var/lib/apt/lists/*
ENV RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo PATH=/opt/cargo/bin:/root/.risc0/bin:$PATH
RUN curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain 1.99.0
RUN curl -L https://risczero.com/install | bash \
    && rzup install r0vm 3.2.0 && rzup install cargo-risczero 3.2.0 \
    && rzup install rust 1.97.0
# Docker CLI only: the final Groth16 step runs RISC Zero's prover image as a
# sibling container through the host's docker socket.
RUN curl -fsSL https://download.docker.com/linux/static/stable/x86_64/docker-27.4.0.tgz \
    | tar xz --strip-components=1 -C /usr/local/bin docker/docker
WORKDIR /work
