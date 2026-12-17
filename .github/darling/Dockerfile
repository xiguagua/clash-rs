# cross image that builds x86_64-apple-darwin with Zig and runs its tests in
# Darling. Contains no Apple SDK: programs link against Darling's libraries.
FROM ubuntu:24.04

RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
      ca-certificates clang cmake curl git libclang-dev make perl pkg-config \
      protobuf-compiler xz-utils \
      libavcodec60 libavformat60 libcairo2 libdbus-1-3 libegl1 libfontconfig1 \
      libfreetype6 libfuse2t64 libgl1 libglu1-mesa libswresample4 \
    && rm -rf /var/lib/apt/lists/*

ARG SCCACHE_VERSION=0.15.0
ARG ZIG_VERSION=0.17.1
ARG ZIG_SHA256=3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a
ARG ZIGBUILD_VERSION=0.24.1
ARG ZIGBUILD_SHA256=f09b180a517af0e4dd4bffc921bb88e5ab705452a9dd948c61e489b3020c68c2
# Releases crash under our tests; nightlies since December 2026 do not.
ARG DARLING_DATE=20261212
ARG DARLING_COMMIT=6776afab16
ARG DARLING_HOST_SHA256=6c74d5f2818f2c1f046117c98468a7b5edf27144aeee0f0800d9d5f1b0f38f4b
ARG DARLING_MACHO_SHA256=f7c43677605cc5bbe2bc410e863519ebd357902243b2cd05c1e55fbf5cca3c47
RUN set -eu; \
    curl -fsSL --retry 5 "https://github.com/mozilla/sccache/releases/download/v$SCCACHE_VERSION/sccache-v$SCCACHE_VERSION-x86_64-unknown-linux-musl.tar.gz" \
      | tar xz -C /usr/local/bin --strip-components=1 --wildcards '*/sccache'; \
    fetch() { curl -fsSL --retry 5 "$1" -o /tmp/a.tar.xz; echo "$2  /tmp/a.tar.xz" | sha256sum -c -; }; \
    fetch "https://ziglang.org/download/$ZIG_VERSION/zig-x86_64-linux-$ZIG_VERSION.tar.xz" "$ZIG_SHA256"; \
    mkdir /opt/zig; tar xJf /tmp/a.tar.xz -C /opt/zig --strip-components=1; \
    ln -s /opt/zig/zig /usr/local/bin/zig; \
    fetch "https://github.com/rust-cross/cargo-zigbuild/releases/download/v$ZIGBUILD_VERSION/cargo-zigbuild-x86_64-unknown-linux-musl.tar.xz" "$ZIGBUILD_SHA256"; \
    mkdir /tmp/zb; tar xJf /tmp/a.tar.xz -C /tmp/zb; \
    install "$(find /tmp/zb -name cargo-zigbuild -type f)" /usr/local/bin/; \
    darling="https://objectstorage.eu-frankfurt-1.oraclecloud.com/n/frkl6trjljgg/b/darlinghq/o/nightly/$DARLING_DATE/darling-$DARLING_DATE-$DARLING_COMMIT"; \
    fetch "$darling-macho.tar.xz" "$DARLING_MACHO_SHA256"; tar xJf /tmp/a.tar.xz -C /; \
    fetch "$darling-host-x86_64.tar.xz" "$DARLING_HOST_SHA256"; tar xJf /tmp/a.tar.xz -C /; \
    rm -rf /tmp/a.tar.xz /tmp/zb

COPY cc.sh /usr/local/bin/darwin-cc
COPY cc.sh /usr/local/bin/darwin-c++
COPY ar.sh /usr/local/bin/darwin-ar
COPY xcrun.sh /usr/local/bin/xcrun
COPY run.sh tests.sh skip.txt /opt/darling-runner/
RUN chmod +x /usr/local/bin/* /opt/darling-runner/*.sh

# cross runs as the host's user, which the image does not know. Drop Ubuntu's
# uid 1000 so that this behaves the same for every user. run.sh adds the actual
# user to /etc/passwd.
RUN userdel ubuntu && mkdir -m 1777 /home/cross && chmod a+w /etc/passwd

ENV PATH=/opt/darling/bin:$PATH \
    HOME=/home/cross \
    SCCACHE_SERVER_PORT=14266 \
    CC_x86_64_apple_darwin=darwin-cc \
    CXX_x86_64_apple_darwin=darwin-c++ \
    AR_x86_64_apple_darwin=darwin-ar \
    CARGO_TARGET_X86_64_APPLE_DARWIN_RUNNER=/opt/darling-runner/run.sh
