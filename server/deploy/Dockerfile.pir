# wdns-pir: Apple's PIRService (with wDNS's patch), the tools to
# build and check databases on the server (PIRProcessDatabase, the wdns CLI,
# the canary, ohttp-probe), from pinned commits. Build context: the repository root.
#   docker build -f server/deploy/Dockerfile.pir -t wdns-pir .

FROM swift:6.2-noble AS swift
ARG HE_COMMIT=ab3f8cdef8e70b478567ae0d8451948824689876
ARG PIR_COMMIT=bbb215355b87be40e081756d072f29cd8f9f000b
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN git clone -q https://github.com/apple/swift-homomorphic-encryption.git he \
 && git -C he checkout -q "$HE_COMMIT" \
 && git clone -q https://github.com/apple/pir-service-example.git pir \
 && git -C pir checkout -q "$PIR_COMMIT"
COPY server/pir/patches /src/patches
RUN git -C pir apply /src/patches/pirservice.patch
RUN cd he && swift build -c release --product PIRProcessDatabase -Xswiftc -static-stdlib
RUN cd pir && swift build -c release --product PIRService -Xswiftc -static-stdlib
# The canary depends on the patched package by path, as in the repository.
COPY server/pir/canary /src/canary
RUN mkdir -p /src/server/.deps && ln -s /src/pir /src/server/.deps/pir-service-example \
 && mkdir -p /src/server/pir && mv /src/canary /src/server/pir/canary \
 && cd /src/server/pir/canary && swift build -c release -Xswiftc -static-stdlib

FROM rust:1.88-slim AS rust
WORKDIR /src
COPY core/Cargo.toml core/Cargo.lock /src/core/
COPY core/ffi/Cargo.toml /src/core/ffi/
COPY core/daemon/Cargo.toml /src/core/daemon/
COPY core/android/Cargo.toml /src/core/android/
RUN mkdir -p core/src/bin core/ffi/src core/daemon/src core/android/src \
 && touch core/src/lib.rs core/ffi/src/lib.rs core/daemon/src/lib.rs core/android/src/lib.rs \
 && printf 'fn main() {}\n' | tee core/src/bin/wdns.rs core/daemon/src/main.rs >/dev/null \
 && cargo build --release --locked --manifest-path core/Cargo.toml --bin wdns \
 && rm -rf core/src core/ffi/src core/daemon/src core/android/src \
    core/target/release/wdns* core/target/release/deps/wdns* core/target/release/deps/libwdns* \
    core/target/release/.fingerprint/wdns*
COPY core /src/core
RUN find core/src -type f -exec touch {} + \
 && cd core && cargo build --release --locked --bin wdns
COPY server/pir/ohttp-probe/Cargo.toml server/pir/ohttp-probe/Cargo.lock /src/ohttp-probe/
RUN mkdir -p ohttp-probe/src && printf 'fn main() {}\n' > ohttp-probe/src/main.rs \
 && cargo build --release --locked --manifest-path ohttp-probe/Cargo.toml \
 && rm -rf ohttp-probe/src ohttp-probe/target/release/ohttp-probe* \
    ohttp-probe/target/release/deps/ohttp_probe* ohttp-probe/target/release/.fingerprint/ohttp-probe*
COPY server/pir/ohttp-probe /src/ohttp-probe
RUN find ohttp-probe/src -type f -exec touch {} + \
 && cd ohttp-probe && cargo build --release --locked

FROM swift:6.2-noble-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl procps python3 python3-cryptography \
 && rm -rf /var/lib/apt/lists/* && useradd --system --uid 10001 --home /data wdns
COPY --from=swift /src/he/.build/release/PIRProcessDatabase /src/pir/.build/release/PIRService \
     /src/server/pir/canary/.build/release/Canary /usr/local/bin/
COPY --from=rust /src/core/target/release/wdns /src/ohttp-probe/target/release/ohttp-probe /usr/local/bin/
USER wdns
WORKDIR /data
EXPOSE 8080
ENTRYPOINT ["PIRService", "--hostname", "0.0.0.0", "--port", "8080", "--issuer-keys", "/data/issuer-keys"]
CMD ["/data/service-config.json"]
