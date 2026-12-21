# Daylight coordinator release image.
#
#   docker build -t daylight-coordinator:dev .
#   docker run --rm -p 47990:47990/udp daylight-coordinator:dev
#
# Both stages use the same Debian release (13, trixie) so the binary never
# needs a newer glibc than the runtime provides. Pin the multi-platform indexes to keep both
# the Apple Silicon development build and AMD64 deployment reproducible.
ARG RUST_IMAGE=docker.io/library/rust:1.98.1-trixie@sha256:a8a5f0a1e5fe7dfe1d352591e4a1c7dd2c08fd70475cae872cf3458ba0df0546
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd

FROM ${RUST_IMAGE} AS build
WORKDIR /src
# .dockerignore admits only the manifests, sources and embedded web assets.
COPY . .
# The full Rust image carries the C toolchain that the bundled SQLite and
# aws-lc builds need. Cache mounts keep crate downloads and incremental
# output between local builds. They never reach the final image.
ARG TARGETARCH
ARG CARGO_BUILD_JOBS
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=daylight-coordinator-${TARGETARCH},target=/src/target,sharing=locked \
    cargo build --release --locked --bin daylight-coordinator \
 && install -D -m 0555 target/release/daylight-coordinator /out/daylight-coordinator
# The runtime image provides glibc, libgcc, libstdc++, OpenSSL 3 and the CA
# roots for outbound HTTPS to Apple, and nothing else. Fail the build here,
# rather than at pod start, if the binary links any other shared library,
# such as a system SQLite.
RUN set -eu; \
    extra="$(ldd /out/daylight-coordinator | awk '{print $1}' \
      | grep -Ev '^(linux-vdso\.so\.1|/lib(64)?/ld-linux[^ ]*|lib(c|m|dl|rt|pthread|util)\.so\.[0-9]+|libgcc_s\.so\.1|libstdc\+\+\.so\.6|lib(ssl|crypto)\.so\.3)$' \
      || true)"; \
    if [ -n "$extra" ]; then \
      printf 'daylight-coordinator links libraries missing from the runtime image:\n%s\n' "$extra" >&2; \
      exit 1; \
    fi

FROM ${RUNTIME_IMAGE}
LABEL org.opencontainers.image.title="daylight-coordinator" \
      org.opencontainers.image.description="Direct-only UDP rendezvous and device directory for Daylight"
COPY --from=build /out/daylight-coordinator /usr/local/bin/daylight-coordinator
# Distroless "nonroot". Numeric so Kubernetes can verify runAsNonRoot.
USER 65532:65532
EXPOSE 47990/udp
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/daylight-coordinator"]
# UDP rendezvous only. The Kubernetes manifests supply the full argument list.
CMD ["--bind", "0.0.0.0:47990"]
