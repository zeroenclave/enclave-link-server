# Enclave Link Server image. It packages the release binaries built by
# .github/workflows/release.yml (cargo-zigbuild, musl); there is no second build here.
#   dist/enclave-link-server-amd64   x86_64-unknown-linux-musl
#   dist/enclave-link-server-arm64   aarch64-unknown-linux-musl
# Pinned by digest (multi-arch index).
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS base

FROM base

ARG TARGETARCH
COPY --chmod=0555 dist/enclave-link-server-${TARGETARCH} /usr/local/bin/enclave-link-server

# An empty /data that belongs to the user of the image: Docker copies owner and mode into a new named
# volume. There is no shell here to create it, so the empty home directory of the base is the template.
COPY --from=base --chown=65532:65532 --chmod=0700 /home/nonroot/ /data/

ENV ELS_DATA_DIR=/data
USER 65532:65532
VOLUME ["/data"]
# 443 sync, 8443 admin page. Docker lets any user bind 443 inside a container.
EXPOSE 443 8443

HEALTHCHECK --interval=30s --timeout=5s --start-period=120s --retries=3 \
  CMD ["/usr/local/bin/enclave-link-server", "health"]

STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/enclave-link-server"]
CMD ["serve"]

LABEL org.opencontainers.image.title="Enclave Link Server" \
      org.opencontainers.image.description="Self-hosted sync server for Zero Enclave Enclave Link. Stores only encrypted, random-looking slots." \
      org.opencontainers.image.source="https://github.com/zeroenclave/enclave-link-server" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
