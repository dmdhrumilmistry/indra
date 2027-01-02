# The indra console in a container: ghcr.io/dmdhrumilmistry/indra
#
#   docker build -t indra .
#   docker run --rm -p 127.0.0.1:7878:7878 -v indra:/data indra
#
# Guide: docs/guides/docker-and-kubernetes.md

# Build indra from source. The release workflow replaces this stage with the
# binaries it has already published (--build-context binary=DIR), so the image
# holds the same file as the release.
FROM rust:1-alpine AS binary
ARG TARGETARCH
RUN apk add --no-cache musl-dev make perl
WORKDIR /src
COPY tools/indra/ ./
RUN cargo build --locked --release && cp target/release/indra "/indra-linux-${TARGETARCH}"

FROM debian:trixie-slim
ARG TARGETARCH
LABEL org.opencontainers.image.title="indra" \
      org.opencontainers.image.description="Run, watch and orchestrate AI coding agents: the indra console" \
      org.opencontainers.image.source="https://github.com/dmdhrumilmistry/indra" \
      org.opencontainers.image.documentation="https://dmdhrumilmistry.github.io/indra/" \
      org.opencontainers.image.licenses="MIT"
# git for reviews and worktrees, ssh for nodes reached over SSH, curl for the
# health check, tini to pass signals on and reap what agents leave behind.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git openssh-client tini \
 && rm -rf /var/lib/apt/lists/* \
 && git config --system --add safe.directory /work \
 && useradd --uid 1000 --home-dir /data --no-create-home --shell /bin/bash indra \
 && install -d -o 1000 -g 1000 -m 0750 /data \
 && install -d -o 1000 -g 1000 /work
COPY --from=binary --chmod=0755 /indra-linux-${TARGETARCH} /usr/local/bin/indra
# Everything indra keeps is under /data. A new image is the update, so it does
# not look for one.
ENV HOME=/data \
    XDG_CONFIG_HOME=/data/config \
    XDG_DATA_HOME=/data/share \
    INDRA_NO_UPDATE_CHECK=1
USER 1000:1000
WORKDIR /work
VOLUME /data
EXPOSE 7878
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD curl -fsS -o /dev/null http://127.0.0.1:7878/api/session || exit 1
ENTRYPOINT ["tini", "--", "indra"]
CMD ["serve", "--bind", "0.0.0.0:7878"]
