# repx and nothing else. Mount what you want to examine, read-only:
#   docker run --rm -v "$PWD:/work:ro" ghcr.io/saintbelow/repx explain ./program
FROM scratch
ARG TARGETARCH
COPY ${TARGETARCH}/repx /repx
WORKDIR /work
USER 65534
ENTRYPOINT ["/repx"]
