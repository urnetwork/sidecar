# bringyour/ur: the ur CLI in a container, to run it isolated in a sandbox (owner, 2026-12-18: "the cli install on
# both human and agent should show how to run it from `docker run ...` to isolate it in a sandbox"; "there should be a
# docker option and an install option").
#
# It packages the release's own linux binaries, the bytes cli/Makefile's `make build OUT=<dir>` writes and factury
# signs, so the image adds no second build of ur:
#
#   make -C cli build OUT=<dir> TARGETS="linux/amd64 linux/arm64"
#   docker build -f docker/ur/Dockerfile -t bringyour/ur:dev <dir>
#
# ur keeps everything in its state directory, $XDG_STATE_HOME/ur/<instance> (state_dir.go). Here XDG_STATE_HOME is
# /var/lib, so the default instance's state is /var/lib/ur/default, and a named volume at /var/lib/ur keeps it:
#
#   docker run --rm -i -v ur:/var/lib/ur bringyour/ur mcp
#
# A container has no Secret Service (no session D-Bus), so the daemon keeps the unlock key's wrap in its 0600 key
# file, /var/lib/ur/<instance>/keystore (cli/keychain_linux.go), and `ur status` says so. Whoever holds the volume
# holds that file.
#
# `ur tun` also needs --cap-add NET_ADMIN --device /dev/net/tun. The MCP server, sign-up and purchases need neither.
#
# Releases are built, signed and pushed by factury (release/UR-IMAGE.md there); never push from a workstation.

# alpine:3.25, pinned by digest
FROM alpine@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
ARG TARGETARCH
# git: the daemon's git-backed clients look it up on PATH (cli/cmd_daemon.go)
RUN apk add --no-cache ca-certificates git \
    && addgroup -S -g 65532 ur \
    && adduser -S -D -H -u 65532 -G ur -h /var/lib/ur -s /sbin/nologin ur \
    && install -d -o 65532 -g 65532 -m 0700 /var/lib/ur
COPY --chmod=0755 linux/${TARGETARCH}/ur /usr/local/bin/ur
ENV HOME=/var/lib/ur \
    XDG_STATE_HOME=/var/lib
USER 65532:65532
WORKDIR /var/lib/ur
VOLUME ["/var/lib/ur"]
LABEL org.opencontainers.image.title="ur" \
      org.opencontainers.image.description="The URnetwork ur CLI. State and keys in /var/lib/ur: mount a volume there. ur tun also needs --cap-add NET_ADMIN --device /dev/net/tun; ur mcp, sign-up and purchases need neither." \
      org.opencontainers.image.source="https://github.com/urnetwork/sidecar" \
      org.opencontainers.image.vendor="URnetwork" \
      network.ur.state="/var/lib/ur" \
      network.ur.tun="--cap-add NET_ADMIN --device /dev/net/tun"
ENTRYPOINT ["/usr/local/bin/ur"]
