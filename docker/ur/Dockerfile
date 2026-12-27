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

# jj's own release for this architecture, at the version of enclave/image/jj.lock (TestEvsJjImagePin): `ur jj setup` and
# `ur mount add --jj` run the jj on PATH, as git
FROM scratch AS jj-amd64
ADD --checksum=sha256:8b9f6a597d9c06a6e12cc4462438ce0b19c8bf493344423f8d66a099601ffd2e https://github.com/jj-vcs/jj/releases/download/v0.48.0/jj-v0.48.0-x86_64-unknown-linux-musl.tar.gz /jj.tar.gz
FROM scratch AS jj-arm64
ADD --checksum=sha256:70e76772b37f5ef6bab8f896958b9bff9c9ace880b7219f7ca22a31887603dd9 https://github.com/jj-vcs/jj/releases/download/v0.48.0/jj-v0.48.0-aarch64-unknown-linux-musl.tar.gz /jj.tar.gz
FROM jj-${TARGETARCH} AS jj

# ur runs as uid 65532, and Docker's --cap-add reaches a process that isn't root only through a capability on its
# binary. It is permitted alone (cap_net_admin=p), and ur tun raises it (cli/tun_linux.go): in effect from the start
# (=ep), the kernel would refuse to run ur at all in a container without NET_ADMIN. The stage copy below keeps it, and
# setcap's package stays in this stage.
# alpine:3.25, pinned by digest
FROM alpine@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS file-capability
ARG TARGETARCH
RUN apk add --no-cache libcap
COPY --chmod=0755 linux/${TARGETARCH}/ur /usr/local/bin/ur
RUN setcap cap_net_admin=p /usr/local/bin/ur

# alpine:3.25, pinned by digest
FROM alpine@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
# git: the daemon's git-backed clients look it up on PATH (cli/cmd_daemon.go)
RUN apk add --no-cache ca-certificates git \
    && addgroup -S -g 65532 ur \
    && adduser -S -D -H -u 65532 -G ur -h /var/lib/ur -s /sbin/nologin ur \
    && install -d -o 65532 -g 65532 -m 0700 /var/lib/ur
RUN --mount=type=bind,from=jj,target=/jj install -d /usr/share/licenses/jj \
    && tar -xzf /jj/jj.tar.gz -C /usr/local/bin ./jj \
    && tar -xzf /jj/jj.tar.gz -C /usr/share/licenses/jj ./LICENSE \
    && chown 0:0 /usr/local/bin/jj /usr/share/licenses/jj/LICENSE
COPY --from=file-capability /usr/local/bin/ur /usr/local/bin/ur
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
