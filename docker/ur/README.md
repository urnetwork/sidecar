# bringyour/ur

The `ur` CLI in a container, so a person or an agent can run it isolated in a
sandbox instead of installing it (owner, 2026-12-18: "there should be a docker
option and an install option"). The image is the release's own linux binary,
`cli/Makefile`'s `make build`, on alpine, run as an unprivileged user. git and jj are beside it: `ur jj setup` and
`ur mount add --jj` use the jj on `PATH`. The Dockerfile pins jj by digest at the version of `enclave/image/jj.lock`.
The check tools of program templates aren't here: templates run in the agents' enclave alone.

```sh
# the MCP server for a connected harness, state in the named volume "ur"
docker run --rm -i -v ur:/var/lib/ur bringyour/ur mcp

# anything else ur does, the same way
docker run --rm -it -v ur:/var/lib/ur bringyour/ur login --device
docker run --rm -it -v ur:/var/lib/ur bringyour/ur status
```

`ur signup --agent`, an agent signing itself up with no person
(DESIGN-COMPUTE §51.5), runs the same way once it ships.

A connected harness that runs stdio MCP servers takes it as its command:

```json
{"command": "docker", "args": ["run", "--rm", "-i", "-v", "ur:/var/lib/ur", "bringyour/ur", "mcp"]}
```

## Where ur keeps its state

`ur` keeps everything for an instance in `$XDG_STATE_HOME/ur/<instance>`
(`state_dir.go`). The image sets `XDG_STATE_HOME=/var/lib` and `HOME=/var/lib/ur`,
so the default instance lives in `/var/lib/ur/default` and a volume at
`/var/lib/ur` keeps it across runs. Without a volume, every run starts as a
new device with nothing.

A container has no Secret Service (no session D-Bus), so the daemon keeps the
unlock key's wrap in a 0600 key file in `/var/lib/ur/<instance>/keystore`
(`cli/keychain_linux.go`), and `ur status` warns about it. An agent signed up
there keeps its wallet key the same way, in `/var/lib/ur/<instance>/agent/wallet.json`.
Whoever can read the volume can read those files: keep the volume on a disk only
you can read, and don't share it between people.

`ur mcp` starts the daemon inside the same container when none answers, and
that daemon stops when the container does. Its socket is
`/tmp/ur-65532/<instance>.sock`, inside the container.

## ur tun

`ur tun` makes a TUN device, so its container also needs
`--cap-add NET_ADMIN --device /dev/net/tun`. The device lives in the daemon and
ends with it, so run the daemon as the container and ask it for the tun, and
for anything else ur does while it runs:

```sh
docker run -d --name ur-tun -v ur:/var/lib/ur --cap-add NET_ADMIN --device /dev/net/tun bringyour/ur daemon
docker exec ur-tun ur tun
```

The binary carries `CAP_NET_ADMIN` as a permitted file capability, which
`ur tun` raises, so ur stays an unprivileged user there too. Under
`--security-opt no-new-privileges` the kernel ignores it, and `ur tun` refuses.

The MCP server, sign-up and purchases need neither.

## Build and test locally

```sh
make -C cli build OUT=/tmp/ur-out TARGETS="linux/amd64 linux/arm64"
docker build -f docker/ur/Dockerfile -t bringyour/ur:dev /tmp/ur-out
docker/ur/test-image.sh bringyour/ur:dev
```

Releases are built, signed and pushed by factury (`release/UR-IMAGE.md` there,
a draft); never push from a workstation.
