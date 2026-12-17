# SPLIT1 fork supplement

These bundles supply the two fork checkouts used by the original SPLIT1 packet's local Go replacements. Place them beside the nine existing checkouts. The pinned Connect and Server commits resolve both forks as siblings. Sidecar also resolves gVisor as a sibling.

| Checkout | Bundle ref | Commit | Applies to |
| --- | --- | --- | --- |
| quic-go | `sidecar` | `dea870c3e5e6f20e98f0ff2ba38c06d877d1e521` | Pinned Server and Connect. This is the quic-go revision in the Server source lock. |
| gvisor | `sidecar` | `7c36ce1ab34e9d66e196d4cc99febb65b7d96419` | SPLIT1 workspace. Supplies `tcp.Endpoint.EnableCarrierPacing` for the transferred Connect commit `0e5e9d6c95c92bd401dee6dc1af8f2c01084dd6e`. |
| gvisor | `canonical-build-lock` | `ea2498a59c73d9f1b6d5b3f32d8a9b20b36506ee` | Canonical build source graph. Pinned in `server/local/source-graph/lock.yml` and the Build repository's gVisor gitlink. Use it with the other commits in the Server lock. |

From this packet directory, verify the bundle hashes. Then clone the two forks into the workspace that holds the original nine checkouts.

```sh
shasum -a 256 -c FORK-SHA256SUMS
fork_packet=$(pwd)
cd /path/to/split1-workspace
git clone --branch sidecar "$fork_packet/quic-go.bundle" quic-go
git clone --branch sidecar "$fork_packet/gvisor.bundle" gvisor
```

The new gVisor checkout exposes the canonical build pin as `refs/remotes/origin/canonical-build-lock`. In existing checkouts, fetch the refs into fresh local branches.

```sh
git -C quic-go fetch "$fork_packet/quic-go.bundle" refs/heads/sidecar:refs/heads/split1-base
git -C gvisor fetch "$fork_packet/gvisor.bundle" \
  refs/heads/sidecar:refs/heads/split1-base \
  refs/heads/canonical-build-lock:refs/heads/split1-canonical-build-lock
```

Both bundles contain the tracked files and Git history reachable at their listed refs. `FORK-MANIFEST.json` records the exact commits, trees, file sizes and SHA-256 hashes. The bundles are made from public repository history. [quic-go](https://github.com/urnetwork/quic-go) · [gVisor](https://github.com/urnetwork/gvisor)
