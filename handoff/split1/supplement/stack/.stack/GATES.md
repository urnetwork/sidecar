# SPLIT1 gate definitions

These definitions come from the sending workspace at handoff. Public copies derive the sibling workspace root from their own location under `.stack`. They keep the gate selectors, Git branching rules, timeouts and existing service attestation. The supplement’s `MANIFEST.json` records each original source's digest.

| Gate | Scope |
| --- | --- |
| `tools/landcheck <track>` | Tests Sidecar packages reached by the track in native and `sidecar_testhooks` modes, vets affected downstream modules, and runs `check/`. Applies the source's oversized-blob check and its shipped-code conditions for the vulnerability scan. |
| `tools/tip-check` | The whole Sidecar tip gate. Snapshots available sibling `sidecar` branches and runs `make check`, Server and SDK checks, and the MinIO audit when the relevant sibling is present. It writes a local result ledger and holds a local lock. Its continuous loop is for the integration owner. |
| `tools/lowgo` and `tools/test-time-factor` | Shared build/cache locations within this workspace, module-proxy and checksum enforcement, and the existing load-based test wait scaling. |
| `server-test.sh <server-worktree> <go test args>` | Direct Server tests with the worktree's `test-env.sh` and an explicitly provisioned private local test environment. |
| `tools/track-new`, `tools/track-sync`, `tools/track-land` | Creates isolated `sc/<track>` worktrees, merges `sidecar` into them and runs the merge/compile and fast-forward landing checks. Run landing only in the receiving private workspace. |

## Runtime requirements

- Use Bash, Git, Python 3, Make and Go 1.27.4. Use a Go toolchain on `PATH` or set `SPLIT1_GO_ROOT` to the directory containing `bin/go`. The default cache is `.stack/cache`. `SPLIT1_CACHE_DIR` can select another private absolute cache directory.
- The nine bundles supply pinned worktrees. [The module inventory](RUNTIME-DEPENDENCIES.json) derives extra `replace` targets from the exact bundle commits' `go.mod` files. Sidecar's four `landcheck` modules require the sibling replacements `glog`, `gvisor` and `quic-go`. The SDK and Server modules also declare `goidenticons`, `proxy` and `userwireguard`. Server declares `sn` and a nested replacement in it. Obtain and verify the approved source pins for these siblings before an end-to-end run.
- For the integrated gate, `tests` is a snapshot sibling when available. `minio` is needed to reach the MinIO-specific audit. `tip-check` expects a local `sidecar` branch in each snapshot sibling it uses. A successful run that skipped an unavailable sibling only covers the reported legs. A detached `sn` checkout needs a local `sidecar` branch at its verified transfer pin for `tip-check` to snapshot it.
- The Server test wrapper requires a locally created `.stack/env.sh`. Use [the template](env.example.sh) with an absolute, owned, physical private resource directory of mode 700 and distinct loopback endpoints for disposable PostgreSQL and Redis. The receiving workspace supplies its own test-only config and vault files. Let the pinned Server `test-env.sh` verify the test environment. Provision the expected service and command-line tooling for that script on the receiving platform.
- For special platform, size, shipped-code and fault gates, read the pinned Sidecar `Makefile`, `check/`, the scoped Storage/Signatures plans and `sidecartest/signbench` in the signature draft. The signature hold requires physical iOS and Windows browsers. Release-key ceremonies and production work stay with their owners.

## Detached snapshot siblings

After checking out the SN source documented in the supplement’s auxiliary-checkout guide, verify the detached HEAD and its local snapshot branch. The following commands preserve any existing local branch and refuse a mismatched pin. Run them with `workspace` set to the receiving sibling workspace.

```sh
sn_pin=817be98153e02c4c85f0da29745f5ae2dbaded8f
(
  set -eu
  test "$(git -C "$workspace/sn" rev-parse --verify HEAD)" = "$sn_pin"
  if git -C "$workspace/sn" show-ref --verify --quiet refs/heads/sidecar; then
    test "$(git -C "$workspace/sn" rev-parse --verify refs/heads/sidecar)" = "$sn_pin"
  else
    git -C "$workspace/sn" branch sidecar "$sn_pin"
  fi
)
```

The supplement preserves the sources and exact transfer scope. Reproducing the full gate also depends on the additional checkouts, local services, platform toolchains and evidence listed above. Historical receipts do not qualify a different set of commits.
