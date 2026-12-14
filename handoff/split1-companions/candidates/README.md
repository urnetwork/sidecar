# Tested candidate snapshots and evidence

Fetch these source snapshots from `urnetwork/sidecar`. The short IDs used in the handoff are Git **tree** IDs. Each new snapshot commit has the exact tree that was tested. Its parent is the accepted split checkpoint for transport. Inspect or replay the scoped deltas for review. The snapshot commits do not establish landing or replace the current integrated branch.

| Candidate | Ref | Tested tree |
|---|---|---|
| T47 RECORD Community | `refs/heads/split1/t47-record-community-tested` | `a2ff617802952c23bb511a345f3c746703cbc12b` |
| T52 MCP Community | `refs/heads/split1/t52-mcp-community-tested` | `8ecf3cbe56bd1276540f246008b819cef4e43859` |
| T56 Compute History | `refs/heads/split1/t56-compute-history-tested` | `3b639e0554039990e28cbe9981fce0ee64ff00a8` |

Verify the archive checksums with `sha256sum -c SHA256SUMS`. The [snapshot manifest](tested-snapshots.json) records the full transport commit IDs. After fetching a ref, `git rev-parse 'FETCH_HEAD^{tree}'` yields the tested tree.

- **T47** includes the sealed Close source packet and runtime receipt, earlier native and cross-build receipts, paused drafts, and the source-only deferred memory fixture. The final Close receipt covers focused runs in both native profiles. Full landing, production activation and the 4 MiB target remain open.
- **T52** includes the scoped patches and exact native receipts. This opt-in holder-side observation supplies local evidence. Cross-endpoint attribution remains open.
- **T56** includes the scoped patch, projections and exact focused native receipts, including Compute coverage. The external program continuation prerequisite remains open.

The original receipts preserve their split-host paths and dependency fingerprints. The top-level candidate refs capture Sidecar source. Check the individual receipt for the companion pins used by its tests.

## Remaining companion pins

Fetch `refs/heads/split1/sidecar-20261213` from each corresponding `git@github.com:urnetwork/<repository>.git`.

| Repository | Full commit ID |
|---|---|
| sdk | `284230a715e744f09517fd0779fc903077d45500` |
| server | `0636d27be026b6bf8d5e6b05fc9e864173532061` |
| warp | `6116601de967e9ab5b7ea6fe273c9096566d8eeb` |
| build | `a6e3b9a95f6e5e8d474ff976759c8c8452a2527b` |
| xops | `1eac2029f758ec710bf027b31dbc064d6a637f8f` |
| config | `00420d21dd159833c78d01cfb30c93018dac36aa` |

## Recovery ledger

`sig-switch-recovery` landed Sidecar commit `ae56062e3db10d46c248704d892689ff4a358840`. The Server track ref `sc/sig-switch-recovery` points to `c57baa027813a80b76a6ce39102044ec3c586c2e`, the existing `sig-switch-forward` Server landing. Server was part of the dependency and verification scope. Recovery added no distinct Server commit.
