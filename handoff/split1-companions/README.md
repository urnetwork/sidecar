# SPLIT1 companion handoff

The accepted Sidecar merge and its fixes are on `urnetwork/sidecar:sidecar`. This directory preserves the companion pins and original reconciliation records for the 91 landed and 19 pending tracks.

| Repository | Fetchable ref | Full commit ID |
|---|---|---|
| `git@github.com:urnetwork/connect.git` | `refs/heads/split1/sidecar-20261213` | `e94f6a0fe79e3a5e5772452727dde16c2259cb67` |
| `git@github.com:urnetwork/operator-core.git` | `refs/heads/split1/sidecar-20261213` | `aa40c0efd2d687f16ae680fa71cc17b47173dca7` |

In the corresponding clone, fetch the pinned branch with `git fetch origin refs/heads/split1/sidecar-20261213` and compare `git rev-parse FETCH_HEAD` with the table. The complete Operator Core bundle is included for offline transfer and exposes `refs/heads/sidecar`. Fetch Connect from its Git pin above. The original Connect bundle is available on the split host at `/mnt/data/urnetwork/split1/merge-handoff/companion-pins/connect.bundle`.

`SHA256SUMS` covers the shipped archive and binary bundle plus the readable records. `BUNDLE-SHA256SUMS` preserves the manifest for the original export, including the separately hosted Connect bundle. `landed-full-commits.tsv` reconciles 128 original transaction rows with 12 earlier landing rows described in the notes. All 140 full commit IDs are ancestors of their final split pins.
