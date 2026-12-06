# SPLIT1 gate and planning supplement

This supplement accompanies the nine Git bundles and exact handoff ledger in [the parent transfer packet](../../README.md). It covers 110 tracks, comprising 66 Storage and 44 Signatures, under the 2026-12-05 transfer. Start with the [handoff](.stack/SPLIT1.md), [gates](.stack/GATES.md) and [archived holds](.stack/archive/split1/holds/README.md).

The family JSON files and individual files in `.stack/plan/split1-tracks/` preserve the current ledger records. The [coverage index](.stack/plan/SPLIT1-COVERAGE.json) maps 109 tracks to the earlier family source lists and marks `storage-tier-rule-island-reruns` as scheduler-only. Five rows changed between the historical lists and the current ledger. The [task ID inventory](.stack/plan/SPLIT1-TASK-IDS.json) records the three selected EVS tasks missing from the legacy DAG and EVS1 JSON. The pre-transfer hold notes preserve historical test scope and identify their original source files by digest.

## Install into a fresh sibling workspace

Import the nine bundles using the [parent transfer instructions](../../README.md). Run these commands from the cloned Sidecar main checkout that contains this supplement, with `/absolute/path/to/split1-workspace` replaced by the sibling workspace you prepared.

```sh
packet="$PWD/handoff/split1/supplement/stack"
workspace="/absolute/path/to/split1-workspace"
(
  set -eu
  cd "$packet"
  shasum -a 256 -c SHA256SUMS
  for repo in build config connect operator-core sdk server sidecar warp xops; do
    test -e "$workspace/$repo/.git"
  done
  umask 077
  mkdir -m 700 "$workspace/.stack"
  awk 'substr($0, 67, 7) == ".stack/" { print substr($0, 67) }' SHA256SUMS |
    while IFS= read -r path; do
      mkdir -p "$workspace/${path%/*}"
      cp -p "$path" "$workspace/$path"
    done
)
```

The directory creation stops the import if the receiving workspace already has a `.stack`. Use a fresh sibling workspace in that case. Resolve any interrupted installation before retrying. Gate scripts can be run from the installed tree after provisioning the additional source and test dependencies in the [gate guide](.stack/GATES.md). The import copies only checksum-listed `.stack` files. Use the [auxiliary checkout instructions](../AUXILIARY-CHECKOUTS.md) for the separately supplied source and `.stack/env.example.sh` for the local test environment.

Observe both archived holds, use the ledger's pinned starting refs and apply the latest owner decisions. An archived receipt documents its own inputs and leaves transfer prerequisites open until verified landing.
