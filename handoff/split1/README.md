# SPLIT1 transfer

This packet contains nine self-contained Git bundles at the handoff's pinned commits, plus the exact ownership ledger. The receiving developer owns the 110 Storage and Signatures tracks in SPLIT1.md.

The [SPLIT1 supplement](supplement/README.md) contains the pinned fork bundles, gate definitions, per-track plans and archived hold notes.

The [SDK UI sessions base update](sessions/README.md) carries the landed Sidecar and SDK revisions for `storage-record-v3-read`.

In a checkout of Sidecar main, fetch the bundle objects using Git LFS.

```sh
git lfs pull --include="handoff/split1/*.bundle" --exclude=""
cd handoff/split1
```

Verify the files before importing them.

```sh
shasum -a 256 -c SHA256SUMS
```

Clone every bundle into a new sibling checkout so the repository's local replacements resolve.

```sh
packet=$(pwd)
mkdir split1-workspace
cd split1-workspace
for repo in build config connect operator-core sdk server sidecar warp xops; do
  git clone --branch sidecar "$packet/$repo.bundle" "$repo" || exit
done
```

In an existing checkout, fetch into a new ref first to avoid replacing a working branch.

```sh
git -C sidecar fetch /path/to/packet/sidecar.bundle refs/heads/sidecar:refs/heads/split1-base
```

The Sidecar bundle also carries the two existing drafts as refs/heads/sc/sig-measure and refs/heads/sc/storage-log-sequencer. MANIFEST.json lists the exact commits, trees, refs, and bundle hashes. Use the receiving developer's usual private worktrees for changes. A transferred starting ref does not satisfy any unfinished prerequisite.
