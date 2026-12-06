# SPLIT1 SDK UI sessions base

Use this update to start `storage-record-v3-read` from the landed SDK UI sessions changes. The landed order for `sidecar/session_reader.go` is `sdk-ui-sessions` followed by `storage-record-v3-read`.

Keep this packet in a separate directory from the original SPLIT1 transfer. These incremental bundles require the original `sidecar.bundle` and `sdk.bundle` to have been imported into your sibling checkouts first. `MANIFEST.json` records the prerequisite and target commits, trees, and bundle checksums.

From the root of the workspace with the original `sidecar` and `sdk` checkouts, set `packet` to the absolute path to this update. The commands verify both bundles, then create `split1-sessions-base` in each repository. A destination ref must be free for Git to create it.

```sh
(
  set -eu
  packet=/absolute/path/to/sessions
  ref=refs/heads/split1-sessions-base

  (cd "$packet" && shasum -a 256 -c SHA256SUMS)
  git -C sidecar bundle verify "$packet/sidecar.bundle"
  git -C sdk bundle verify "$packet/sdk.bundle"

  git -C sidecar fetch --no-tags --no-write-fetch-head --refmap= "$packet/sidecar.bundle" "$ref"
  git -C sidecar update-ref "$ref" 0a06323f66309dc4ef1aaf7f407ee406327a6ae6 ""

  git -C sdk fetch --no-tags --no-write-fetch-head --refmap= "$packet/sdk.bundle" "$ref"
  git -C sdk update-ref "$ref" 70864ceb13b62489d6c801dc499af29b20aa8f3a ""
)
```

Base your private `sc/storage-record-v3-read` worktree on the new Sidecar ref and pair it with the new SDK ref. See `SPLIT1.md` in the original packet for the track's other prerequisites and qualification requirements.
