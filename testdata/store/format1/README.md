# The golden store, format 1

`network/` is a local store as store format 1 writes it (DESIGN.md §11.13.1, D-EVS-72; owner decision 816). A Community
network's store is its only copy, so every later release must open this one (§22.9, §22.10).

`storage_backend_golden_ext_test.go` uses it twice:

- `TestStorageBackendOpensTheGoldenStore` opens a copy and reads every object, its time and its metadata.
- `TestStorageBackendWritesTheGoldenStore` writes the same objects and compares every byte.

What it holds:

- `format`, which names the format: `ur store format 1`.
- `sequence` and `migrate/`, the control files.
- One object for each key family of §11.8 and §10.6, one file a key. Two gkm wraps show the one character a file name
  spells differently: `s:` and `d:` are `s%3a` and `d%3a`.

The layout of a file is at the top of `storage_format.go`. All ids and bytes here are made up.

The backend keeps its live process lock and recovery files beside the stored data. The golden comparison ignores
`lock` and `.tmp/intent-layout`, which the backend creates when it opens the store.

Until store format 1 freezes, at M2's exit, `SIDECAR_REGENERATE_STORE_GOLDEN=1` rewrites `network/`:

    SIDECAR_REGENERATE_STORE_GOLDEN=1 go test -run '^TestStorageBackendWritesTheGoldenStore$' .

After the freeze it is never rewritten. A change of format adds a directory beside this one.
