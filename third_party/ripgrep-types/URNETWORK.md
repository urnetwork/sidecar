# Bundled ripgrep file types

`rg_type_defaults.json` contains the default file-type definitions from ripgrep 15.2.0. The annotated tag `6ec72defacfb042f203ca0b4bf2513a0a5505a7e` points to commit `e89fff89ac9af12e8d4ce9d5fd07beb408ca730f` and tree `c743701524f65f036cf174d6551918be7dfc0d40`. The source archive members matched the Git blob hashes in that verified tree before extraction. [Pinned upstream source](https://github.com/BurntSushi/ripgrep/tree/e89fff89ac9af12e8d4ce9d5fd07beb408ca730f/crates/ignore)

| Artifact | SHA-256 |
|---|---|
| ripgrep-15.2.0-source.tar.gz | af40d0f4cb7a55994906c009a7ba865047f0d487c95bceb8db59ffc4f2173d20 |
| crates/ignore/src/default_types.rs | 7ed94507d800e77a98795fe0c50e1a05a16612d71bacfbb287fc3930bcc10ba9 |
| crates/ignore/src/types.rs | a8d515917dbcf21f6d92f42d9dacb75013a71c91394dfd68677c5d1c15cda706 |
| crates/ignore/src/dir.rs | eba78b3b22cfeeb8847a1daa6055ac6bd137262c827626f431ff4a13a8c260ba |
| crates/ignore/src/pathutil.rs | d0fb48f0ff1d2e0ff0462bf7b8ee80f7133f2fffaac299bef966b821ee42f442 |
| crates/ignore/LICENSE-MIT | 0f96a83840e146e43c0ec96a22ec1f392e0680e6c1226e6f3ba87e0740af850f |
| rg_type_defaults.json | decc1a3869309c7a7ed461189ed6cf80a4df8d5047d2940d56c4f072876e0a5d |

The extraction copies each Rust `DEFAULT_TYPES` pair into a JSON object with `names` and `globs` arrays. It preserves the order, aliases, glob spelling and repeated globs of all 219 rows. The JSON is beside the Go consumer so both move into the versioned module during packaging.

The table is copyright (c) 2015 Andrew Gallant and is distributed under the unchanged MIT license in `LICENSE-MIT`. The root NOTICE and SDK attribution catalog need to list the table when file-type selection ships in the native Harness.
