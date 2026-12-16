# Go regexp execution source

Go 1.27.4 supplies the ordered sparse-queue executor adapted in the Sidecar root's rg_pattern_exec.go. The verbatim source beside this note is src/regexp/exec.go, identified by SHA-256 5b6b8516900648fdd657d7fc464b7c51bd358012fa632aa5e73a4daa9831df74. LICENSE and PATENTS are the unchanged files from that toolchain.

The adaptation keeps the ordered NFA and one thread per instruction at a given input position. It lowers Go regexp/syntax instructions to byte transitions for valid UTF-8 and scoped byte classes. It evaluates Rust boundary predicates on the unmodified bytes and reports whole-match offsets. The unused standard-library one-pass, bit-state and capture-vector code stay in the upstream snapshot. The Sidecar matcher uses the Go standard library for syntax compilation and adds no Go module dependency.

The compiled copy stays in the root package to preserve Sidecar's package layering and to move with the module when release tooling creates its versioned directory. The root NOTICE includes the upstream BSD terms for binary release packages.

The matcher uses Go's Unicode 17.0.0 tables and supplemental property data from the Unicode 17.0.0 Character Database. The regex-syntax 0.8.11 tables pinned by ripgrep 15.2.0 define the accepted property names and aliases. The [supplemental catalog provenance](../rg-unicode17/URNETWORK.md) records the sources, generation and licenses.

## Remaining qualification

Use characters assigned by both Unicode versions in the named-property differential tests. Compare the default size boundaries and ordered output with ripgrep 15.2.0 as documented in DESIGN-COMPUTE §32.4.

The diagnostic currently reports a typed reason and original byte offset. An exact renderer needs Rust's source spans and observed stderr for malformed patterns, multiple pattern operands, invalid byte escapes and compile-size failures. The matcher also needs differential checks for smart case over several operands, empty matches near invalid bytes, inline ASCII scopes, and multiline selection and counts. The source fixtures exercise these boundaries locally when run. They do not carry reference bytes.
