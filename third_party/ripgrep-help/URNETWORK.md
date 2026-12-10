# Bundled ripgrep help

The help bodies in the Sidecar root come from the official ripgrep 15.2.0 release, revision e89fff89ac. The archive is the Darwin arm64 release asset. Its SHA-256 matched both the publisher's checksum file and the release asset metadata before the binary was extracted. [Official release](https://github.com/BurntSushi/ripgrep/releases/tag/15.2.0)

| Artifact | SHA-256 |
|---|---|
| ripgrep-15.2.0-aarch64-apple-darwin.tar.gz | 3750b2e93f37e0c692657da574d7019a101c0084da05a790c83fd335bad973e4 |
| Archive checksum file | 6548307715b72f409e4a2667fb1fc435822a2561a27445971b0925183313ebad |
| Extracted executable | a326a1fb48074202e9ad41e4cd1e389eeea372c8c6f7d7e80da81176d5d9430e |
| Raw output of -h | 8cf7b5daab22ff81a183f6be517f70d0dc166139b8b89d9b96abcaedcf5bce9c |
| Raw output of --help | 537946d556964600879c6290f6d9efa4010e11872d6185f5ebf039f0cfc4e92b |
| rg_help_short.txt | 807c2af9faba11929305e8a8511c5cbaee6cd72bd20648f973a34c3cadebdb6d |
| rg_help_long.txt | ae398bffe7922bff44ff184403bfcb6c7738f6be34ff82d133759badaf3f1d6f |

Two capture runs used separate empty home directories and synthetic working directories, the C locale, redirected streams, and a sandbox that denied network and project file access. Both forms returned status zero and empty stderr. The stdout bytes agreed between the runs.

Filtering keeps the M11 option entries in their upstream order, including their headings and indentation. It drops empty groups, usage forms for unavailable operations, and long-help references to deferred flags, terminal defaults, and ripgrep-specific memory mapping. It trims and reflows sentences where those references share a paragraph with supported behavior. The UR text explains how to pass arguments and name paths, and describes the read budget and untrusted-result opt-in. The short and long bodies have the same checked option set.

The Go module embeds the two root-level text files and supplies the UR release in the first line. Their root placement keeps them beside the parser when release tooling moves the Go module into its version directory. The executable served only as an oracle for the capture. Its MIT license is preserved unchanged in LICENSE-MIT and reproduced in the root NOTICE that ships with UR release packages.
