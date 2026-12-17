# What shape does EvsStoreManifest's format 1 take, so a manifest of any store stays within the working set and freezes at M2?

**Answer (owner, 2026-12-01; ledger QD-1553).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: The signed body carries format 1, network_id, the Genesis's SHA-256, the export id, time, the log's tip, the repo list, and the SHA-256 and count of a separately written object list (one line per object: key, size, SHA-256, sorted by key), which the importer streams and hashes Why: It keeps every object's hash under the device's signature and streams in both directions.
Track: storage-export-import   Milestone: M2   Blocks: the export's manifest and the import's check
Ids: D-EVS-79, §11.13.1's export paragraph, D-PHASE-7, owner decisions 814 and 815, §11.15

**Context.**
- §11.13.1 describes the manifest as one §6 Signed holding per repo its refs and per object its key, size and SHA-256.
- A store of millions of objects makes that one signed message many MiB, held whole to sign and to verify, past
  §11.15's 4 MiB; and the format freezes with format 1 at M2.

**Options.**
1. The signed body carries format 1, network_id, the Genesis's SHA-256, the export id, time, the log's tip, the repo
   list, and the SHA-256 and count of a separately written object list (one line per object: key, size, SHA-256,
   sorted by key), which the importer streams and hashes — two files instead of one, and a design-records note
2. One signed message as written — unbounded memory, against owner decisions 814 and 815
3. Chunked signed manifests, one per N objects — more signatures and an ordering rule to freeze

**Recommendation.** Option 1. It keeps every object's hash under the device's signature and streams in both
directions.
