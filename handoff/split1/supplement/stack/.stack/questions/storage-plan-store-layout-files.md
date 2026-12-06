# Which control files does a local store hold beside its objects, and what does a failed directory sync do?

**Answer (owner, 2026-12-01; ledger QD-1574).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: Top-level `lock`, `.tmp/` and `sequence` beside `format` and `migrate/` (every object key holds a `/` and starts with a family, so none collides), and a directory sync that fails after its rename poisons the store, every call failing until it is reopened
Track: storage-backend   Milestone: M2   Blocks: the store layout, which freezes with store format 1
Ids: §11.13.1's backend and layout rows, §11.10's push-sequence ceiling ("in the store"), D-EVS-72, FI-31

**Context.**
- The layout row names `format` and `migrate/` beside the keys, and the backend row a lock file and synced temporary
  files, without names; §11.10 keeps the push sequence's ceiling in the store.
- A rename followed by a failed directory sync cannot "commit nothing": the rename may or may not survive a power cut.

**Options.**
1. Top-level `lock`, `.tmp/` and `sequence` beside `format` and `migrate/` (every object key holds a `/` and starts
   with a family, so none collides), and a directory sync that fails after its rename poisons the store, every call
   failing until it is reopened — three names the layout row gains
2. An `objects/` subdirectory for the keys — a deeper path against darwin's 1,024-byte PATH_MAX, with idx/'s keys up
   to 956 bytes
3. Answer unknown and carry on after a failed directory sync — a write reported unknown may vanish later (fsyncgate)

**Recommendation.** Option 1.
