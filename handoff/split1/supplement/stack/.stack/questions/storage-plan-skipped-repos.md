# Does a repo the person skips in a migration stay usable at its source after the rest moves?

**Answer (owner, 2026-12-01; ledger QD-1572).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: It stays readable and writable at its source, the device routing that repo to the old store's holder (its own island, or the old holder while it lives), with the bar standing
Track: storage-migrate-engine, storage-moves   Milestone: M2   Blocks: what a skipped repo answers after the switch
Ids: §11.13.1's verify row ("nothing a person skipped is freed"), FS-133 (skip leaves the source's copy in the source, its bar standing until it is deleted there), D-EVS-80

**Context.**
- After a store's other repos move, devices switch to the destination; the design keeps the skipped copy but does not
  say whether it is read or written.

**Options.**
1. It stays readable and writable at its source, the device routing that repo to the old store's holder (its own
   island, or the old holder while it lives), with the bar standing — per-repo routing until it is moved or deleted
2. Frozen read-only — the person loses writes to a repo they chose to keep apart
3. Hidden until moved — the content seems lost

**Recommendation.** Option 1.
