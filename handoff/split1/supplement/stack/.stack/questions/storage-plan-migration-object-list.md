# What does the migration's list route list, so a destination's objects can be checked against the source's across stores?

**Answer (owner, 2026-12-01; ledger QD-1558).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: Logical keys in the mirror layout's names (stmt, rec, seg, slot, pmap, reseed), each hashed as served
Track: storage-migrate-routes, storage-migrate-engine   Milestone: M2   Blocks: the migration's verify step
Ids: §11.12's list route, §11.13.1's verify row, operator-core/blobs.go:226 (BlobInfo carries no SHA-256)

**Context.**
- Physical batch keys differ between the hosted and a local store, and the hosted backend's BlobInfo carries no
  SHA-256 (only pb/ and pack/ PUTs carry a checksum).

**Options.**
1. Logical keys in the mirror layout's names (stmt, rec, seg, slot, pmap, reseed), each hashed as served — one extra
   read per object on each side
2. A SHA-256 stored on every PUT — a backend format change
3. Sizes alone — a corrupt object verifies

**Recommendation.** Option 1.
