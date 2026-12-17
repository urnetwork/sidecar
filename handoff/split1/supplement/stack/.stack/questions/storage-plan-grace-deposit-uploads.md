# How does evs class a deposit's segment upload in a lapse's grace, when an upload names only a push id?

**Answer (owner, 2026-12-01; ledger QD-1548).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: Pass segment uploads into mail repos within the lapse's room, refuse a non-deposit push at step 5c, and let GC take orphaned segments
Track: storage-grace-evs   Milestone: M2   Blocks: a lapse's large mail
Ids: D-QUOTA-17, D-QUOTA-19, D-MAIL-21, §11.8's upload route, owner decision 688 (receivers deposit by write)

**Context.**
- Mail deposits upload their segments before their push; the upload route knows the repo but not that the push will be
  a deposit.

**Options.**
1. Pass segment uploads into mail repos within the lapse's room, refuse a non-deposit push at step 5c, and let GC take
   orphaned segments — a refused writer can leave orphans until GC
2. Pass deposit-only tokens alone — breaks receivers that deposit by write
3. A deposit flag on the upload and its receipt — changes format 1's route and receipt

**Recommendation.** Option 1.
