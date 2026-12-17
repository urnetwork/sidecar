# Which field number does ENC-M14-03's IndexerSet.enclave_id take, now that the owner's design fixes IndexerSet.store = 6 and IndexerRow.store = 7?

**Answer (owner, 2026-12-01; ledger QD-1551).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: **ENC-M14-03 takes the next free numbers:** `IndexerSet.enclave_id = 7`, and, if it also adds one to the row, `IndexerRow.enclave_id = 8`; store keeps 6 and 7 as fenced. Why: sent to enc-m14-01 now (before ENC-M14-03 edits config.proto): the owner's fenced numbers stand, and the compute plan's proposed one takes the next free field. The storage plan's wire track (storage-wire, .stack/plan/STORAGE-814.md) declares store at 6 and 7 after enc-m14-01 lands, unless design-merge-814 has declared them already.
Track: enc-m14-01 (ENC-M14-03, running in the mail slot's batch f52m); storage-wire after it   Milestone: M2 for store's reservation, M8 for the enclave platform (D-CPHASE-10)   Blocks: enc-m14-01's ENC-M14-03 commit; every storage track that reads IndexerSet.store
Ids: D-TEAM-35 (IndexerSet.store field 6, IndexerRow.store field 7; design/source/sections/07-TEAM.md:517-525 and :1163-1173 at 0903e6e8); .stack/plan/ENC.md:73 ("IndexerSet.enclave_id (proposed, field 6)"); QD-1243 (compute-plan-enc-readings: numbered in the order written); owner decision 816; D-ENC-19

**Context.**
- The owner's design (0903e6e8, not yet merged; design-merge-814 merges it) fences `bool store = 6` in
  `IndexerSet` and `bool store = 7` in `IndexerRow`: a Community network's store indexer, reserved at M2 and honored
  at M5.
- The compute plan, written before owner decision 816, proposes `IndexerSet.enclave_id` as field 6 for ENC-M14-03.
  DESIGN-COMPUTE.md gives enclave_id no number. enc-m14-01 has committed ENC-M14-01 and ENC-M14-02 (35aafc06) and has
  not yet touched config.proto, so nothing with field 6 has landed.
- If ENC-M14-03 lands enclave_id at 6, either the owner's fence or the enclave field must move after release, and
  wire_lock.json would hold the wrong one; `TestDeclarationsMatchTheirFences` reports a fenced field declared with
  another type at its number.

**Options.**
1. **ENC-M14-03 takes the next free numbers:** `IndexerSet.enclave_id = 7`, and, if it also adds one to the row,
   `IndexerRow.enclave_id = 8`; store keeps 6 and 7 as fenced. Cost: one line in ENC-M14-03's brief before it
   reaches config.proto; the readings note in testUnfencedFence names this question.
2. enclave_id keeps 6 and the owner's store moves to 7 and 8. Cost: changes a number the owner's design fences, which
   only design/source/ and build.sh may change, for a field the compute plan only proposed.
3. Hold ENC-M14-03 until design-merge-814 lands and declare both then. Cost: delays the running track for a number.

**Recommendation.** Option 1, sent to enc-m14-01 now (before ENC-M14-03 edits config.proto): the owner's fenced
numbers stand, and the compute plan's proposed one takes the next free field. The storage plan's wire track
(storage-wire, .stack/plan/STORAGE-814.md) declares store at 6 and 7 after enc-m14-01 lands, unless design-merge-814
has declared them already.
