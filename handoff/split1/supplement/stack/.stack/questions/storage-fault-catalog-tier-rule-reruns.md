# Which track writes the Community reruns of eight older fault rows, and does each rerun stay a catalog case of its own?

**Answer (owner, 2026-12-03; ledger QD-1751).** 1 (the recommendation). Option 1, the recommendation, accepted by the orchestrator under the owner's standing acceptance (the owner was not asked): Keep the ten cases, and add one track that writes them on an island (after storage-log-sequencer and storage-island-genesis), with the network store's runs added by the M5 tracks — one more M2 track Why: Option 1. It is the only one where a rerun nobody wrote reads missing, row by row, and it keeps FS-98's gate where the rule puts it.
Track: storage-fault-catalog   Milestone: M2 (FS-98's at M3)   Blocks: nothing now; M2's and M3's gates read the reruns missing until a track writes them
Ids: §22.8's tier rule, D-TEST-19, FI-34, FS-14, FS-16 to FS-19, FS-98, FS-102, FS-124, §22.17's M2 line ("the tier rule's runs")

**Context.**
- §22.8's tier rule says parts of eight older rows must run again on a Community network's store, from M2 (FS-98's at
  M3's exit). They are the parts that name api as the authorization log's checker or sequencer. In the rerun the store's
  holder stands in for api.
- The catalog had no entry for these reruns. A gate would have read FS-14, say, as passed on its hosted run alone.
- The catalog now has a case named `community` on each of the eight rows, at the rule's gate. FS-102 and FS-124 also
  have `community-forged`, on T2, for the part where the holder lies. That is ten cases. Each reads missing until a
  builder covers it.
- No track in STORAGE-814.md writes these schedules. storage-log-sequencer (T7) covers the admission suite alone, not
  the FS rows. T14 and T31 name the rule for their own tests.
- The rule says "a Community network store". §22.7 says the admission suite reruns on a network store and on an island.
  A network store exists only from M5, so M2's reruns can only be on an island.

**Options.**
1. Keep the ten cases, and add one track that writes them on an island (after storage-log-sequencer and
   storage-island-genesis), with the network store's runs added by the M5 tracks — one more M2 track
2. Drop the cases and write the reruns as registered clauses of the rows' present cases — smaller catalog, but a clause
   nobody registers is invisible, so a gate can read a row passed with no rerun
3. Drop the cases and add one M2 gate item for all the reruns — one line, but no row-by-row report, and FS-98's own gate
   at M3 is lost

**Recommendation.** Option 1. It is the only one where a rerun nobody wrote reads missing, row by row, and it keeps
FS-98's gate where the rule puts it.
