# Which milestone governs where the storage design's phasing texts disagree?

**Answer (owner, 2026-12-01; ledger QD-1562).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: Follow §23.4, §23.6 and each section's phasing (STORAGE-HANDOFF.md says the design wins), and gate FS-129's wake clause at M8-out in the catalog through design-records
Track: storage-mcp-community, storage-mail-receiver, storage-mail-remote, storage-hints-wake, storage-listeners-community, storage-fault-catalog   Milestone: M5, M7, M8, M13a   Blocks: nothing now; the gates the catalog holds
Ids: STORAGE-HANDOFF.md sections 1 and 5; §23.4; §23.6; §15.17; §16.18; §6.15; §9.17; D-PHASE-15; FS-129; FS-137; FS-148

**Context.**
- Paired mail: STORAGE-HANDOFF.md puts reads at M8 and sends at M9; §23.4's M7 row, §15.17 and FS-148 put a daemon's
  paired reads and same-network sends at M7.
- MCP: STORAGE-HANDOFF.md lists the offline answers under M8; §16.18 puts the store field and island approvals at M2
  and the offline and queued answers at M5.
- D-ACL-28's listeners session: STORAGE-HANDOFF.md section 5.2 puts it at M5; D-PHASE-15, §8's phasing and FS-148 put
  it at M13a, and it needs LSTN's live ask.
- FS-129 is gated at M5-out but asserts a phone woken through POST /sidecar/hint, which §6.15 and §9.17 land at M8;
  FS-137 gates deposits at M9-out while §15.17 puts same-network delivery at M7.

**Options.**
1. Follow §23.4, §23.6 and each section's phasing (STORAGE-HANDOFF.md says the design wins), and gate FS-129's wake
   clause at M8-out in the catalog through design-records — the handoff's summary lines read as superseded
2. Follow STORAGE-HANDOFF.md's milestones — §23.6's gate map and the catalog tests disagree with the build
3. Ask the owner item by item — holds nothing now, but each gate's report waits

**Recommendation.** Option 1.
