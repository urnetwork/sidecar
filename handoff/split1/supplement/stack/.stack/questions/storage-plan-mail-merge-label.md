# How is a mailbox message merged from another store labeled, given its evidence names another receiver and its trailer was consumed?

**Answer (owner, 2026-12-01; ledger QD-1552).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: Carry the source IndexEntry on a merge-only ref and mark the message merged, its labels kept
Track: storage-mail-merge-grace   Milestone: M7   Blocks: the mail merge
Ids: §11.12's mail merge row, §15.7, MAIL-FORMAT.md's IndexEntry

**Context.**
- A merged message is deposited into the destination and ingested there, but its reception evidence belongs to the
  source's receiver.

**Options.**
1. Carry the source IndexEntry on a merge-only ref and mark the message merged, its labels kept — a MAIL-FORMAT.md
   note and one flag
2. Relabel it "opportunistic, evidence unavailable" — a message the person trusted reads as unauthenticated
3. Re-derive the labels at the destination — the evidence is gone

**Recommendation.** Option 1.
