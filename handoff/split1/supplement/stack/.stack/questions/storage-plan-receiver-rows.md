# May api keep rows naming a Community network's mail receiver (mail_host_key.receiver_sidecar_id and {mxr_}'s receiver ids), given the design's "no row naming the holder or the receiver"?

**Answer (owner, 2026-12-01; ledger QD-1565).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: Keep them: they are the edges' routing and key state, refreshed from live registrations, not a record of who holds the store; amend the "no row" text to name mail_network
Track: storage-mail-receiver   Milestone: M7   Blocks: the schema guard's Community clause
Ids: owner decision 816's answer 23, STORAGE-HANDOFF.md section 4, FS-149's schema clause, §15.5

**Context.**
- The edges route mail and keep host keys by these rows today; the design removes api's receiver row
  (mail_network.receiver_sidecar_id), but these remain.

**Options.**
1. Keep them: they are the edges' routing and key state, refreshed from live registrations, not a record of who holds
   the store; amend the "no row" text to name mail_network — a design-records note
2. Remove them and route by the listeners list alone — an edge rework at M7
3. Keep them for Pro and Team only — Community mail has no host key at the edge

**Recommendation.** Option 1.
