# Can a spent Community device reach its store's holder over a direct path, as §20.6 says, when §9.6's Find answers quota with no ticket?

**Answer (owner, 2026-12-01; ledger QD-1573).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: On `evs/store` Find answers a spent caller a ticket marked direct-only, and the dialer refuses a relayed path for it
Track: storage-socket-service, storage-socket   Milestone: M5   Blocks: a spent network's access to its own store
Ids: §20.6 (a spent device "reaches its store's holder ... only on a direct path"), §9.6's Find step 3, D-QUOTA-15

**Context.**
- Find refuses a spent network before any path is known, so no stream starts, direct or relayed.

**Options.**
1. On `evs/store` Find answers a spent caller a ticket marked direct-only, and the dialer refuses a relayed path for
   it — one ticket flag and a dialer rule
2. Spent devices reach no holder — against §20.6; a spent network's devices lose their own store
3. No spent check on evs/store — relayed bytes past the balance

**Recommendation.** Option 1.
