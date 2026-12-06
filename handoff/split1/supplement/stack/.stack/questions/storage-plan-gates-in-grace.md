# How do gates learn that a network in a downgrade's grace is Community while its head row stands?

**Answer (owner, 2026-12-01; ledger QD-1546).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: `GetNetworkAclHeads` leaves out networks whose grace kind is set (up to the detector's lag, failing closed), plus api's positive `local_store` marker on the internal route
Track: storage-community-gates, storage-community-api   Milestone: M2   Blocks: the contract, peers and share gates in a grace
Ids: D-OPS-23 (network_acl_head kept through the grace), §8.9 (api's last state for evs's and gkm's gates alone), FI-34

**Context.**
- In a grace api's log is frozen at its tip, and only evs's and gkm's gates on the hosted copies judge it.
- The contract, peers and share gates skip only networks with no head row, so they would keep enforcing the stale
  policy.

**Options.**
1. `GetNetworkAclHeads` leaves out networks whose grace kind is set (up to the detector's lag, failing closed), plus
   api's positive `local_store` marker on the internal route — a join on the heads read
2. A new network_acl_head column — a §2.8 row, where v78 adds none
3. Keep enforcing the stale policy in the grace — against FI-34's "server gates enforce a network's policy exactly
   while api sequences its log"

**Recommendation.** Option 1.
