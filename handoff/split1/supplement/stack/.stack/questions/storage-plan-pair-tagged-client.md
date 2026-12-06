# How does an island's holder refuse a client api lists as tagged at the pairing route, and tell an unadmitted agent from another member device?

**Answer (owner, 2026-12-01; ledger QD-1560).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: `GET /sidecar/identity?client_id=` gains `tagged`, read at the route and failing closed while api is unreachable (pairing is online anyway)
Track: storage-pair-route, storage-community-api   Milestone: M5   Blocks: the pairing route's tagged refusal
Ids: D-TEAM-42 ("refusing a client api lists as tagged"), §11.13.1's caller row, GET /sidecar/identity?client_id=

**Context.**
- Nothing in the root reads api's tagged flag.
- The holder must also tell an agent filing its own admission (the log's routes) from another member device (the
  pairing route alone).

**Options.**
1. `GET /sidecar/identity?client_id=` gains `tagged`, read at the route and failing closed while api is unreachable
   (pairing is online anyway) — one field on an existing route, a server change
2. The sockets service's verified peer carries the client kind — a sockets change for one check
3. Omit it, the comparison being the trust step — drops D-TEAM-42's refusal

**Recommendation.** Option 1.
