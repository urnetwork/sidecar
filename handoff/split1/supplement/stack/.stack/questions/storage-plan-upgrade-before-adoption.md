# Which rules apply to a network that has upgraded but whose first migration api has not yet adopted?

**Answer (owner, 2026-12-01; ledger QD-1578).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: Community's rules (exchange, gates, enrollment) apply while api holds no entry 0 and the network has Community-enrolled sidecars (`model.NetworkLogLocal`)
Track: storage-log-adopt-server, storage-community-api   Milestone: M2   Blocks: the exchange, the gates and enrollment in that window
Ids: D-EVS-80 ("until the first migration seeds it api takes no base 1 for the network ... devices keep using their local stores"), D-TEAM-38, §8.9

**Context.**
- "Every Community rule is conditioned on the tier", but after an upgrade the tier reads pro while api holds no log.
- Pro's rules would mint no sockets token without a projection, so the local stores devices still use would become
  unreachable.

**Options.**
1. Community's rules (exchange, gates, enrollment) apply while api holds no entry 0 and the network has
   Community-enrolled sidecars (`model.NetworkLogLocal`) — a second condition beside the tier
2. Pro's rules at once — devices lose reach to their stores until the move
3. Delay the tier change until the adoption — billing and limits lag the payment

**Recommendation.** Option 1.
