# What do budget raises (record kind 21) do on Community, where the broker reads no budgets?

**Answer (owner, 2026-12-01; ledger QD-1544).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: The raise route answers refused on Community, the devices' compute block binding instead
Track: storage-compute-broker   Milestone: M12a's surfaces on Community   Blocks: the budget-raise route on Community
Ids: D-CACL-9, DESIGN-COMPUTE.md §16.5

**Context.**
- On Community the broker enforces the balance and 16.5's default budgets by sidecar and agent id; a kind-21 raise has
  no projected budget to raise and no gate checks its decision.

**Options.**
1. The raise route answers refused on Community, the devices' compute block binding instead — a person raises a budget
   in the compute block, not by request
2. Accept raises up to the defaults — a rule the design does not state
3. Store raises at api — a Community policy row at api, against owner decision 816

**Recommendation.** Option 1.
