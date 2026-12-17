# How does an MCP write name a queued change as its base?

**Answer (owner, 2026-12-01; ledger QD-1554).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: An additive `base_queue_id` beside `base_version`
Track: storage-mcp-community   Milestone: M5   Blocks: writes behind a queued write
Ids: D-MCP-36, §16.5's evs_write (base_version is numeric)

**Context.**
- D-MCP-36 lets a later write build on a queued one; `base_version` is numeric, and a `queued:<id>` string would break
  strict clients.

**Options.**
1. An additive `base_queue_id` beside `base_version` — one optional field
2. A union type for `base_version` — strict clients break
3. No writes behind a queued one — an agent waits for the holder

**Recommendation.** Option 1.
