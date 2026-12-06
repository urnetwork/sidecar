# Should a Delegation's row hold its key's 32-byte hash, as other rows do, or the whole 1,984-byte key?

**Answer (owner, 2026-12-03; ledger QD-1729).** 1 (the recommendation). Option 1, the recommendation, accepted by the orchestrator under the owner's standing acceptance (the owner was not asked): Keep field 9, but hold the key's hash: rename it `pubkey_sha256`. The whole key stays in the Delegation statement and is found by `delegation_id`, as any signed statement is. Why: Option 1. Name the design's mismatch in the report and let design-records write the new fence.

Track: sig-plan (sig-rows-config)   Milestone: M2   Blocks: nothing yet
Ids: §7.9's DelegationRow (field 9, pubkey); D-TEAM-44; owner decision 821 (a)

**Context.** Decision 821 says a record that held a 32-byte Ed25519 key now holds the new key's 32-byte hash. The design changed SidecarRow (field 16 is now `identity_key_sha256`) and BridgeState's rows. DelegationRow's fence still says `pubkey = 9` with the old comment, and the rows' byte budget (§8.8's 4 MiB) was the reason to hash. The whole key stays in the Delegation statement (Delegation.pubkey = 2). DelegationRow has at most a few hundred rows, so a whole key there would not break the budget, but then it would be the one row that breaks the rule.

**Options.**
1. Keep field 9, but hold the key's hash: rename it `pubkey_sha256`. The whole key stays in the Delegation statement and is found by `delegation_id`, as any signed statement is.
2. Hold the whole key (1,984 B), as the fence is written. Cost: 2 KB a row, and one row that does not follow the rule.

**Recommendation.** Option 1. Name the design's mismatch in the report and let design-records write the new fence.
