# In a bridge share's pin, is the key field called share_key_sha256 or share_public_key?

**Answer (owner, 2026-12-03; ledger QD-1730).** 1 (the recommendation). Option 1, the recommendation, accepted by the orchestrator under the owner's standing acceptance (the owner was not asked): Follow the fence: field 3 is the key's hash, named `share_key_sha256`, and the full key is fetched by hash (from the Signed's public_key). Why: Option 1, and tell design-records to fix the prose.

Track: sig-plan (sig-links)   Milestone: M2   Blocks: nothing yet
Ids: §17.9's share pins; BridgeShareGrant field 3 (17-BRIDGE fence); owner decision 821

**Context.** The fence for BridgeShareGrant in §17 says `share_key_sha256 = 3` (the key's hash, 32 B). The prose right below it, "share pins", still lists `BridgeShareGrant{share_id = 1, grant_id = 2, share_public_key = 3, ...`. They name different things. The fence is the one the code reads.

**Options.**
1. Follow the fence: field 3 is the key's hash, named `share_key_sha256`, and the full key is fetched by hash (from the Signed's public_key).
2. Follow the prose: field 3 holds the whole key.

**Recommendation.** Option 1, and tell design-records to fix the prose.
