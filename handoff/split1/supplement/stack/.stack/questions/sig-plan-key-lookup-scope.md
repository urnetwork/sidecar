# Where does GET /sidecar/signing-key/<hash> look for a key, and may the server use no new column?

**Answer (owner, 2026-12-03; ledger QD-1735).** 1 (the recommendation). Option 1, the recommendation, accepted by the orchestrator under the owner's standing acceptance (the owner was not asked): Look only at the caller's network: the identity rows first (compute each key's hash over the network's rows and bindings in the request, at most a few thousand), then the network's own base and statement objects. A per-process cache (no storage) keeps the answers. Unknown: 404. Why: Option 1.

Track: sig-plan (sig-keys-server)   Milestone: M2   Blocks: nothing yet
Ids: §5.15, D-TEAM-44; metadata_list.yml v79 (no table, column or Redis family); owner decision 821

**Context.** The new route answers a whole key by its hash, "a signing key some admission, binding or base of that network names". Metadata v79 says the change adds no table, column or Redis family, so the server cannot store the hash in an index.

**Options.**
1. Look only at the caller's network: the identity rows first (compute each key's hash over the network's rows and bindings in the request, at most a few thousand), then the network's own base and statement objects. A per-process cache (no storage) keeps the answers. Unknown: 404.
2. Add a hash column to sidecar_identity (needs a §2.8 row). Cost: breaks the "no column" rule.
3. Search every network's rows. Cost: too slow.

**Recommendation.** Option 1.
