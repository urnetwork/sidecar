# What do the dark MLS code and its tests do with the new identity key?

**Answer (owner, 2026-12-03; ledger QD-1733).** 1 (the recommendation). Option 1, the recommendation, accepted by the orchestrator under the owner's standing acceptance (the owner was not asked): Let the credential carry the whole new key and a double identity signature, checked like any Signed. Cost: larger credential in the dark code, and the tests change. Why: Option 1. It keeps one rule for every signature. MLS's freeze, with ML-DSA signatures, stays later.

Track: sig-plan (sig-switch-identity)   Milestone: M2   Blocks: nothing; MLS is dark (owner decision 610)
Ids: §10.4, D-KEYS-12; DESIGN-DEFER keys-mls; owner decision 821

**Context.** MLS is dark, but its drafted code and tests are compiled. An `UrMlsCredential` holds the 32-byte identity key and an identity signature, and its check compares them with the config's identity key. After the switch, the config's identity key is 1,984 B.

**Options.**
1. Let the credential carry the whole new key and a double identity signature, checked like any Signed. Cost: larger credential in the dark code, and the tests change.
2. Leave the dark code on a separate test-only Ed25519 key, not tied to the config's identity key.

**Recommendation.** Option 1. It keeps one rule for every signature. MLS's freeze, with ML-DSA signatures, stays later.
