# Does the safety number hash the identity key itself, or its 32-byte hash?

**Answer (owner, 2026-12-03; ledger QD-1731).** 1 (the recommendation). Option 1, the recommendation, accepted by the orchestrator under the owner's standing acceptance (the owner was not asked): Use the key's 32-byte hash (the same hash rows and links use) for both the safety number and the pairing number. Cost: the numbers shown before and after the change differ, which is fine since nothing has shipped. Why: Option 1. It changes what two people compare, so please tell the owner it was recorded. The hash already binds the whole key, and "both 32 bytes" stays true. Test networks are made again anyway.

Track: sig-plan (sig-links)   Milestone: M2   Blocks: nothing yet
Ids: §5.6 safety and pairing numbers; D-PROTO-27; owner decision 821

**Context.** The safety number is SHA-256 over a label, the Genesis hash and the identity public key, and the text says the two inputs are "both 32 bytes". With the new key the identity public key is 1,984 bytes, so that text no longer matches. The pairing number takes the two identity public keys as bytes, lower first. Two people compare these numbers on two screens, so both sides must compute exactly the same input.

**Options.**
1. Use the key's 32-byte hash (the same hash rows and links use) for both the safety number and the pairing number. Cost: the numbers shown before and after the change differ, which is fine since nothing has shipped.
2. Use the whole 1,984-byte key in both.

**Recommendation.** Option 1. It changes what two people compare, so please tell the owner it was recorded. The hash already binds the whole key, and "both 32 bytes" stays true. Test networks are made again anyway.
