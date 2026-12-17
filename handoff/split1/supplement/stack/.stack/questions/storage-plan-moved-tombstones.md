# What happens to a hosted repo's moved tombstone when the repo moves back up within a grace, and does CC3 hold tombstones after a grace's deletion?

**Answer (owner, 2026-12-01; ledger QD-1559).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: `PUT ?migration=` turns a moved tombstone back to arriving by If-Match and the whole history copies; CC3's scan exempts shredded and moved tombstones, which hold no content
Track: storage-migrate-routes, storage-grace-delete   Milestone: M2   Blocks: FS-136's renewal twin and its CC3 clause
Ids: D-TEST-20, FS-136, §11.12's phase 7 (repo/ and place/ tombstones kept for the network's life), §22.7's CC3

**Context.**
- A repo freed as moved keeps a tombstone at its source; FS-136's renewal twin moves repos back up by the same-id
  rule.
- FS-136 also says CC3 holds no object of the network after a grace's deletion, while phase 7 keeps tombstones.

**Options.**
1. `PUT ?migration=` turns a moved tombstone back to arriving by If-Match and the whole history copies; CC3's scan
   exempts shredded and moved tombstones, which hold no content — a design-records note on CC3
2. Delete tombstones at the deletion's last step — a re-upgrade loses the same-id rule's anchor
3. A new repo id on return — against "repos keep their ids"

**Recommendation.** Option 1.
