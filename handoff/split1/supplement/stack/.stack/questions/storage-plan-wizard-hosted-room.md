# Where does a device's migration wizard read the hosted store's room, the hosted limit less the network's stored bytes?

**Answer (owner, 2026-12-01; ledger QD-1581).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: QuotaLimits gains the hosted `stored_byte_count`, which api-13 already sees
Track: storage-tiers-server, storage-migrate-engine   Milestone: M2   Blocks: the inventory's fit check at an upgrade
Ids: §11.13.1's inventory row, §20.5's QuotaLimits, §2.8 api-13

**Context.**
- The daemon holds no Network token, and GET /sidecar/limits gives the limits but not the stored count.

**Options.**
1. QuotaLimits gains the hosted `stored_byte_count`, which api-13 already sees — one field on GET /sidecar/limits
2. The app passes the room from GET /network/usage — the CLI's wizard has no app
3. No pre-check, refused at the first upload — a migration starts that cannot finish

**Recommendation.** Option 1.
