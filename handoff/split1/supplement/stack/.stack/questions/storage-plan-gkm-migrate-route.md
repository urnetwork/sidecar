# How does a whole move carry a store's gkm objects byte for byte?

**Answer (owner, 2026-12-01; ledger QD-1547).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: `POST /gkm/repos/<id>/migrate`, one object a call, create-once while the repo is arriving, with the per-sidecar kp, rk and welcome objects re-published by each device's upkeep
Track: storage-migrate-routes, storage-migrate-engine   Milestone: M2   Blocks: whole moves (an upgrade's first migration, a downgrade's move down, store moves)
Ids: D-KEYS-29 ("moves its gkm objects byte for byte"), §11.13.1's copy row, gkmservice/routes.go

**Context.**
- gkm's re-seed routes take a repo's forms, ladder and recovery wraps; nothing carries KeyDelivery wraps and the kp/,
  rk/ and welcome objects as stored.

**Options.**
1. `POST /gkm/repos/<id>/migrate`, one object a call, create-once while the repo is arriving, with the per-sidecar kp,
   rk and welcome objects re-published by each device's upkeep — one route
2. Re-deliver by rotation — contradicts "nothing re-keyed" and rotates every group
3. Copy the gkm/ prefix at store level as export does — works only between local stores; the hosted side has no such
   route

**Recommendation.** Option 1.
