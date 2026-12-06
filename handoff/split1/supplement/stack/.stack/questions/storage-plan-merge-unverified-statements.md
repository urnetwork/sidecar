# How does the destination's migration mode accept a merged repo's statements signed by a sidecar the destination does not admit, before the cut-over's EvsMoved exists?

**Answer (owner, 2026-12-01; ledger QD-1555).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: Migration mode takes such statements unjudged, the hash chain and the rules no right excuses still checked, and activation requires the EvsMoved, so readers see none of it before
Track: storage-migrate-routes, storage-migrate-keys   Milestone: M2   Blocks: merges of repos with source-only signers (agents)
Ids: §11.13.1's verify row ("statements by signature") and boundary row, D-EVS-82

**Context.**
- EvsMoved, which vouches for history at or below the moved head, is signed only at the cut-over.
- The copy rounds before it deliver statements by signers only the source admits, which a check by signature against
  the destination's config refuses.

**Options.**
1. Migration mode takes such statements unjudged, the hash chain and the rules no right excuses still checked, and
   activation requires the EvsMoved, so readers see none of it before — the destination holds unvouched history until
   the cut-over
2. Sign a provisional EvsMoved at the first round — a second signature per ref and a rule for superseding it
3. Re-sign history at the destination — rewrites signed history

**Recommendation.** Option 1.
