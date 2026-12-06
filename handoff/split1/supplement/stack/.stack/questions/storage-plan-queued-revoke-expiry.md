# What happens to a SidecarRevoke queued while the holder is away when it passes its 7-day not_after?

**Answer (owner, 2026-12-01; ledger QD-1564).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: Re-sign the same body under the original confirmation at expiry, keeping it first in the queue
Track: storage-queue   Milestone: M5   Blocks: revocations delivered after a long holder outage
Ids: §7.10 (a revocation waits in the queue, first), §7.9's StatementHeader not_after (at most 7 days), identity_pending.go

**Context.**
- Pending statements re-post the same bytes until not_after; a holder away more than 7 days would let a queued
  revocation expire unfiled.

**Options.**
1. Re-sign the same body under the original confirmation at expiry, keeping it first in the queue — a signature made
   without a new prompt, for an act already confirmed
2. Alarm and ask the person again — the revocation waits on a person
3. Let it expire — a revoked device stays admitted at the holder

**Recommendation.** Option 1.
