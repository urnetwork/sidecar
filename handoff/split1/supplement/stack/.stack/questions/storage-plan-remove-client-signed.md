# What does POST /network/remove-client take when a Community device revokes another (D-TEAM-38)?

**Answer (owner, 2026-12-01; ledger QD-1568).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: `remove-client {signed}`: a Signed SidecarRevoke, a MemberRevoke, or a SidecarRevoke inside an AuthorityProposal, verified under the caller's binding key, its subject the caller's member's or the caller an Owner, Admin or IT admin by api's rows, `unpaired` refused, applied as a sidecar-kind removal so the identity turns revoked
Track: storage-community-api, storage-revoke-at-api   Milestone: M2   Blocks: revocation at api on Community
Ids: §7.10's Community paragraph, owner decision 816's answer 15, D-TEAM-38, model.RemoveNetworkClient

**Context.**
- Today a client token may remove only its own client or its children.
- A Community revocation must remove another device's client at once, and a lapsed Team at k > 1 files revocations
  inside an AuthorityProposal.

**Options.**
1. `remove-client {signed}`: a Signed SidecarRevoke, a MemberRevoke, or a SidecarRevoke inside an AuthorityProposal,
   verified under the caller's binding key, its subject the caller's member's or the caller an Owner, Admin or IT
   admin by api's rows, `unpaired` refused, applied as a sidecar-kind removal so the identity turns revoked — api
   judges a signed statement's subject and signer by its rows
2. A SidecarRevoke only — a member's or a k-of-n removal waits device by device
3. Unsigned, with role checks alone — any admin token could remove devices without the act

**Recommendation.** Option 1.
