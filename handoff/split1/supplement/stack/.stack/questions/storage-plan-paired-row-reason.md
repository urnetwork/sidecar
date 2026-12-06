# How do rows-only readers know a SidecarRevoke was `unpaired`, so a later bit-5 admission may lift it, and where does `unpaired` rank in the repeat-revocation rule?

**Answer (owner, 2026-12-01; ledger QD-1561).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: `SidecarRow.revoke_reason = 24`, fenced through design-records with api-7's row before M2's freeze, and `unpaired` ranked below lost and removed and above reaped Why: Until it is answered every verifier refuses the lift (the closed direction).
Track: storage-auth-reserve (readers), storage-pair-route (filing)   Milestone: M2 (format 1's readers)   Blocks: lifting an unpaired revocation; nothing files one before M5
Ids: D-TEAM-42, §7.9's unpair row and repeat rule ("compromise over lost or removed, any of the three over reaped"), auth.proto's SidecarRow, §2.8 api-7

**Context.**
- D-TEAM-42 lets a later pairing's bit-5 admission lift an `unpaired` revocation alone; SidecarRow carries no reason,
  so rows-only readers (the gates, api's verifier) cannot tell which revocation it was.
- The repeat rule does not place `unpaired`: read as removed, a later lost or removed revocation of that device
  answers as a repeat and the device stays liftable.

**Options.**
1. `SidecarRow.revoke_reason = 24`, fenced through design-records with api-7's row before M2's freeze, and `unpaired`
   ranked below lost and removed and above reaped — one row field
2. No lift: re-pairing needs a new sidecar_id — contradicts D-TEAM-42
3. The lift judged by full readers only — gates and full readers disagree

**Recommendation.** Option 1. Until it is answered every verifier refuses the lift (the closed direction).
