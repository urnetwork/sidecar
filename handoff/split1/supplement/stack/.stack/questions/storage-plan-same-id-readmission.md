# Under what rule does a SidecarAdmit replace a standing one for the same sidecar_id, bit 5 to full at a join and full to bit 5 at a removal?

**Answer (owner, 2026-12-01; ledger QD-1570).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: A replacement is allowed only with the same identity key, rewriting capabilities, admitted_at and live_since at the new position, written into DESIGN-DETAILS before M2's freeze Why: The removal direction stays held with D-TEAM-42's clause (STORAGE-814.md section 9).
Track: storage-auth-reserve, storage-network-store, storage-moves   Milestone: M2 readers, M5 writers   Blocks: a paired device's join with no second comparison
Ids: D-TEAM-42, §7.9's retire row, §11.13.1's designate row, config_admit.go's "a sidecar_id admitted before" refusal

**Context.**
- The design has a paired device's full admission replace its bit-5 one when it joins the network store, and
  (D-TEAM-42's owner-open clause) the reverse at a removal down to one device.
- `configCheckSidecarAdmit` refuses any second SidecarAdmit of one id.

**Options.**
1. A replacement is allowed only with the same identity key, rewriting capabilities, admitted_at and live_since at the
   new position, written into DESIGN-DETAILS before M2's freeze — one verifier rule
2. Revoke, then admit a new sidecar_id — breaks the device's identity continuity and its pins
3. Allow any replacement — a key swap under one id

**Recommendation.** Option 1. The removal direction stays held with D-TEAM-42's clause (STORAGE-814.md section 9).
