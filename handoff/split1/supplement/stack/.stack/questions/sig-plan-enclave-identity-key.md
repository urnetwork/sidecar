# Is an enclave's bound identity key the new double key, and what does its evidence hash hold?

**Answer (owner, 2026-12-03; ledger QD-1736).** 1 (the recommendation). Option 1, the recommendation, accepted by the orchestrator under the owner's standing acceptance (the owner was not asked): The enclave's identity key is a double key like any sidecar's. `EnclavePublicKeys.identity_public_key` and H hold its 32-byte hash, so H and the evidence keep their sizes. The whole key rides in the setup statement's Signed.public_key. Why: Option 1. Please tell the compute planner, so DESIGN-COMPUTE §11.7 follows it. Under Option 1 the field and H keep their 32 bytes, so enc-m14-07, enc-m14-15 and cloud-enclave-provider may go on if they treat the field as 32 opaque bytes. Option 3 would change their formats.

Track: sig-plan (sig-switch-identity)   Milestone: M14 (compute); affects M2's key rules   Blocks: nothing yet; for the compute planner; needs the owner only if a key form is changed
Ids: DESIGN-COMPUTE §11.7 (EnclavePublicKeys, H), §2.8; owner decision 821; §6.9

**Context.** An enclave's identity key is a sidecar identity key: the incarnation's `SidecarAdmit` names it, and its setup statement is signed by it. DESIGN-COMPUTE §11.7 binds the enclave's keys in H = SHA-256(provisioning key ‖ SSH host key ‖ identity key ‖ ClientKey ‖ ReaderKey), with the identity key as 32 bytes, "Ed25519". Decision 821 makes identity keys 1,984 B. The enclave code checks that the identity key is 32 bytes (enclave_formats.go). Compute tracks are held by the other planner, who owns DESIGN-COMPUTE.md.

**Options.**
1. The enclave's identity key is a double key like any sidecar's. `EnclavePublicKeys.identity_public_key` and H hold its 32-byte hash, so H and the evidence keep their sizes. The whole key rides in the setup statement's Signed.public_key.
2. Keep an Ed25519 key for enclaves. Cost: one identity key form that decision 821 does not allow.
3. H holds the whole 1,984-byte key. Cost: the evidence's layout changes for no gain.

**Recommendation.** Option 1. Please tell the compute planner, so DESIGN-COMPUTE §11.7 follows it. Under Option 1 the field and H keep their 32 bytes, so enc-m14-07, enc-m14-15 and cloud-enclave-provider may go on if they treat the field as 32 opaque bytes. Option 3 would change their formats.
