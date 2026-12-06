# How does the device role get a signer's whole key when its rows hold only a hash?

**Answer (owner, 2026-12-03; ledger QD-1732).** 1 (the recommendation). Option 1, the recommendation, accepted by the orchestrator under the owner's standing acceptance (the owner was not asked): Config writers put the signer's whole key in `Signed.public_key` on base headers (one per fold, small) and on a SidecarRevoke, Suspend, Unsuspend and GrantRevoke. The posture keeps each key by hash, checked, and never asks. Why: Option 1. The device role stays able to check everything it stores by itself.

Track: sig-plan (sig-rows-bridge)   Milestone: M2   Blocks: sig-rows-bridge's device part
Ids: §17.8 (posture), §17.9, §6.9's keys row; D-TEAM-44; owner decision 821

**Context.** The device role (the VPN component) checks base headers, revocations and window delegations itself, offline and after a restart. It has no api client and may not read the config repo on its own. Rows that held a 32-byte key now hold a hash, so it must get the whole key from somewhere to check a signature. Signed.public_key carries a key with a statement, but the chain digest covers the stored bytes, so nobody can add it to a statement later. The design says the recovery key and share delegations carry their key in Signed.public_key. It does not say base headers or revocations do.

**Options.**
1. Config writers put the signer's whole key in `Signed.public_key` on base headers (one per fold, small) and on a SidecarRevoke, Suspend, Unsuspend and GrantRevoke. The posture keeps each key by hash, checked, and never asks.
2. The sidecar role passes the keys by hash to the device role with each state (an added API argument). Cost: the device needs a second input and cannot re-check a stored state alone after a restart.

**Recommendation.** Option 1. The device role stays able to check everything it stores by itself.
