# Who writes SAFE-3's end-to-end test, the integration developer or this build? (needs the owner)

Track: sig-plan (sig-fs150)   Milestone: M2   Blocks: SAFE-3 itself; nothing in this build; needs the owner
Ids: INTEGRATION.md section 10, SAFE-3; owner decision 821; the owner's handoff of 2026-11-27 (integration tests to another developer)

**Context.** The owner's handoff of 2026-11-27 moved the end-to-end tests to another developer. INTEGRATION.md is that handoff. SAFE-3 ("a stolen old-style key opens nothing") is planned there, with FS-150 as its base. This session writes implementation only. FS-150 is a fault schedule in `sidecartest/fault`, which is ours.

**Options.**
1. We write FS-150 and the forger it uses, exported from `sidecartest` so a test in `server/sidecare2e` can call it. The integration developer writes SAFE-3, starting from FS-150.
2. We write SAFE-3 too, in `server/sidecare2e`. Cost: the handoff said another developer owns that package, and the UI world it builds on isn't finished.
3. Skip SAFE-3 until the owner decides.

**Recommendation.** Option 1, which follows the handoff.
