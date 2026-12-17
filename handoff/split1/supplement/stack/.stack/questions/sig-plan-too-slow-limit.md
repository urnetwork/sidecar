# How slow is too slow for the new signatures, before we ask the owner? (needs the owner)

Track: sig-plan (sig-measure)   Milestone: M1/M2   Blocks: sig-key and every later signing track; needs the owner
Ids: owner decision 821; SIGNATURES-HANDOFF.md ("If it's too slow, ask the owner before weakening anything"); DESIGN §22.8, §6.9

**Context.** Owner decision 821 makes every signature two signatures: Ed25519 and ML-DSA-65. The handoff says to measure the new one early, above all in browsers and in the iOS extension, and to ask the owner before weakening anything if it is too slow. No design text gives a number for "too slow". The first track (sig-measure) measures speed and memory, then stops. Without agreed numbers, the stop could be missed, or could stop the work for nothing.

**Options.**
1. Use these limits. Each is a settings field, not a constant:
   - Native (a Mac, a Linux server): signing at most 5 ms, checking at most 2 ms.
   - Browser (Chrome, js/wasm): signing at most 50 ms, checking at most 20 ms.
   - iOS extension, on a real phone: signing at most 20 ms, checking at most 10 ms, and no more than 5 MB of extra memory while signing.
   - Opening a session (two double checks: the binding and the session proof) adds at most 100 ms in a browser.
   If any limit is missed, sig-measure's report says which one and by how much, and the work stops for the owner.
2. No limits: report the numbers and let the owner decide each time. Cost: the work waits for an answer even when the numbers are fine.
3. Only the browser and iOS limits. Cost: a slow server check would be found late.

**Recommendation.** Option 1, with these numbers. They are guesses until sig-measure runs; the owner may change them after seeing real ones.
