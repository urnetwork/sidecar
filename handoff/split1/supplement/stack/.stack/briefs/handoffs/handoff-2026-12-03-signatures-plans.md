# Owner handoff of 2026-12-03 for double signatures

This historical excerpt covers the signature work. Owner decision 822 subsequently changed the release pair to offline RSA-4096 and ML-DSA-87. Use the tracked SIGNATURES-HANDOFF.md and DESIGN.md §4.10 for the current release gate.

Pull sidecar's `sidecar` branch at 714c3939. Only the design changed: no code, no Go tests run.
Start with SIGNATURES-HANDOFF.md, which has the details.

## Part 1: double signatures. Do this before any format freezes at M2.
Every signed statement gets two signatures, Ed25519 and ML-DSA-65, and both must pass
(owner decision 821). Nothing has shipped, so nothing migrates. Make test networks again.

Build in this order:
1. The key, the signature and the check: DESIGN §6.9. Go 1.27 already has crypto/mldsa.
2. Store a key's 32-byte hash in rows and links, and fetch the full key by hash: §7.9, §5.15.
3. Sign each session in its Hello: §6.4. Needs two connect changes, C24 and C25 (§4.6).
4. Tokens signed with RSA-3072 and ML-DSA-65: §7.8.
5. Tickets accepted on a MAC: §9.6.
6. A passkey never approves alone: §16.6.
7. No key exchange without ML-KEM between our own ends: §6.9, §18.8.
8. P-384 for device certificates and DNSSEC: §12.6, §13.8.
9. Release keys, RSA-4096 and ML-DSA-65: §4.10.

## These fail until your code catches up (by reading, not by running)
- protocol: TestDeclarationsMatchTheirFences, TestWrittenFieldListsMatchTheirMessages
- check: TestX9RowsAreSection46 (add C24 and C25)
- sidecartest/fault: TestCatalogMatchesSection22, TestCatalogMatchesGateMap (add FS-150)
- tests that compare RECORD.md with the code

## New tests to write
FS-150 and SAFE-3 (INTEGRATION.md section 10).

## Rules
- Ask the owner before pushing to connect's `sidecar` branch.
- Never edit DESIGN.md by hand. Edit design/source, then run design/source/build.sh.
- No AI attribution in commits.

## Not known yet
- Speed of the new signatures, above all in browsers and the iOS extension. Measure it
  early. If it's too slow, ask the owner before weakening anything.
- How much work this is. Nobody has estimated it.
