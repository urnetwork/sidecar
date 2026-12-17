# How does a reader check a large record body as it streams, given D-MCP-40's per-frame tags and RECORD.md's one-shot seal, and what of version-2 bodies?

**Answer (owner, 2026-12-01; ledger QD-1566).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: Stream the one-shot open into a Blob (Poly1305 over the ciphertext, SHA-256 for the commitment), releasing plaintext only after the tag; read a version-2 body whole within the blob cap as a named exception, no v2 entry being deployed
Track: storage-record-v3-read   Milestone: M3   Blocks: the streaming check of version-3 agent signatures on read
Ids: D-MCP-40 ("each frame's XChaCha20-Poly1305 tag"), RECORD.md section 5.2 (sealed_body is one-shot), D-RECORD-17, owner decision 815's follow-up 17

**Context.**
- A one-shot AEAD has one tag, at the end, so no plaintext can be released before the whole body is authenticated.
- Version 2's pure Ed25519 signature needs the whole message.

**Options.**
1. Stream the one-shot open into a Blob (Poly1305 over the ciphertext, SHA-256 for the commitment), releasing
   plaintext only after the tag; read a version-2 body whole within the blob cap as a named exception, no v2 entry
   being deployed — one pass held in a Blob
2. Re-seal record bodies in frames — a record format change before M3's freeze
3. Stream SHA-512 for version 2 — a new edwards25519 dependency

**Recommendation.** Option 1.
