# Which of a peer pair's several encrypted sessions does a Hello's session proof bind to?

**Answer (owner, 2026-12-03; ledger QD-1734).** 1 (the recommendation). Option 1, the recommendation, accepted by the orchestrator under the owner's standing acceptance (the owner was not asked): The proof is over the session that opened the peer's Hello frame (the one its `Peer` belongs to). `Peer` carries that session's epoch, and each side checks its own session, as §6.4 says. A Hello ends when that session's epoch ends. Why: Option 1, with both sides using the exporter of the session that carried the frame they check. The connect track (C25) exposes it through `Peer`.

Track: sig-plan (sig-session-proof, sig-connect)   Milestone: M2   Blocks: sig-session-proof
Ids: §6.4 Session proof; C25 (§4.6); D-PROTO-28

**Context.** Connect keeps more than one encrypted session with a peer (one per role, and companions). Decision 821's session proof signs "the session's exporter". C25 gives `Client.SessionExporter(clientId, label, context, byteCount)` and the session's epoch. The design does not say which of the sessions with a peer the proof is over, or that both sides must look at the same one.

**Options.**
1. The proof is over the session that opened the peer's Hello frame (the one its `Peer` belongs to). `Peer` carries that session's epoch, and each side checks its own session, as §6.4 says. A Hello ends when that session's epoch ends.
2. The proof is over the single session that opened this frame, keyed by role and companion, with a rule naming which one. Cost: more state to agree on.

**Recommendation.** Option 1, with both sides using the exporter of the session that carried the frame they check. The connect track (C25) exposes it through `Peer`.
