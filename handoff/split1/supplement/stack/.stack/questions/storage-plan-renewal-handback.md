# When a network pays inside a grace, how does api learn whether a holder continued its log, and who may call the adopt route?

**Answer (owner, 2026-12-01; ledger QD-1569).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: api reopens only on an adopt call: the holder's continuation through `VerifyContinuation`, or an Owner device's empty continuation pinned at api's tip, which its own verified pin attests; the caller is an untagged, not read_only device client whose sidecar the run admits standing at its tip (site loss's uploader rule)
Track: storage-log-adopt-server, storage-migrate-engine   Milestone: M2   Blocks: FS-136's renewal twin
Ids: D-TEAM-36, owner decision 816's answer 20, §7.9's upgrade and downgrade rows, D-OPS-23 (the pass clears both grace columns at payment)

**Context.**
- The grace pass clears the grace columns once the tier reads paid, but the hand-back needs to know whether a holder
  appended past api's tip.
- Reopening api's log at once would fork it from a holder that continued; nothing names who may adopt.

**Options.**
1. api reopens only on an adopt call: the holder's continuation through `VerifyContinuation`, or an Owner device's
   empty continuation pinned at api's tip, which its own verified pin attests; the caller is an untagged, not
   read_only device client whose sidecar the run admits standing at its tip (site loss's uploader rule) — an Owner's
   device acts once after paying
2. Reopen at once — forks readers whose holder continued
3. A durable "stopped at tip" mark on network_acl_head — a §2.8 row

**Recommendation.** Option 1.
