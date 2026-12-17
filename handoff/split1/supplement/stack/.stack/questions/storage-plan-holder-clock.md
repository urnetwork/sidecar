# What clock check does a holder's storage service answer, given that evs refuses pushes while its clock is unsure and phones expose no sync state?

**Answer (owner, 2026-12-01; ledger QD-1550).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: Two views: the request path always sure (one process writes every fence and arrival, so their order holds), while GC, the purge and evacuation read the OS where it can be read (Linux's adjtimex maxerror and STA_UNSYNC) and a monotonic-step check elsewhere, deleting nothing after a step Why: Deletions keep the design's guard and writes keep working where no OS state exists.
Track: storage-host, storage-service   Milestone: M2   Blocks: pushes to an island on phones and macOS
Ids: §11.13.1's work row ("GC and the purge delete nothing while the holder's clock is unsure ... the OS's time synchronization judging it"), §19.6's clock row, evsservice/engine.go:612 (NeedsSureClock)

**Context.**
- Hosted evs reads chrony; a nil ClockCheck reads unsure, and evs then answers pushes 503.
- iOS, Android and macOS give an app no readable synchronization state; Linux has adjtimex.

**Options.**
1. Two views: the request path always sure (one process writes every fence and arrival, so their order holds), while
   GC, the purge and evacuation read the OS where it can be read (Linux's adjtimex maxerror and STA_UNSYNC) and a
   monotonic-step check elsewhere, deleting nothing after a step — a clock step could shift a push's recorded time
2. The literal reading on every path — phone and macOS islands refuse every push
3. A monotonic-step check everywhere — ignores Linux's real synchronization state

**Recommendation.** Option 1. Deletions keep the design's guard and writes keep working where no OS state exists.
