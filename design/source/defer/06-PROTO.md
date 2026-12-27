### proto-stream-resume: Stream resume
Stage: Later
- **Deferred:** Resuming a broken stream where it stopped, named in §6.18's Later row. It has no D- item, task or FS row.
- **Why:** DESIGN.md gives no reason beyond the Later row.
- **Launch instead:** A stream that fails resets with TRANSFER_FAILED and its caller opens a new one. The stream's offsets leave room for a later resume (§6's errors rule).
- **Lost:** A long transfer that breaks starts again from its beginning at the stream layer.
- **Dark in code:** Nothing is built. The offsets in the stream frames are the seam.
- **Held:** Nothing: no task or track waits on it.
- **To bring back:** A design for which side keeps what, for how long, and how a resumed stream is authorized again, then additive wire fields.

### proto-v1: §6's v1 set
Stage: v1 (M6, M10)
- **Deferred:** §6.18's v1 rows. At M6: FriendsAndFamily shares with C18. At M10 (owner decision 169): the SEARCH pair, Hello's feature bits 0 and 1, and the control class's acceptance of SEARCH, the pair's contracts accounted like any peer's (owner decision 609, which withdrew C19's window accounting and the app hosts' keepalive).
- **Why:** Shares belong to M6 and remote search to M10 (owner decisions 86, 163, 169, 175).
- **Launch instead:** v0's wire is M1's and M2's, with M4's seals and control contracts and M5's streams; it freezes at M2, and M10's bytes are additive to it.
- **Lost:** Until M6 and M10: cross-network shares and remote search.
- **Dark in code:** Built in the same run on the `sidecar` branches. M10's bytes freeze at M10's Gn-out.
- **Held:** Nothing.
- **To bring back:** Nothing to bring back: each ships when its milestone's gate passes (§23.6).
