# Should the six lanes follow the harness handoff's machine gates?

**Answer (owner, 2026-12-02; ledger QD-1626).** the owner's own answer (not the recommendation). The owner, asked whether the harness handoff's machine rules (builds and tests one at a time, only at a 1-minute load of 60 or less with 30% memory free, pausing under 35 GB free on /) should bind the six lanes, answered on 2026-12-02: "No gates, move as fast as possible". No lane, track or helper gates its builds or tests on load, memory or that disk threshold; the six lanes run in parallel at full speed. The disk keeper and the 10 GB disk alarm stay, as they protect the machine from filling up.
Track: none   Milestone: none   Blocks: every lane's pace

**Context.** The harness handoff (2026-12-02) asked that builds and tests on this Mac run one at a time, only at a 1-minute load of 60 or less with 30% of memory free, pausing under 35 GB free on /.

**Options.**
1. Six lanes, each build and test gated on load, memory and disk.
2. One build at a time.
3. No new gates.

**Recommendation.** Option 1.

**The owner's answer (2026-12-02):** "No gates, mover as fast as possible".
