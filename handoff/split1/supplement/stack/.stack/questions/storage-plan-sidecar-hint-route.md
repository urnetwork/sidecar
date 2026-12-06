# What topic form does POST /sidecar/hint take, and which callers may use it?

**Answer (owner, 2026-12-01; ledger QD-1571).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: The UUID form subscribers already match, and any sidecar client as caller, bounded by 600 items a minute per network
Track: storage-hints-wake   Milestone: M8   Blocks: waking a sleeping phone for a Community store
Ids: D-PROTO-24, §6.8, push_topic.go:77 (PushTopicEvs), evsservice/hint.go:172

**Context.**
- D-PROTO-24 writes the topic as `evs:<repo_id>` with the id in 32 lowercase hex; the code's topic, which hosted evs
  writes and subscribers match exactly, is `evs:` and the 36-character UUID form.
- D-PROTO-24 names "a sidecar client of a Community network" as the caller while allowing targets of any tier, since
  an upgraded network's local stores still serve.

**Options.**
1. The UUID form subscribers already match, and any sidecar client as caller, bounded by 600 items a minute per
   network — the design's text corrected
2. 32 hex as written — no woken phone ever matches
3. Community callers alone — an upgraded network's remaining local stores cannot wake phones

**Recommendation.** Option 1.
