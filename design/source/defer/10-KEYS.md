### keys-gen-packs: Gen packs
Stage: Later, at §19.9's gen trigger
- **Deferred:** Packing a group's old generation objects: taskworker writes `gkm/<group_id>/genpack/<k>`, holding 256 generations verbatim, once 64 newer generations exist, then deletes those objects; a read falls back from a `gen/` 404 to the pack (§10.16, §19.18, §23.4; D-KEYS-20; Q-OPS-2; QD-401).
- **Why:** They are not in this build and have no task or FS row (QD-401). They start on a cluster only at §19.9's gen trigger, which is projected from §22.8's M2 count.
- **Launch instead:** Every generation is its own `gen/` object for the repo's life (D-KEYS-20).
- **Lost:** Nothing until the trigger.
- **Dark in code:** Nothing is built. Gen reads go through one accessor, so the fallback to a pack has one place to go (the plan's KEYS-M2-15).
- **Held:** Nothing: no task or track waits on it.
- **To bring back:** §19.9's gen trigger on a cluster. M2's exit raises it if §22.8's M2 count projects the trigger within a year. Then build §10.16's rules: packs count as `gen/` for shreds, their 10-minute repeat and re-seeds, hold no slot, and no claim lands at or below a pack.

### keys-v1: §10's v1 set
Stage: v1 (M6, M10)
- **Deferred:** §10.16's v1 row: the Team audit reader (owner decision 63); with Team at M6, the team directory's group (owner decision 182); at M10 (owner decision 169), the `index` purpose with the search index (owner decision 163) and format 2's one slot key per versionless path.
- **Why:** Team ships at M6 and format 2 at M10.
- **Launch instead:** v0's key management at M2: all of §10.4 to §10.9 but these, with `directory` already among `ur_group`'s kinds.
- **Lost:** Until M6: the audit reader. Until M10: index keys and slot keys.
- **Dark in code:** Built in the same run on the `sidecar` branches.
- **Held:** Nothing.
- **To bring back:** Nothing to bring back: each ships when its milestone's gate passes (§23.6).
