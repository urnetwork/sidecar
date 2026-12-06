# Which ledger tasks do the storage plan's invariant oracles and S14 name, and who adds EVS1-M5-01's entry?

**Answer (owner, 2026-12-01; ledger QD-1575).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: Mint one task per track that binds an invariant: EVS1-M2-51 (storage-conformance, FI-31), EVS1-M2-52 (storage-migrate-engine, FI-33), TEAM-M2-22 (storage-log-sequencer, FI-34), ENC-M8-01 (cloud-e2e, FI-35), and take the owner's EVS1-M5-01 for storage-queue (FI-32, S14), with the entries STORAGE-814.md section 5 writes Why: It gives the catalog and S14 real owners at the least ledger cost, and T82 sets the oracles if design-merge-814 wrote placeholders.
Track: storage-fault-catalog (and design-merge-814)   Milestone: M2, M5, M8   Blocks: the fault catalog's FI-31 to FI-35 oracles; task-draft for five tracks
Ids: FI-31 to FI-35, S14, EVS1-M5-01, sidecartest/fault/catalog.go:60 (catalogOraclePattern), STORAGE-HANDOFF.md section 7

**Context.**
- catalog.yml names each invariant's oracle task (`[A-Z0-9]+-M[0-9]+-[0-9]{2}` or `base`); design-merge-814 must add
  FI-31 to FI-35 with one.
- sidecartest/scenario.go already registers S14 under EVS1-M5-01, which no plan JSON holds; STORAGE-HANDOFF.md says it
  "needs its ledger entry when M5's tasks are cut".
- The storage plan's tracks otherwise carry no task ids, as DNS-808's and TLS-SIGNIN's did. The highest ids in the
  plan JSONs are EVS1-M2-50 and TEAM-M2-21; ENC has none at M8.

**Options.**
1. Mint one task per track that binds an invariant: EVS1-M2-51 (storage-conformance, FI-31), EVS1-M2-52
   (storage-migrate-engine, FI-33), TEAM-M2-22 (storage-log-sequencer, FI-34), ENC-M8-01 (cloud-e2e, FI-35), and take
   the owner's EVS1-M5-01 for storage-queue (FI-32, S14), with the entries STORAGE-814.md section 5 writes — five
   ledger rows the orchestrator adds to EVS1.json, TEAM.json and ENC.json
2. A task per track, 82 of them — ledger churn for work no catalog or scenario names
3. `base` oracles — base means the running base already holds the invariant, which is false, so the catalog would read
   them as covered

**Recommendation.** Option 1. It gives the catalog and S14 real owners at the least ledger cost, and T82 sets the
oracles if design-merge-814 wrote placeholders.
