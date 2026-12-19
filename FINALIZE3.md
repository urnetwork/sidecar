# FINAL-MERGE1 local delivery

## Through batch 58 on December 19, 2026

The local `sidecar` branches include the design updates, compute and account changes, beta access controls,
the program and import workflows, and the repairs listed in the [integration targets](INTEGRATION.md#final-merge1-integration-targets).
Batch 58 reached `sidecar@db02f28d7`, including QD-2217 and QD-2218. The [review guide](REVIEW-HANDOFF.md#current-review-targets-for-final-merge1)
identifies the new trust and compatibility checks. This run has made no push, production change or release.

The board recorded 473 of 475 local outcomes at that point. The remaining SSH track
(`enc-m14-programs-ssh`) still needed verification on the receiving branches. The owner deferred the provider
adapter (`teep-m12b-provider-adapter`, QD-1836). Independent qualification was open for 133 board entries and
122 supplemental deliveries. The daemon catalog failure on the two `enclave_exec` registrations requires
both command forms to retain their respective authorization and refusal checks.

## Where to resume verification

From this checkout, read the [execution guide](handoff/fm1/README.md) and check the current receipts.

```sh
F=../.stack/scratch/lanes/fm1
"$F/board-progress" --bar --verification
"$F/board-progress" --open
"$F/tip-red"
```

Follow the named [acceptance checks](handoff/fm1/LANES.md#acceptance-checks). Local ancestry releases source
dependencies. Keep qualification open until the applicable profiles, individual repairs, receiving builds,
generated readers and full checks are verified. The local `RUNS.md` beside `board-progress` records each
transition. Check all five shards at the final revisions, then run the full `tip-check` per
[FINALIZE2 §12](FINALIZE2.md#12-the-order-to-finish-the-work).

## Owner and external work

- Keep Partner P deferred. Hardware, live provider, signing and release checks require their own evidence.
  Local fixtures cannot qualify an account, enroll a host or authorize spending.
- The owner and counsel still control the legal copy, effective date and publication. Review the remaining
  amendment items in `../.stack/scratch/amendments-audit-1217/AUDIT.md`.
- All 16 beta tracks reached local branches. The owner still has to assign Apple Burner and Bot work. Review
  `../.stack/scratch/beta-1216/OWNER-ITEMS.md` in order, including the QD-2212 retention update in the
  [compute design](DESIGN-COMPUTE.md). Keep the linked device tests, browser flow, reviewer admission,
  decision thresholds, guardrail sign-off and dry runs open until verified. Only the owner can authorize launch.
- Leave the branches local. A checkpoint requires explicit approval for this run.
