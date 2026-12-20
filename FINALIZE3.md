# FINAL-MERGE1 local delivery

## Through batch 133 on December 19, 2026

The local branches reached `sidecar@b681efe2e`, `sdk@5ccfdf208`, `server@28161a57b`, `android@11dcd8c89`, `localizations@7f0bd1699`, `mmm@c31f06c7e`.
Follow the [integration targets](INTEGRATION.md#final-merge1-integration-targets)
and the [review guide](REVIEW-HANDOFF.md#current-review-targets-for-final-merge1) for the affected paths.

At this snapshot 473 of 475 tracks had local outcomes. SSH (`enc-m14-programs-ssh`) had passed 12
isolated and 40 grouped rule checks. Native checks remained open. The owner deferred the provider
adapter (`teep-m12b-provider-adapter`, QD-1836). Separate acceptance was pending for 133 board
tracks and 247 supplemental deliveries. The queue can advance while those checks run.

Recent batches covered managed and customer-hosted SSH, the Threads Finish action, Team DNS
confirmation and terminal text selection. Batch 133 paired the SDK and sidecar changes that distinguish
the forwarding extension from the enrolled app and Worker. Generation and independent readback
agreed on all 456 files before landing. Verify the five affected SDK selectors on the receiving pair.
Then rerun the companion shard. Check the two Go-only route identifiers against QD-2246 in the
[compute design](DESIGN-COMPUTE.md).

The modules shard passed at `39bae7bd5` with server `26763340b`. Recheck it with the later server,
SDK and sidecar revisions. Preserve the original hosted MCP failure, both synthetic Stripe stores
and the independent Worker reruns. Keep guided DMARC review disabled until the operator verifies
the complete intake window under QD-2245. All changes remain local.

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
