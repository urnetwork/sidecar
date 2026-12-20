# FINAL-MERGE1 local delivery

## Through batch 139 on December 19, 2026

The local branches reached `sidecar@03f12a7b3`, `sdk@5f4bb7f21`, `server@28161a57b`, `android@11dcd8c89`, `localizations@7f0bd1699`, `mmm@e87c5972c`.
Follow the [integration targets](INTEGRATION.md#final-merge1-integration-targets)
and the [review guide](REVIEW-HANDOFF.md#current-review-targets-for-final-merge1).

At this snapshot 474 of 475 tracks had local outcomes. Of those, 377 had landed and 97 were
verified. SSH (`enc-m14-programs-ssh`) passed 95 corrected commands with 538 passing test results.
The owner deferred the provider adapter (`teep-m12b-provider-adapter`, QD-1836). Separate review accepted 60 entries. Another
99 board tracks and 230 supplemental deliveries still required verification.

The latest work covers the SDK role boundary, detached program imports, reviewer refusals, MCP Spend
and the TEE holder disclosure. The paired CLI and daemon checks passed on the receiving source in both
profiles. The W139 site revision addresses overflow in API descriptions and repeated layout work on the
Products page. Retain the original slow-phone conditions and all six languages in the browser checks.

The 30 SDK repair trials at W133 and six subsequent import-role trials at W134 passed. All 144 role
rows matched. The module suite passed at `25ac43a26`. Both the module and companion suites started
again on `03f12a7b3`. Preserve the historical failures, receipts, generated readers and platform checks.
Keep guided DMARC review disabled until the operator verifies the full intake window under QD-2245.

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
