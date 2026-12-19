# FINAL-MERGE1 local delivery

## Through batch 122 on December 19, 2026

The local branches reached `sidecar@a1fe654c1`, `sdk@567d27b8d`, `server@e57b554c8`, `android@3fc5d25db`, `localizations@7f0bd1699`, `mmm@c31f06c7e`.
Follow the [integration targets](INTEGRATION.md#final-merge1-integration-targets)
and the [review guide](REVIEW-HANDOFF.md#current-review-targets-for-final-merge1) for the affected paths.
The branch history includes compute credit approvals, reviewer access, account and program workflows,
operator controls, device selection, a single enclave tool registration, mail records and Android prompts.

At this revision, 473 of 475 board outcomes were recorded. SSH (`enc-m14-programs-ssh`) was awaiting
verification. The owner deferred the provider adapter (`teep-m12b-provider-adapter`, QD-1836).
Acceptance was pending for 133 board tracks and 234 supplemental deliveries. The workflow
review covered prepared work that resumes when delivery dependencies clear.

The modules shard passed on `5393a877f` after the eight isolated repairs. A later run at `8ad70b2ce`
found an ACL timing failure in the hosted MCP fixture. All 48 isolated samples passed on the
original revision and all 48 passed with the fixture correction. Use the integrated and full
reruns to judge that change. Verify the generated extension lists against the new build constraints.
Check the Worker service fixtures with both synthetic Stripe stores.

Keep live domain changes, use of operator mailboxes and device release operations on hold.
The guided DMARC review requires evidence that every serving intake preserved the reports for
the complete observation window. The native coverage setting is empty by default (QD-2245).
Check readiness separately from locally delivered code. All changes remain local. No push or release.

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
