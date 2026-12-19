# Ordered batches during a full check

QD-1999 lets the sole lander prepare and independently verify FIFO children while a frozen parent runs a long check. Keep the same [delivery rules](LANES.md#delivery-and-verification), [shared full checks](LANES.md#shared-full-landcheck-qd-1993), holds, slot limits and maximum of 30 members per batch. Only the oldest outstanding batch can land. The regular [section 7 path](../../FINALIZE2.md) remains available when no ordered batch is active.

## Stage and verify

Back up the installed files in new scratch. Apply [track-land.patch](track-land.patch) with `patch -p0` to a private copy of ROOT/.stack/tools/track-land. Compare the staged wrapper to the original plus the reviewed patch. Check its executable mode and run `bash -n`. Run these from the candidate sidecar worktree, with STAGE pointing to the private tools directory.

```sh
FM1_TEST_TOOLS="$STAGE" python3 -I -B handoff/fm1/test_chain.py -v
python3 -I -B handoff/fm1/test_queue.py
```

The fixtures use private Git repositories and a synthetic queue. They exercise the installed command paths, interruption, competing claims, drift under lock, partial fast-forwards, partial receipts and the ordinary path. Coordinate a quiet installation with the lander. Compare live originals with backups again. Atomically replace the staged track-land first, then install claim_chain.py and replace landq-batch-claim in FM1. Keep modes and compare every installed file with its staged source. Run check_workflows.py and both tests against the installed tools before enabling ordered claims.

## Claim and freeze

Set S to ROOT/.stack, F to S/scratch/lanes/fm1 and T to S/tools. Pick fresh parent and child names such as land-batch-51 and land-batch-52. Keep these names across retries. Before taking over, check for an active lander, commands, receipts, BATCH.md records and the journal. During an active chain use explicit names. The ordinary claim command refuses to pool outstanding batches.

```sh
claim="$F/landq-batch-claim"
"$claim" --json --batch "$parent" --max 30 --minutes 0
```

Named claims poll once. An empty tracks list leaves the queue unchanged. The journal at S/state/fm1/landq/batches/head selects a SHA-256 named JSON snapshot. Under .batch.lock it records the exact FIFO membership, original receipt, handoff and status hashes, resolved source revisions and inherited heads before moving receipts. Preserve the original files and timestamps. Save copies of the evidence under each batch's scratch. Put later notes and logs in that batch's BATCH.md and scratch.

Build the exact candidate in physical sc/<batch> worktrees in queue order. Regenerate shared outputs. For a child include all inherited parent repositories, even unchanged ones, and start each at the corresponding frozen parent target. Add newly touched repositories from their receiving sidecar heads. Write the following files under S/scratch/<batch>. Each TSV row has a repository name, whitespace and its full lowercase 40-character commit ID. Use unique names within each file.

| File | Contents |
|---|---|
| receiving.tsv | Exact starting heads of every physical worktree |
| parent.tsv | Final merged heads of those same worktrees |
| companions.tsv | Other inputs linked to their canonical checkouts, with their exact heads. Leave this file empty when there are none. |
| generated.json | Optional immutable copy of the verification input manifest, including generated files and tool identities. Verify actual inputs against it before and after acceptance and before delivery. |

```sh
"$claim" --json --freeze "$parent"
"$claim" --json --parent "$parent" --child "$child" --max 30 --minutes 0
# Build the child and write its own pins before this step.
"$claim" --json --freeze "$child"
```

The first freeze can also adopt all current ordinary claims as one parent after checking the entire set against the original handoff. Start subsequent reservations only from the frozen tail. Each freeze returns its own digest. Record that digest with the complete check plan, actual pinned inputs, logs and outcomes for that candidate in BATCH.md. Run the required checks on each exact candidate. A digest identifies inputs. It provides no test verdict.

## Land and reconcile

Apply [local landing and acceptance](LANES.md#local-landing-and-acceptance-qd-2204-and-qd-2205) to all queued work. Compare the oldest candidate’s current pins, rollback refs, pending verification record and guard output with the saved freeze digest. Use that exact digest for the existing FM1_QUALIFIED input. The guard binds the candidate to the reviewed inputs and reports repositories still at their original receiving head. Record test results independently.

```sh
"$claim" --json --guard "$parent"
FM1_QUALIFIED="$frozen_digest" "$T/track-land" --merge "$parent"
```

The patched command locks the union of physical and companion repositories in the ordinary sorted order. It rechecks identity, cleanliness, ancestry and receiving heads under lock before any merge, fast-forwards to the exact pinned revisions, then verifies all heads under the same locks and records delivery. Missing evidence, a changed candidate, unexpected receivers or a child arriving early stop the operation.

Verify every member's ancestry. Apply each draft once. Record `done <member> landed` with the final revisions for that member's original repository set, run `board-progress --verify <member>` and move only those exact receipts from claimed/ to done/ under .batch.lock. Release that lock before invoking the claim command again.

```sh
"$claim" --json --finish "$parent"
"$claim" --json --guard "$child"
```

Finish checks the under-lock delivery record, pins, landed statuses and receipts before retiring the parent. Proceed to the prepared child with its own guarded snapshot and pending record. Continue qualification of both exact candidates in parallel. After the last finish, ordinary claiming resumes.

## Recover safely

- Replay the exact named claim or parent/child pair after any interruption. It completes outstanding receipt moves and returns only the reserved members. A fresh pair cannot expand a previous reservation.
- For a partial delivery inspect Git and the guard's pending set. Preserve already landed heads. After confirming the exact guard, backups and pinned targets, replay the same guarded track-land through its locked post-check. Reconcile only missing statuses, drafts and receipts. Retry finish when needed. A lost response never establishes failure or success by itself.
- On changed inputs, unsafe integration or a drop, preserve failed evidence. For a wholly unlanded suffix use `"$claim" --json --invalidate "$batch"`. This releases that candidate and all successors in original queue order and retains the manifests. Replay that same invalidation after interruption. Apply section 7's drop and repair rules, then rebuild with fresh suffixed names and requalify every affected candidate.
- If any membership or receipt differs, compare against the archived originals. Restore only verified evidence through explicit reconciliation. If any changed target already landed, continue forward from actual Git state with the coordinator. Preserve all evidence and requalify any changed inputs. Never edit the journal, discard committed work or infer missing proofs from an empty queue.
