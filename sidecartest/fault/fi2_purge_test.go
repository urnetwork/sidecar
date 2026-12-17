package fault

// FI-2's answer clause beside an evs instance's versionless purge (QD-1889; fi2.go's header, §11.13's purge row), in
// fi_format2_test.go's format-2 hand world: p's versionless version on s1 replaced by one on s2, both answered to
// writerA by evs1 as the ledger records them, and evs1 deleting s1 once the readers' 60 s have passed. Made on the
// context the evs world gives an instance's purge (EvsTierDeps.PurgeContext), the DELETE is no answer: FI-2 reads it
// clean, and FI-1, FI-16, FI-17 and FI-27 judge it as the purge it is. The same DELETE made inside an answer, or under
// any other work, or the purge's DELETE of something §11.13's purge never deletes, is still FI-2's to catch
// (TEST-M2-04's mutant), and a purge inside the allowance is still FI-16's.

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// p's replacement, each version answered committed to writerA by evs1, and the clock moved past the purge's
// allowance after the second.
func fi2PurgeReplaced(world *fiFormat2World, first **fiFormat2Push, second **fiFormat2Push, advance time.Duration) []*Step {
	main := sidecar.NewId()
	steps := fiFormat2Replaced(world, main, first, second)
	return append(steps,
		&Step{Actor: "writerA", Action: fi2PurgeAnswered(world, main, first, 1)},
		&Step{Actor: "writerA", Action: fi2PurgeAnswered(world, main, second, 2)},
		&Step{Advance: advance},
	)
}

// A step action: the ledger records that evs1 answered *built's push committed at version, as writerA was answered.
func fi2PurgeAnswered(world *fiFormat2World, refId sidecar.Id, built **fiFormat2Push, version uint64) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		ledger := LedgerOf(net)
		now := ledger.Now()
		ledger.Record(&Operation{
			Kind:         OperationPush,
			Actor:        "writerA",
			Instance:     "evs1",
			Ref:          HistoryRef{RepoId: world.repoId, RefId: refId},
			PushId:       sidecar.Id((*built).push.statement.Push.GetPushId()),
			Call:         now,
			Return:       now,
			Outcome:      OutcomeCommitted,
			Version:      version,
			Answer:       fmt.Sprintf("evs1 200 v%d", version),
			StoreArrival: ledger.StoreArrival(),
		})
		return nil
	}
}

// A step action: action, on the step's context marked as its actor's work, or as is for an empty work.
func fi2PurgeAsWork(work string, action func(ctx context.Context, net *Net) error) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		if work != "" {
			ctx = sidecartest.WithActorWork(ctx, work)
		}
		return action(ctx, net)
	}
}

func fi2PurgeChecks() []Invariant {
	return []Invariant{FI(1), FI(2), FI(16), FI(17), FI(27)}
}

// The ledger's run of the step the schedule failed at holds no violation of invariant.
func fi2PurgeRequireNo(t *testing.T, result *Result, invariant string) {
	t.Helper()
	for _, violation := range result.Violations {
		if violation.Invariant == invariant {
			t.Fatalf("%s read the purge's DELETE as a violation: %v", invariant, violation.Err)
		}
	}
}

// evs1's purge deletes the replaced version's segment past the allowance: no answer deleted anything, and every
// check reads the run clean.
func TestFi2TakesTheInstancesPurgeDelete(t *testing.T) {
	world := newFiFormat2World(t, protocol.RepoKind_REPO_KIND_GENERAL)
	var first, second *fiFormat2Push
	steps := append(fi2PurgeReplaced(world, &first, &second, 61*time.Second),
		&Step{Actor: "evs1", Action: fi2PurgeAsWork(EvsInstanceWorkPurge, world.deleteSegment(&first, "s1"))},
	)
	result := fiFormat2Run(t, world, "fi2-purge", steps, fi2PurgeChecks()...)
	fiRequireClean(t, result)
	deletes := 0
	for _, entry := range world.net.BlobHistory() {
		if entry.Op != sidecartest.BlobHistoryDelete {
			continue
		}
		deletes += 1
		if entry.Actor != "evs1" || entry.Work != EvsInstanceWorkPurge || entry.Who() != "evs1/purge" {
			t.Fatalf("the purge's DELETE is recorded as %q's work %q (%s)", entry.Actor, entry.Work, entry.Who())
		}
	}
	if deletes != 1 {
		t.Fatalf("the history holds %d DELETEs, not the purge's one", deletes)
	}
}

// The same DELETE made inside an answer of evs1's, on its own context: caught at the delete.
func TestFi2CatchesThePurgesDeleteMadeInsideAnAnswer(t *testing.T) {
	world := newFiFormat2World(t, protocol.RepoKind_REPO_KIND_GENERAL)
	var first, second *fiFormat2Push
	steps := append(fi2PurgeReplaced(world, &first, &second, 61*time.Second),
		&Step{Actor: "evs1", Action: world.deleteSegment(&first, "s1")},
	)
	result := fiFormat2Run(t, world, "fi2-purge-in-answer", steps, fi2PurgeChecks()...)
	fiRequireViolation(t, result, len(steps)-1, "FI-2", "evs instance evs1, which answered operations, deleted", "no answer deletes anything")
	fi2PurgeRequireNo(t, result, "FI-16")
}

// The same DELETE under a work of evs1's that is not its purge: still the instance's, and caught.
func TestFi2CatchesADeleteUnderAnotherWork(t *testing.T) {
	world := newFiFormat2World(t, protocol.RepoKind_REPO_KIND_GENERAL)
	var first, second *fiFormat2Push
	steps := append(fi2PurgeReplaced(world, &first, &second, 61*time.Second),
		&Step{Actor: "evs1", Action: fi2PurgeAsWork("sweep", world.deleteSegment(&first, "s1"))},
	)
	result := fiFormat2Run(t, world, "fi2-other-work", steps, fi2PurgeChecks()...)
	fiRequireViolation(t, result, len(steps)-1, "FI-2", "evs instance evs1/sweep, which answered operations, deleted", "no answer deletes anything")
}

// evs1's purge deleting an object outside the families §11.13's purge deletes, segments and slots: the instance's
// own, and caught.
func TestFi2CatchesAPurgeDeleteOfAnotherFamily(t *testing.T) {
	world := newFiFormat2World(t, protocol.RepoKind_REPO_KIND_GENERAL)
	var first, second *fiFormat2Push
	key := "fi2purge/" + sidecar.EvsKeyId(world.repoId)
	steps := append(fi2PurgeReplaced(world, &first, &second, 61*time.Second),
		&Step{Actor: "writerA", Action: func(ctx context.Context, net *Net) error {
			_, err := world.cluster.PutIfNoneMatch(ctx, key, []byte("an object no purge deletes"), nil)
			return err
		}},
		&Step{Actor: "evs1", Action: fi2PurgeAsWork(EvsInstanceWorkPurge, func(ctx context.Context, net *Net) error {
			return world.cluster.Delete(ctx, key)
		})},
	)
	result := fiFormat2Run(t, world, "fi2-purge-other-family", steps, fi2PurgeChecks()...)
	fiRequireViolation(t, result, len(steps)-1, "FI-2", "evs instance evs1/purge, which answered operations, deleted "+key, "no answer deletes anything")
}

// evs1's purge 30 s after the replacement, inside the readers' allowance: FI-2 takes it as no answer, and FI-16 still
// catches it at the delete.
func TestFi16StillJudgesTheInstancesPurgeDelete(t *testing.T) {
	world := newFiFormat2World(t, protocol.RepoKind_REPO_KIND_GENERAL)
	var first, second *fiFormat2Push
	steps := append(fi2PurgeReplaced(world, &first, &second, 30*time.Second),
		&Step{Actor: "evs1", Action: fi2PurgeAsWork(EvsInstanceWorkPurge, world.deleteSegment(&first, "s1"))},
	)
	result := fiFormat2Run(t, world, "fi2-purge-early", steps, fi2PurgeChecks()...)
	fiRequireViolation(t, result, len(steps)-1, "FI-16", "evs1/purge's DELETE", "inside the 1m0s allowance")
	fi2PurgeRequireNo(t, result, "FI-2")
}
