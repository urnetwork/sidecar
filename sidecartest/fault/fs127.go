// FS-127 (§11.13.1's backend row, §22.8; D-TEST-19; owner decision 816; EVS1-M2-51) at M2, in process, on the evs
// world's local tier (evs_world_local.go): one holder H, the Net's FakeBlobs on the local backend over T2's FakeFs,
// serving two writers and a reader of its network as an island serves its own device's sidecars. H is killed, or the
// disk's power cut, at writes, syncs and renames of the store's files through pushes, a fold and the nightly pass,
// and each time H restarts from its directory alone:
//
//   - a segment's write lands and H dies before the push answers; the push is unknown, its retry commits;
//   - the power goes as a push renames its head into place; H opens at its last committed head with that head's
//     closure, and every acknowledged push reads back;
//   - H dies before a sync of the metadata cluster, at a push's batch record or slot;
//   - H dies after a rename in a fold, a log page or an index object; the fold runs again on the restarted H;
//   - a write whose sync fails commits nothing, and the next push lands;
//   - a second process opening H's directory while H runs is refused (ErrStorageHeld);
//   - the nightly pass, its orphan GC among it, killed mid-run after a LIST, deletes nothing a committed head names,
//     and its rerun completes;
//   - each restart opens the store again (FakeBlobs.LocalOpenCount) on an engine built again, so H's leases, push
//     sequence, hints and head cache are dropped with its process.
//
// FI-31's oracle checks FI-1, FI-2, FI-6 and FI-15 on H's store after every step (fi31.go), beside FI-3 and the world's
// outcome rules. The twin, Fs127NoFault: the same pushes, fold and pass with no fault, every push landing at once.
//
// Fs127EveryStep is the exhaustive form the row asks for, one rerun per disk step of a push with H killed there and
// again with the power cut there; the registered case takes the points above, and the exhaustive runs are the review
// phase's (fs127_test.go runs a bounded sample). Gaps, held as the report names them: the seal of a git-mode ref under
// a dropped lease, a CONSUME and an ERASE are not driven on the local tier yet (the world's git and erasure steps
// build on the hosted tier's instances), nor FS-2's and FS-3's schedules with H in evs's place; the hint version rule
// after a restart is not judged; the M5 case over evs/store is storage-socket's and the M10 purge and drop cases later.

package fault

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/sidecartest"
)

var Fs127 = Register("FS-127", "", []Tier{TierT2}, Twin(Fs127HolderCrashes, Fs127NoFault))

// A disk fault at H, armed before an action whose run reaches it, and the steps that end the action and restart H.
func fs127CrashAt(world *EvsWorld, plan *FaultPlan, actor string, action func(ctx context.Context, net *Net) error) []*Step {
	holder := EvsWorldHolder
	plan.Op = sidecartest.FaultOpFs
	plan.Actor = holder
	steps := []*Step{{Fault: plan}}
	if actor == holder {
		// H's own step: the crash ends it where it stands
		steps = append(steps, &Step{Actor: holder, Action: action})
	} else {
		steps = append(steps,
			&Step{Actor: actor, Action: action, Background: true},
			&Step{Actor: holder, Await: FaultFired},
			&Step{Actor: holder, Kill: true},
			&Step{Actor: actor, Join: true},
		)
		return append(steps, &Step{Actor: holder, Restart: holder})
	}
	return append(steps, world.RestartHolder()...)
}

// The writes, fold and pass both schedules share, each fault only where faulted says.
func fs127Steps(world *EvsWorld, faulted bool) []*Step {
	holder := EvsWorldHolder
	segmentDirectory := sidecartest.FakeBlobsDirectory(sidecartest.DefaultFakeBlobsSettings().SegmentClusterId)
	metaDirectory := sidecartest.FakeBlobsDirectory(sidecartest.DefaultFakeBlobsSettings().MetadataClusterIds[0])
	segmentContent := EvsWorldContent("fs127 segment", 64*1024)
	opens := 0
	steps := []*Step{
		{Actor: "writerA", Action: world.Setup},
		{Actor: "check", Action: world.Expect("the store is the holder's, on the local backend", func(ctx context.Context) error {
			blobs := world.net.Fakes().Blobs
			if !blobs.Local() {
				return errors.New("the world's store is in memory")
			}
			opens = blobs.LocalOpenCount()
			return nil
		})},
		{Actor: "writerA", Action: world.WriteMany("writerA", "a/%03d", 0, 3)},
		{Actor: "writerB", Action: world.WriteMany("writerB", "b/%03d", 0, 3)},
	}
	write := func(writer string, path string, content []byte) func(ctx context.Context, net *Net) error {
		if faulted {
			return world.WriteAny(writer, path, content)
		}
		return world.Write(writer, path, content)
	}
	crash := func(plan *FaultPlan, actor string, action func(ctx context.Context, net *Net) error) []*Step {
		if !faulted {
			return []*Step{{Actor: actor, Action: action}}
		}
		return fs127CrashAt(world, plan, actor, action)
	}

	// a segment's write lands and H dies before the push answers
	steps = append(steps, crash(&FaultPlan{ClusterId: segmentDirectory, KeyPrefix: sidecartest.FakeFsWrite + "/", Result: CrashAfterApply},
		"writerA", write("writerA", "seg.bin", segmentContent))...)
	steps = append(steps,
		&Step{Actor: "reader", Action: world.Verify("reader", "seg.bin", "a/000", "b/002")},
		&Step{Actor: "writerA", Action: world.Write("writerA", "seg.bin", segmentContent)},
	)
	// the power goes as a push renames its head into place
	steps = append(steps, crash(&FaultPlan{KeyPrefix: sidecartest.FakeFsRename + "/" + evsservice.HeadRepoPrefix(world.RepoId), Result: PowerLoss},
		"writerB", write("writerB", "head.txt", EvsWorldContent("fs127 head", 100)))...)
	steps = append(steps,
		&Step{Actor: "reader", Action: world.Verify("reader", "head.txt", "seg.bin", "a/002", "b/000")},
		&Step{Actor: "writerB", Action: world.Write("writerB", "head.txt", EvsWorldContent("fs127 head again", 100))},
	)
	// H dies before a sync of the metadata cluster
	steps = append(steps, crash(&FaultPlan{ClusterId: metaDirectory, KeyPrefix: sidecartest.FakeFsSync + "/", Result: CrashBeforeApply},
		"writerA", write("writerA", "sync.txt", EvsWorldContent("fs127 sync", 100)))...)
	steps = append(steps,
		&Step{Actor: "reader", Action: world.Verify("reader", "sync.txt", "head.txt")},
		&Step{Actor: "writerA", Action: world.Write("writerA", "sync.txt", EvsWorldContent("fs127 sync again", 100))},
		&Step{Actor: "writerA", Action: world.WriteMany("writerA", "c/%03d", 0, 4)},
	)
	// H dies after a rename in a fold; the fold runs again on the restarted H
	steps = append(steps, crash(&FaultPlan{ClusterId: metaDirectory, KeyPrefix: sidecartest.FakeFsRename + "/", Result: CrashAfterApply},
		holder, world.Fold(holder))...)
	steps = append(steps,
		&Step{Actor: holder, Action: world.Fold(holder)},
		&Step{Actor: "reader", Action: world.Verify("reader", "c/003", "sync.txt", "seg.bin")},
	)
	// a write whose sync fails commits nothing, and the next push lands
	if faulted {
		steps = append(steps,
			&Step{Fault: &FaultPlan{Op: sidecartest.FaultOpFs, ClusterId: metaDirectory, KeyPrefix: sidecartest.FakeFsSync + "/", Result: FailBeforeApply, Actor: holder}},
			&Step{Actor: "writerB", Action: world.WriteAny("writerB", "failed.txt", EvsWorldContent("fs127 failed sync", 100))},
		)
	}
	steps = append(steps,
		&Step{Actor: "writerB", Action: world.Write("writerB", "failed.txt", EvsWorldContent("fs127 after the failed sync", 100))},
		&Step{Actor: "reader", Action: world.Verify("reader", "failed.txt", "head.txt")},
		// a second opener of H's directory while H runs
		&Step{Actor: "intruder", Action: world.Expect("a second opener is refused", func(ctx context.Context) error {
			_, err := sidecar.OpenStorageBackend(world.HolderDisk().Process(ctx), metaDirectory, nil, nil)
			if !errors.Is(err, sidecar.ErrStorageHeld) {
				return fmt.Errorf("a second process opening H's directory: %v", err)
			}
			return nil
		})},
		&Step{Advance: 26 * time.Hour},
		&Step{Actor: "evacuator", Action: world.Evacuate()},
		&Step{Advance: 25 * time.Hour},
	)
	// the nightly pass dies after a LIST, and its rerun completes
	if faulted {
		steps = append(steps,
			&Step{Fault: &FaultPlan{Op: sidecartest.FaultOpList, Result: CrashAfterApply, Actor: "gc"}},
			&Step{Actor: "gc", Action: world.Nightly()},
			&Step{Actor: "gc", Kill: true},
			&Step{Actor: "gc", Restart: "gc"},
		)
	}
	steps = append(steps,
		&Step{Actor: "gc", Action: world.Nightly()},
		&Step{Actor: "reader", Action: world.Verify("reader", "seg.bin", "head.txt", "sync.txt", "failed.txt", "a/000", "b/001", "c/002")},
		&Step{Actor: "check", Action: world.Expect("each restart opened the store again", func(ctx context.Context) error {
			restarts := 0
			if faulted {
				restarts = 4
			}
			if got := world.net.Fakes().Blobs.LocalOpenCount(); got != opens+restarts {
				return fmt.Errorf("the store opened %d times past Setup's, where H restarted %d times", got-opens, restarts)
			}
			return nil
		})},
	)
	return steps
}

// The checks FS-127 names: FI-31, which holds the store to FI-1, FI-2, FI-6 and FI-15, beside FI-3 and the world's own.
func fs127Checks(world *EvsWorld) []Invariant {
	return []Invariant{FI(31), FI(3), world.Outcomes(), world.NoAlarms()}
}

// See the file header.
func Fs127HolderCrashes(net *Net) *Schedule {
	world := NewEvsWorld(net, LocalEvsWorldSettings())
	return &Schedule{Id: "FS-127", Steps: fs127Steps(world, true), Check: fs127Checks(world), Tiers: []Tier{TierT2}}
}

// See the file header.
func Fs127NoFault(net *Net) *Schedule {
	world := NewEvsWorld(net, LocalEvsWorldSettings())
	return &Schedule{Id: "FS-127", Steps: fs127Steps(world, false), Check: fs127Checks(world), Tiers: []Tier{TierT2}}
}

// The disk steps FS-127 faults one at a time.
var Fs127StepKinds = []string{sidecartest.FakeFsWrite, sidecartest.FakeFsSync, sidecartest.FakeFsRename}

// FS-127's exhaustive form for one push: Setup and three commits, then writerA's push of a segment with H killed at
// the nth disk step of kind, or the power cut there, H restarted from its directory alone, the push retried to commit
// and every path read back, under FI-31. A run whose fault never fires (Run's "never fired") has passed the push's last such step, which ends the
// enumeration of kind.
func Fs127EveryStep(kind string, nth int, result FaultResult) Builder {
	return func(net *Net) *Schedule {
		world := NewEvsWorld(net, LocalEvsWorldSettings())
		content := EvsWorldContent("fs127 every step", 64*1024)
		steps := []*Step{
			{Actor: "writerA", Action: world.Setup},
			{Actor: "writerA", Action: world.WriteMany("writerA", "a/%03d", 0, 3)},
		}
		steps = append(steps, fs127CrashAt(world, &FaultPlan{KeyPrefix: kind + "/", Nth: nth, Result: result}, "writerA",
			world.WriteAny("writerA", "p.bin", content))...)
		steps = append(steps,
			&Step{Actor: "reader", Action: world.Verify("reader", "p.bin", "a/000", "a/002")},
			&Step{Actor: "writerA", Action: world.Write("writerA", "p.bin", content)},
			&Step{Actor: "reader", Action: world.Verify("reader", "p.bin")},
		)
		return &Schedule{
			Id:    fmt.Sprintf("FS-127 %s at %s %d", result, kind, nth),
			Steps: steps, Check: fs127Checks(world), Tiers: []Tier{TierT2},
		}
	}
}
