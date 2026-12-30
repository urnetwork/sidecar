// FS-127's purge and drop cases (§11.13, §11.13.1, §22.8; owner decisions 816 and 1586) on the evs world's local tier:
// H's versionless purge, evacuation's sweep and the drop job delete segments from H's own disk, and H dies or its power
// goes inside those deletes. Each time H restarts from its directory alone. The disk removes a segment in two steps, the
// file and then its directory's sync, and a cut between the two brings the file back.
//
//	purge  Fs127PurgeCut, the registered case, H's purge running, each path replaced once or twice:
//	         p.bin  H dies before the removal applies: the replaced content stays until the sweep
//	         q.bin  H dies between the removal and its sync: it is gone, and a power cut after the restart brings it
//	                back no more, as the note of the delete had H sync it as it opened
//	         s.bin  its purge ends, and then the power goes: it stays gone
//	         r.bin  the power goes between the removal and its sync: the content is back, and the sweep takes it
//	         u.bin  H dies between the replacement's head rename and its sync, and the power goes after the restart: the
//	                replacement reads whole before the cut and after it, and a third version's purge runs over it
//	       then the power goes inside the sweep, whose rerun takes what is left: one segment a path stays, its newest.
//	       The twin, Fs127PurgeWhole, cuts nothing.
//	drop   Fs127DropCut, the registered case: x.txt's three versions dropped, y.txt's two kept. The power goes as the
//	       job's start is renamed into the drop table, H dies between the first removal and its sync, and the power goes
//	       between the second's: each time the next run takes the job up, and it ends done with x.txt's listed versions
//	       gone, its newest content and every version of y.txt whole, a last power cut over it included. The twin,
//	       Fs127DropWhole, cuts nothing.
//
// FI-31 judges H's store after every step, with FI-16 (nothing purged before its replacement stands and the allowance
// passed, every newest version whole, purged content never back), FI-17 and, for the drop, FI-27. The sweep and the
// drop job run as the taskworker does, on H's disk: their run ends with H, and what they return then counts for nothing.

package fault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/sidecartest"
)

var (
	Fs127PurgeCase = Register("FS-127", "purge", []Tier{TierT2}, Fs127PurgeCut)
	Fs127DropCase  = Register("FS-127", "drop", []Tier{TierT2}, Fs127DropCut)
)

// Past the 2 minutes a killed drop job's lease stands and the 30 s it lapses after.
const fs127JobLeaseLapsed = 5 * time.Minute

// Both cases' run on H: its world, and the cuts and restarts, which a schedule with faulted false leaves out.
type fs127Deletes struct {
	world   *EvsWorld
	faulted bool
	// how often the store had opened by the end of Setup, and how often the steps restart H
	openCount    int
	restartCount int
}

// The local tier with writerA the repo's admin, H's purge running where purge says so.
func newFs127Deletes(net *Net, faulted bool, purge bool) *fs127Deletes {
	settings := LocalEvsWorldSettings()
	settings.Purge = purge
	settings.Drops = DefaultEvsWorldDropSettings()
	for _, device := range settings.Devices {
		device.Admin = device.Name == "writerA"
	}
	return &fs127Deletes{world: NewEvsWorld(net, settings), faulted: faulted}
}

func (self *fs127Deletes) setup() []*Step {
	return []*Step{
		{Actor: "writerA", Action: self.world.Setup},
		{Actor: "check", Action: self.world.Expect("the store is the holder's, on the local backend", func(ctx context.Context) error {
			blobs := self.world.net.Fakes().Blobs
			if !blobs.Local() {
				return errors.New("the world's store is in memory")
			}
			self.openCount = blobs.LocalOpenCount()
			return nil
		})},
	}
}

// Every restart the steps asked for opened the store again.
func (self *fs127Deletes) opened() *Step {
	return &Step{Actor: "check", Action: self.world.Expect("each restart opened the store again", func(ctx context.Context) error {
		if got := self.world.net.Fakes().Blobs.LocalOpenCount(); got != self.openCount+self.restartCount {
			return fmt.Errorf("the store opened %d times past Setup's, where H restarted %d times", got-self.openCount, self.restartCount)
		}
		return nil
	})}
}

func (self *fs127Deletes) restart() []*Step {
	self.restartCount += 1
	return self.world.RestartHolder()
}

// The power goes and H restarts; nothing with faulted false.
func (self *fs127Deletes) powerLoss() []*Step {
	if !self.faulted {
		return nil
	}
	return append([]*Step{{Actor: "power", Action: self.world.PowerLoss()}}, self.restart()...)
}

// A plan at H's removal of one of the repo's segments from its disk.
func (self *fs127Deletes) atRemoval(result FaultResult) *FaultPlan {
	return self.atSegment(sidecartest.FakeFsRemove, "/", result)
}

// A plan at the sync of the directory such a removal was in.
func (self *fs127Deletes) atRemovalSync(result FaultResult) *FaultPlan {
	return self.atSegment(sidecartest.FakeFsSyncDirectory, "", result)
}

// A plan at a step of H's disk on the directory of the repo's segments, or with below "/" on a file in it.
func (self *fs127Deletes) atSegment(step string, below string, result FaultResult) *FaultPlan {
	key := evsservice.SegmentKey(self.world.RepoId, [32]byte{})
	return &FaultPlan{
		Op: sidecartest.FaultOpFs, Actor: EvsWorldHolder, Result: result, KeyPrefix: step + "/" + key[:strings.LastIndex(key, "/")] + below,
		ClusterId: sidecartest.FakeBlobsDirectory(sidecartest.DefaultFakeBlobsSettings().SegmentClusterId),
	}
}

// The readers' allowance passes and H's purge deletes what fell due, or H dies inside it at plan and restarts.
func (self *fs127Deletes) purge(plan *FaultPlan) []*Step {
	if !self.faulted || plan == nil {
		return purgeCaseAllowance(self.world, EvsWorldHolder)
	}
	return append([]*Step{
		{Fault: plan},
		{Advance: evsservice.DefaultPurgerSettings().Allowance},
		{Actor: "check", Action: self.world.AwaitCrashed(EvsWorldHolder)},
	}, self.restart()...)
}

// A taskworker's run, which H's death at plan ends, and H's restart. Nothing with faulted false.
func (self *fs127Deletes) cut(plan *FaultPlan, run func(ctx context.Context, net *Net) error) []*Step {
	if !self.faulted {
		return nil
	}
	self.restartCount += 1
	return fs127CrashAt(self.world, plan, "taskworker", func(ctx context.Context, net *Net) error {
		// its store died under it: the next run is held to its result
		_ = run(ctx, net)
		return ctx.Err()
	})
}

// path's first content written versionless by writerA, and replaced.
func (self *fs127Deletes) replaced(path string) []*Step {
	return []*Step{
		{Actor: "writerA", Action: self.world.WriteVersioning("writerA", path, fs127Replaced(path, 1), sidecar.EvsVersioningOff)},
		{Actor: "writerA", Action: self.world.WriteVersioning("writerA", path, fs127Replaced(path, 2), "")},
	}
}

func fs127Replaced(path string, version int) []byte {
	return fs72Kind5Content(fmt.Sprintf("fs127 %s %d", path, version))
}

// ----- the purge -----

// See the file header.
func Fs127PurgeCut(net *Net) *Schedule {
	schedule := fs127PurgeSchedule(net, true)
	schedule.Twin = Fs127PurgeWhole
	return schedule
}

// Fs127PurgeCut with no cut and no restart: H's purge takes each replaced content as its allowance passes.
func Fs127PurgeWhole(net *Net) *Schedule {
	return fs127PurgeSchedule(net, false)
}

func fs127PurgeSchedule(net *Net, faulted bool) *Schedule {
	run := newFs127Deletes(net, faulted, true)
	world := run.world
	paths := []string{"p.bin", "q.bin", "r.bin", "s.bin", "u.bin"}
	steps := run.setup()

	steps = append(steps, run.replaced("p.bin")...)
	steps = append(steps, run.purge(run.atRemoval(CrashBeforeApply))...)
	steps = append(steps, []*Step{
		{Actor: "check", Action: holdCaseVersionStored(world, "p.bin", 1, faulted)},
		{Actor: "reader", Action: world.Verify("reader", "p.bin")},
	}...)

	steps = append(steps, run.replaced("q.bin")...)
	steps = append(steps, run.purge(run.atRemoval(CrashAfterApply))...)
	steps = append(steps, &Step{Actor: "check", Action: holdCaseVersionStored(world, "q.bin", 1, false)})
	steps = append(steps, run.replaced("s.bin")...)
	steps = append(steps, run.purge(nil)...)
	steps = append(steps, &Step{Actor: "check", Action: holdCaseVersionStored(world, "s.bin", 1, false)})
	steps = append(steps, run.powerLoss()...)
	steps = append(steps, []*Step{
		{Actor: "check", Action: holdCaseVersionStored(world, "q.bin", 1, false)},
		{Actor: "check", Action: holdCaseVersionStored(world, "s.bin", 1, false)},
		{Actor: "reader", Action: world.Verify("reader", "p.bin", "q.bin", "s.bin")},
	}...)

	steps = append(steps, run.replaced("r.bin")...)
	steps = append(steps, run.purge(run.atRemovalSync(PowerLoss))...)
	steps = append(steps, []*Step{
		{Actor: "check", Action: holdCaseVersionStored(world, "r.bin", 1, faulted)},
		{Actor: "reader", Action: world.Verify("reader", "r.bin")},
	}...)

	steps = append(steps, &Step{Actor: "writerA", Action: world.WriteVersioning("writerA", "u.bin", fs127Replaced("u.bin", 1), sidecar.EvsVersioningOff)})
	if faulted {
		run.restartCount += 1
		steps = append(steps, fs127CrashAt(world, &FaultPlan{KeyPrefix: sidecartest.FakeFsRename + "/" + evsservice.HeadRepoPrefix(world.RepoId), Result: CrashAfterApply},
			"writerA", world.WriteVersioningAny("writerA", "u.bin", fs127Replaced("u.bin", 2), ""))...)
	} else {
		steps = append(steps, &Step{Actor: "writerA", Action: world.WriteVersioning("writerA", "u.bin", fs127Replaced("u.bin", 2), "")})
	}
	// once a reader was shown the replacement, no power cut puts the replaced content back
	steps = append(steps, &Step{Actor: "reader", Action: fs127ReadsHead(world, "reader", "u.bin", fs127Replaced("u.bin", 2))})
	steps = append(steps, run.powerLoss()...)
	steps = append(steps, []*Step{
		{Actor: "reader", Action: fs127ReadsHead(world, "reader", "u.bin", fs127Replaced("u.bin", 2))},
		{Actor: "writerA", Action: world.WriteVersioning("writerA", "u.bin", fs127Replaced("u.bin", 3), "")},
	}...)
	steps = append(steps, run.purge(nil)...)
	steps = append(steps, &Step{Actor: "reader", Action: world.Verify("reader", paths...)})

	// a day on, the sweep takes what no purge did
	sweep := world.EvacuateAt(sidecar.EvsRepoFormat2, holdCaseNoAlarms)
	steps = append(steps, &Step{Advance: 30 * time.Hour})
	steps = append(steps, run.cut(run.atRemovalSync(PowerLoss), sweep)...)
	steps = append(steps, &Step{Actor: "reader", Action: world.Verify("reader", paths...)})
	steps = append(steps, &Step{Actor: "taskworker", Action: sweep})
	whole := func() []*Step {
		return []*Step{
			{Actor: "check", Action: world.ExpectStoredKeyCount("each path's newest content alone", true, "seg/", len(paths))},
			{Actor: "reader", Action: world.Verify("reader", paths...)},
		}
	}
	steps = append(steps, whole()...)
	for _, path := range paths {
		steps = append(steps, &Step{Actor: "reader", Action: world.ReadVersionEnds("reader", path, 1, EvsWorldReadsCollected())})
	}
	if faulted {
		steps = append(steps, run.powerLoss()...)
		steps = append(steps, whole()...)
	}
	steps = append(steps, run.opened())
	return &Schedule{
		Id: "FS-127 purge", Steps: steps, Tiers: []Tier{TierT2},
		Check: append(fs127Checks(world), world.FormatHolds(), FI(5), FI(16), FI(17)),
	}
}

// A step action: device reads path's newest version from H's head as content.
func fs127ReadsHead(world *EvsWorld, device string, path string, content []byte) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		out := &bytes.Buffer{}
		if _, err := world.Device(device).Repo.ReadHead(ctx, &sidecar.EvsReadArgs{Path: path, Fresh: true}, out); err != nil {
			return fmt.Errorf("%s's read of %q: %w", device, path, err)
		}
		if !bytes.Equal(out.Bytes(), content) {
			return fmt.Errorf("%s read %q as %d bytes that are not its replacement's", device, path, out.Len())
		}
		return nil
	}
}

// ----- the drop -----

// See the file header.
func Fs127DropCut(net *Net) *Schedule {
	schedule := fs127DropSchedule(net, true)
	schedule.Twin = Fs127DropWhole
	return schedule
}

// Fs127DropCut with no cut and no restart: one run of the job ends the drop.
func Fs127DropWhole(net *Net) *Schedule {
	return fs127DropSchedule(net, false)
}

func fs127DropSchedule(net *Net, faulted bool) *Schedule {
	run := newFs127Deletes(net, faulted, false)
	world := run.world
	const listedCount = 3
	job := world.RunDropJob("taskworker", nil)
	// what stands between two runs: the drop in state, goneCount of x.txt's listed segments gone, nothing else
	stands := func(state evsservice.DropState, goneCount int) []*Step {
		return []*Step{
			{Actor: "check", Action: world.ExpectDropState("x.txt", state)},
			{Actor: "check", Action: fs127ListedGone(world, "x.txt", listedCount, goneCount)},
			{Actor: "check", Action: fs127ListedGone(world, "y.txt", 2, 0)},
			{Actor: "reader", Action: world.Verify("reader", "x.txt", "y.txt")},
			{Actor: "reader", Action: world.ReadVersionEnds("reader", "x.txt", 1, EvsWorldReadsDropped())},
			{Actor: "reader", Action: world.ReadVersionEnds("reader", "y.txt", 1, EvsWorldReadsContent(fsDropWritten("y.txt", 1, fsDropUploadContent)))},
		}
	}

	steps := run.setup()
	steps = append(steps, fsDropWrites(world, "writerA", "x.txt", listedCount, fsDropUploadContent)...)
	steps = append(steps, fsDropWrites(world, "writerB", "y.txt", 2, fsDropUploadContent)...)
	steps = append(steps, []*Step{
		{Actor: "writerA", Action: world.Drop("writerA", "x.txt", true)},
		{Advance: 50 * time.Hour},
		{Actor: "taskworker", Action: world.EvacuateAt(sidecar.EvsRepoFormat2, nil)},
	}...)
	if faulted {
		table := evsservice.DropsKey(world.RepoId)
		start := &FaultPlan{KeyPrefix: sidecartest.FakeFsRename + "/" + table[:strings.LastIndex(table, "/")+1], Result: PowerLoss}
		steps = append(steps, run.cut(start, job)...)
		steps = append(steps, stands(evsservice.DropStatePending, 0)...)
		steps = append(steps, run.cut(run.atRemoval(CrashAfterApply), job)...)
		steps = append(steps, stands(evsservice.DropStateExecuting, 1)...)
		steps = append(steps, &Step{Advance: fs127JobLeaseLapsed})
		steps = append(steps, run.cut(run.atRemovalSync(PowerLoss), job)...)
		steps = append(steps, stands(evsservice.DropStateExecuting, 1)...)
		steps = append(steps, &Step{Advance: fs127JobLeaseLapsed})
	}
	steps = append(steps, &Step{Actor: "taskworker", Action: job})
	steps = append(steps, stands(evsservice.DropStateDone, listedCount)...)
	if faulted {
		steps = append(steps, run.powerLoss()...)
		steps = append(steps, stands(evsservice.DropStateDone, listedCount)...)
	}
	steps = append(steps, run.opened())
	return &Schedule{
		Id: "FS-127 drop", Steps: steps, Tiers: []Tier{TierT2},
		Check: append(fs127Checks(world), world.FormatHolds(), FI(16), FI(17), FI(27)),
	}
}

// A step action: of the segments path's first versionCount versions uploaded, one each, exactly goneCount are gone.
func fs127ListedGone(world *EvsWorld, path string, versionCount int, goneCount int) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		entries, err := world.CommittedEntries(path)
		if err != nil {
			return err
		}
		if len(entries) != versionCount {
			return fmt.Errorf("%s has %d written versions, not %d", path, len(entries), versionCount)
		}
		cluster, err := net.Host().Blobs.SegmentCluster()
		if err != nil {
			return err
		}
		segmentCount, gone := 0, 0
		for _, entry := range entries {
			for _, id := range entry.SegmentIds() {
				segmentCount += 1
				_, err := cluster.Head(sidecartest.InspectContext(ctx), evsservice.SegmentKey(world.RepoId, [32]byte(id)))
				switch {
				case errors.Is(err, sidecar.ErrBlobNotFound):
					gone += 1
				case err != nil:
					return err
				}
			}
		}
		if segmentCount != versionCount || gone != goneCount {
			return fmt.Errorf("%d of %s's %d segments are gone, not %d of %d", gone, path, segmentCount, goneCount, versionCount)
		}
		return nil
	}
}
