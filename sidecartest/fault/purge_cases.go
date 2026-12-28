// The versionless purge's schedules, FS-64 to FS-67 (§22.8; §11.13's purge, who, staged, sweep and removal rows, FI-1,
// FI-16, FI-17; owner decision 1586: real deletion from the first day, and nothing readable ever deleted) on the evs
// world with each instance's purge running (EvsWorldSettings.Purge, evs_world_purge.go). In every one the readers' own
// read of the newest version follows each deletion, and evacuation's sweep runs a day on.
//
//	FS-64  Fs64ReaderAcrossAPurge, the registered case: p.bin, 9 MiB in two chunks, versionless. The reader holds the
//	       first version's locators from a head read, paused with that answer in hand (purgeCaseReaderHolds) and no
//	       request open, which the client itself would end before the allowance does, while evs1 commits the
//	       replacement; nothing goes before the 60 s allowance, then both replaced chunks do, and the reader, released,
//	       reads the replacement and alarms on nothing. The replaced version reads collected, its signed entry still in the history. The twin,
//	       Fs64NothingReplaced, writes once and deletes nothing.
//	       Fs64CachedHead: the replacement's write of the head cache fails, so evsr serves the replaced head after the
//	       purge; the reader, which never had the replaced content, is answered the replacement.
//	       Fs64CitedElsewhere: a device that still holds the replaced version, as one that was away does, pushes a new
//	       path naming its segment, inside the allowance and after the purge: refused 409 VERSIONING both times, so no
//	       version ever names what the purge takes
//	FS-65  Fs65LostAnswer, the registered case: the replacement's head CAS applied, its answer lost and evs1's reads of
//	       the head failing: evs1 deletes nothing; the client's retry finds the push committed on evs2, and the replaced
//	       content is gone after evacuation's sweep at the latest. The twin, Fs65Answered, loses nothing.
//	       Fs65Killed*: p.bin and q.bin replaced, and evs1 killed at the certainty, before its first DELETE applied, or
//	       right after it: what it left stays until the sweep, which deletes the rest. Fs65DeleteAnswerLost: the first
//	       DELETE applied, its answer lost. Fs65ClockAhead: evs1 on a clock 150 ms ahead of the store's: no DELETE of
//	       its own before 60 s of checked time (FI-16), the rest the sweep's.
//	       Fs65TwoSweeps: two evacuations sweep the same candidates at once, the second running whole while the first
//	       stands before its first DELETE: an object already gone counts as done, and nothing else goes
//	FS-66  Fs66StagedAcrossEvacuation, the registered case: h.txt and s.txt staged in their pushes' records, h.txt
//	       replaced 10 min on. Evacuation, killed before its first batch DELETE and run again, writes s.txt's and h.txt's
//	       newest content to seg/, and never h.txt's replaced one; a reader finds each at every stage. s.txt replaced
//	       after that is purged by evs1. The twin, Fs66StagedNotKilled, runs evacuation once.
//	       Fs66ReplacementPending: the push that replaces d.txt dies before its head CAS and is still pending at the
//	       evacuation: d.txt's committed content is written to seg/, the dead push's never
//	FS-67  Fs67DirectoryRemoved, the registered case (T2): dir, holding a kind-5 file and a staged one, removed by one
//	       push that lists them: the kind-5 content goes after the allowance, the staged one's with its batch, and
//	       dir/a.bin written again below the removed directory keeps its own content through the fold, the sweep and the
//	       markers' collection, due once the fold has passed the removal by a base range. The twin, Fs67NothingRemoved, removes nothing and deletes nothing.
//	       Fs67RemovalRacesAWrite: the removal held before its head CAS while another device replaces a listed file: the
//	       survivor's content stays whole
//
// On a Net whose clusters have not passed settle (fsDropSettled), as a T3 stack that records no build has not, nothing is
// deleted, and each schedule holds the purge and the sweep to that.

package fault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

var (
	Fs64Case = Register("FS-64", "", []Tier{TierT2, TierT3}, Fs64ReaderAcrossAPurge)
	Fs65Case = Register("FS-65", "", []Tier{TierT2, TierT3}, Fs65LostAnswer)
	Fs66Case = Register("FS-66", "", []Tier{TierT2, TierT3}, Fs66StagedAcrossEvacuation)
	Fs67Case = Register("FS-67", "", []Tier{TierT2}, Fs67DirectoryRemoved)
)

// Past the 25 h a minute's batch stays, and a minute more: the evacuation then takes it.
const purgeCaseAged = 25*time.Hour + 2*time.Minute

// Where the reader stands with a head read's answer verified and the head pinned, its segments not asked for yet: the
// evs client's own barrier.
const purgeCaseReaderHolds = "evs.pin.raise.after"

// How long an instance gathers its usage here: past the readers' allowance, on whose end the producer's own 60 s window
// would close. The purge that falls due there counts what it deletes in that window, and in FS-65's killed cases ends the
// instance, so a run's reports, which are host writes that §22.8's unknown rule loses one at a time, would differ from
// the dry run's.
const purgeCaseUsageWindow = time.Hour

// A general repo whose instances purge: admin writes through adminInstances, evs1 then evs2 with none given, writer
// through evs2 then evs1, and reader reads through evsr.
func newPurgeCaseWorld(net *Net, adminInstances ...string) *EvsWorld {
	settings := fsDropWorldSettings(protocol.RepoKind_REPO_KIND_GENERAL, false)
	settings.Purge = true
	settings.UsageWindowTimeout = purgeCaseUsageWindow
	if 0 < len(adminInstances) {
		settings.Devices[0].Instances = adminInstances
	}
	return NewEvsWorld(net, settings)
}

func purgeCaseChecks(world *EvsWorld) []Invariant {
	return world.Checks(world.FormatHolds(), FI(5), FI(16), FI(17))
}

func purgeCaseSchedule(id string, world *EvsWorld, steps []*Step, tiers ...Tier) *Schedule {
	return &Schedule{Id: id, Steps: steps, Check: purgeCaseChecks(world), Tiers: tiers}
}

// The readers' allowance passed since the last commit, and the instances' purges done with what fell due.
func purgeCaseAllowance(world *EvsWorld, instances ...string) []*Step {
	return []*Step{
		{Advance: evsservice.DefaultPurgerSettings().Allowance},
		{Actor: "check", Action: world.AwaitPurge(instances...)},
	}
}

// Evacuation a day on, whose sweep deletes what no purge took, alarming on nothing.
func purgeCaseSweep(world *EvsWorld) []*Step {
	return []*Step{
		{Advance: 30 * time.Hour},
		{Actor: "taskworker", Action: world.EvacuateAt(sidecar.EvsRepoFormat2, holdCaseNoAlarms)},
	}
}

// ----- FS-64 -----

// See the file header.
func Fs64ReaderAcrossAPurge(net *Net) *Schedule {
	schedule := fs64Schedule(net, true)
	schedule.Twin = Fs64NothingReplaced
	return schedule
}

// Fs64ReaderAcrossAPurge with no replacement: nothing is deleted.
func Fs64NothingReplaced(net *Net) *Schedule {
	return fs64Schedule(net, false)
}

func fs64Schedule(net *Net, replaced bool) *Schedule {
	world := newPurgeCaseWorld(net)
	settled := fsDropSettled(net)
	mark := &EvsWorldStoreMark{}
	first, second := fs68ChunkedContent("fs64 p 1"), fs68ChunkedContent("fs64 p 2")
	steps := []*Step{
		{Actor: "admin", Action: world.Setup},
		{Actor: "admin", Action: world.WriteVersioning("admin", "p.bin", first, sidecar.EvsVersioningOff)},
		{Actor: "check", Action: world.MarkStore(mark)},
		// the reader holds the first version's locators, its segments not asked for yet
		{Actor: "reader", Action: world.VerifyAcross("reader", "p.bin"), Background: true},
		{Actor: "reader", Await: purgeCaseReaderHolds},
	}
	if replaced {
		steps = append(steps, []*Step{
			{Actor: "admin", Action: world.WriteVersioning("admin", "p.bin", second, "")},
			{Advance: evsservice.DefaultPurgerSettings().Allowance - time.Second},
			{Actor: "check", Action: world.NoSegmentDeletesSince(mark)},
			{Advance: time.Second},
			{Actor: "check", Action: world.AwaitPurge("evs1")},
			{Actor: "check", Action: holdCaseVersionStored(world, "p.bin", 1, !settled)},
			{Actor: "check", Action: holdCaseVersionStored(world, "p.bin", 2, true)},
		}...)
	} else {
		steps = append(steps, purgeCaseAllowance(world, "evs1")...)
	}
	steps = append(steps, []*Step{
		{Release: []string{sidecartest.ActorBarrierSite("reader", purgeCaseReaderHolds)}},
		{Actor: "reader", Join: true},
		{Actor: "reader", Action: world.Verify("reader", "p.bin")},
		{Actor: "reader", Action: world.VerifyCached("reader", "p.bin")},
	}...)
	if replaced && settled {
		steps = append(steps, &Step{Actor: "reader", Action: world.ReadVersionEnds("reader", "p.bin", 1, EvsWorldReadsCollected())})
	}
	steps = append(steps, purgeCaseSweep(world)...)
	if !replaced {
		steps = append(steps, &Step{Actor: "check", Action: world.NoSegmentDeletesSince(mark)})
	}
	steps = append(steps, &Step{Actor: "reader", Action: world.Verify("reader", "p.bin")})
	return purgeCaseSchedule("FS-64", world, steps, TierT2, TierT3)
}

// See the file header.
func Fs64CachedHead(net *Net) *Schedule {
	world := newPurgeCaseWorld(net)
	steps := []*Step{
		{Actor: "admin", Action: world.Setup},
		{Actor: "admin", Action: world.WriteVersioning("admin", "p.bin", fs72Kind5Content("fs64 cached 1"), sidecar.EvsVersioningOff)},
		// by another device: the reader's own would keep the content, and read it on a cached head with nothing asked of evs
		{Actor: "writer", Action: world.VerifyCached("writer", "p.bin")},
		// the replacement's step 8 fails its write of the head's cache entry, which keeps the replaced head
		{Fault: &FaultPlan{Op: sidecartest.FaultOpRedis, KeyPrefix: evsservice.HeadCacheKey(world.RepoId), Result: FailBeforeApply, Actor: "evs1", WritesOnly: true}},
		{Actor: "admin", Action: world.WriteVersioning("admin", "p.bin", fs72Kind5Content("fs64 cached 2"), "")},
	}
	steps = append(steps, purgeCaseAllowance(world, "evs1")...)
	if fsDropSettled(net) {
		// with the replaced segment gone, a reader on the cached head must still be answered: by the replacement, the
		// only content the ledger allows
		steps = append(steps, []*Step{
			{Actor: "check", Action: holdCaseVersionStored(world, "p.bin", 1, false)},
			{Actor: "reader", Action: world.VerifyCached("reader", "p.bin")},
		}...)
	}
	steps = append(steps, &Step{Actor: "reader", Action: world.Verify("reader", "p.bin")})
	return purgeCaseSchedule("FS-64 cached head", world, steps, TierT2)
}

// See the file header.
func Fs64CitedElsewhere(net *Net) *Schedule {
	world := newPurgeCaseWorld(net)
	inside, after := &EvsWorldPosted{}, &EvsWorldPosted{}
	replaced := func() (*EvsWorldCommittedEntry, error) {
		entries, err := world.CommittedEntries("p.bin")
		if err != nil {
			return nil, err
		}
		if len(entries) != 2 {
			return nil, fmt.Errorf("p.bin has %d committed versions, not 2", len(entries))
		}
		return entries[0], nil
	}
	refused := func(label string, posted *EvsWorldPosted) []*Step {
		return []*Step{
			{Actor: "writer", Action: world.PostPlan("writer", nil, posted, world.ReuseFill(label, replaced))},
			{Actor: "check", Action: EvsWorldExpectPosted(posted, http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_VERSIONING)},
		}
	}
	steps := []*Step{
		{Actor: "admin", Action: world.Setup},
		{Actor: "admin", Action: world.WriteVersioning("admin", "p.bin", fs72Kind5Content("fs64 cited 1"), sidecar.EvsVersioningOff)},
		{Actor: "admin", Action: world.WriteVersioning("admin", "p.bin", fs72Kind5Content("fs64 cited 2"), "")},
	}
	steps = append(steps, refused("a copy inside the allowance", inside)...)
	steps = append(steps, purgeCaseAllowance(world, "evs1")...)
	steps = append(steps, &Step{Actor: "check", Action: holdCaseVersionStored(world, "p.bin", 1, !fsDropSettled(net))})
	steps = append(steps, refused("a copy after the purge", after)...)
	steps = append(steps, &Step{Actor: "reader", Action: world.Verify("reader", "p.bin")})
	return purgeCaseSchedule("FS-64 cited elsewhere", world, steps, TierT2)
}

// ----- FS-65 -----

// See the file header.
func Fs65LostAnswer(net *Net) *Schedule {
	schedule := fs65LostSchedule(net, true)
	schedule.Twin = Fs65Answered
	return schedule
}

// Fs65LostAnswer with every answer given.
func Fs65Answered(net *Net) *Schedule {
	return fs65LostSchedule(net, false)
}

func fs65LostSchedule(net *Net, lost bool) *Schedule {
	world := newPurgeCaseWorld(net)
	mark := &EvsWorldStoreMark{}
	headPrefix := evsservice.HeadRepoPrefix(world.RepoId)
	steps := []*Step{
		{Actor: "admin", Action: world.Setup},
		{Actor: "admin", Action: world.WriteVersioning("admin", "p.bin", fs72Kind5Content("fs65 p 1"), sidecar.EvsVersioningOff)},
		{Actor: "check", Action: world.MarkStore(mark)},
	}
	if lost {
		steps = append(steps, []*Step{
			{Actor: "admin", Action: world.WriteVersioning("admin", "p.bin", fs72Kind5Content("fs65 p 2"), ""), Background: true},
			// the first version's CAS passes first
			{Actor: "evs1", Await: evsservice.BarrierHeadCasBefore, AwaitSkip: 1},
			{Fault: &FaultPlan{Op: sidecartest.FaultOpPut, KeyPrefix: headPrefix, Result: ApplyThenDrop, Actor: "evs1", WritesOnly: true}},
			{Fault: &FaultPlan{Op: sidecartest.FaultOpGet, KeyPrefix: headPrefix, Result: FailBeforeApply, Actor: "evs1", Repeat: -1}},
			{Release: []string{sidecartest.ActorBarrierSite("evs1", evsservice.BarrierHeadCasBefore)}},
			{Actor: "admin", Join: true},
			{Actor: "check", Action: world.ExpectCommitted("admin", "p.bin")},
		}...)
	} else {
		steps = append(steps, &Step{Actor: "admin", Action: world.WriteVersioning("admin", "p.bin", fs72Kind5Content("fs65 p 2"), "")})
	}
	steps = append(steps, &Step{Actor: "check", Action: world.NoSegmentDeletesSince(mark)})
	steps = append(steps, purgeCaseAllowance(world, "evs1", "evs2")...)
	if lost {
		// evs1 never learned that the push committed: nothing went by its hand
		steps = append(steps, &Step{Actor: "check", Action: world.NoSegmentDeletesBySince(mark, "evs1")})
	}
	steps = append(steps, &Step{Actor: "reader", Action: world.Verify("reader", "p.bin")})
	steps = append(steps, purgeCaseSweep(world)...)
	steps = append(steps, []*Step{
		{Actor: "check", Action: holdCaseVersionStored(world, "p.bin", 1, !fsDropSettled(net))},
		{Actor: "check", Action: holdCaseVersionStored(world, "p.bin", 2, true)},
		{Actor: "reader", Action: world.Verify("reader", "p.bin")},
	}...)
	return purgeCaseSchedule("FS-65", world, steps, TierT2, TierT3)
}

// p.bin and q.bin each written versionless and replaced through evs1, so its purge holds two items of one id each.
func fs65TwoReplaced(world *EvsWorld) []*Step {
	steps := []*Step{{Actor: "admin", Action: world.Setup}}
	for _, path := range []string{"p.bin", "q.bin"} {
		steps = append(steps, []*Step{
			{Actor: "admin", Action: world.WriteVersioning("admin", path, fs72Kind5Content("fs65 "+path+" 1"), sidecar.EvsVersioningOff)},
			{Actor: "admin", Action: world.WriteVersioning("admin", path, fs72Kind5Content("fs65 "+path+" 2"), "")},
		}...)
	}
	return steps
}

// Steps: storedCount replaced versions stand, both newest read whole; the sweep a day on deletes the rest, and both read
// whole again.
func fs65RestIsTheSweeps(net *Net, world *EvsWorld, storedCount int) []*Step {
	sweptCount := 0
	if !fsDropSettled(net) {
		storedCount, sweptCount = 2, 2
	}
	steps := []*Step{
		{Actor: "check", Action: holdCaseReplacedStored(world, storedCount)},
		{Actor: "reader", Action: world.Verify("reader", "p.bin", "q.bin")},
	}
	steps = append(steps, purgeCaseSweep(world)...)
	return append(steps, []*Step{
		{Actor: "check", Action: holdCaseReplacedStored(world, sweptCount)},
		{Actor: "reader", Action: world.Verify("reader", "p.bin", "q.bin")},
	}...)
}

// See the file header: evs1 killed right after both certainties, its queue gone with it.
func Fs65KilledAtTheCertainty(net *Net) *Schedule {
	world := newPurgeCaseWorld(net)
	steps := append(fs65TwoReplaced(world), []*Step{
		{Actor: "evs1", Kill: true},
		{Actor: "evs1", Restart: "evs1"},
	}...)
	steps = append(steps, purgeCaseAllowance(world, "evs1")...)
	steps = append(steps, fs65RestIsTheSweeps(net, world, 2)...)
	return purgeCaseSchedule("FS-65 killed at the certainty", world, steps, TierT2)
}

// See the file header: evs1 killed at its first DELETE, which never applied.
func Fs65KilledBeforeTheFirstDelete(net *Net) *Schedule {
	return fs65KilledAtADelete(net, "FS-65 killed before the first delete", CrashBeforeApply, 2)
}

// See the file header: evs1 killed after half its DELETEs.
func Fs65KilledAfterHalfItsDeletes(net *Net) *Schedule {
	return fs65KilledAtADelete(net, "FS-65 killed after half its deletes", CrashAfterApply, 1)
}

func fs65KilledAtADelete(net *Net, id string, result FaultResult, storedCount int) *Schedule {
	world := newPurgeCaseWorld(net)
	steps := append(fs65TwoReplaced(world), []*Step{
		{Fault: &FaultPlan{Op: sidecartest.FaultOpDelete, KeyPrefix: "seg/", Result: result, Actor: "evs1"}},
		{Advance: evsservice.DefaultPurgerSettings().Allowance},
		{Actor: "check", Action: world.AwaitCrashed("evs1")},
		{Actor: "evs1", Kill: true},
		{Actor: "evs1", Restart: "evs1"},
	}...)
	steps = append(steps, fs65RestIsTheSweeps(net, world, storedCount)...)
	return purgeCaseSchedule(id, world, steps, TierT2)
}

// See the file header.
func Fs65DeleteAnswerLost(net *Net) *Schedule {
	world := newPurgeCaseWorld(net)
	steps := append(fs65TwoReplaced(world),
		&Step{Fault: &FaultPlan{Op: sidecartest.FaultOpDelete, KeyPrefix: "seg/", Result: ApplyThenDrop, Actor: "evs1"}})
	steps = append(steps, purgeCaseAllowance(world, "evs1")...)
	steps = append(steps, fs65RestIsTheSweeps(net, world, 0)...)
	return purgeCaseSchedule("FS-65 a delete's answer lost", world, steps, TierT2)
}

// See the file header.
func Fs65ClockAhead(net *Net) *Schedule {
	world := newPurgeCaseWorld(net)
	mark := &EvsWorldStoreMark{}
	steps := append([]*Step{{Actor: "evs1", ClockOffset: 150 * time.Millisecond}}, fs65TwoReplaced(world)...)
	steps = append(steps, []*Step{
		{Actor: "check", Action: world.MarkStore(mark)},
		{Advance: evsservice.DefaultPurgerSettings().Allowance - 200*time.Millisecond},
		{Actor: "check", Action: world.NoSegmentDeletesSince(mark)},
		{Advance: 200 * time.Millisecond},
		{Actor: "check", Action: world.AwaitPurge("evs1")},
		{Actor: "reader", Action: world.Verify("reader", "p.bin", "q.bin")},
	}...)
	steps = append(steps, purgeCaseSweep(world)...)
	steps = append(steps, []*Step{
		{Actor: "check", Action: holdCaseReplacedStored(world, map[bool]int{true: 0, false: 2}[fsDropSettled(net)])},
		{Actor: "reader", Action: world.Verify("reader", "p.bin", "q.bin")},
	}...)
	return purgeCaseSchedule("FS-65 a clock ahead", world, steps, TierT2)
}

// See the file header.
func Fs65TwoSweeps(net *Net) *Schedule {
	world := newPurgeCaseWorld(net)
	steps := append(fs65TwoReplaced(world), []*Step{
		// no purge takes them: the sweeps do
		{Actor: "evs1", Kill: true},
		{Actor: "evs1", Restart: "evs1"},
		{Advance: 30 * time.Hour},
	}...)
	evacuate := world.EvacuateAt(sidecar.EvsRepoFormat2, holdCaseNoAlarms)
	if fsDropSettled(net) {
		steps = append(steps, []*Step{
			{Actor: "taskworker", Action: evacuate, Background: true},
			{Actor: "taskworker", Await: evsservice.BarrierSweepDeleteBefore},
			{Actor: "taskworker2", Action: evacuate},
			{Release: []string{sidecartest.ActorBarrierSite("taskworker", evsservice.BarrierSweepDeleteBefore)}},
			{Actor: "taskworker", Join: true},
			{Actor: "check", Action: holdCaseReplacedStored(world, 0)},
		}...)
	} else {
		steps = append(steps, &Step{Actor: "taskworker", Action: evacuate}, &Step{Actor: "taskworker2", Action: evacuate})
	}
	steps = append(steps, &Step{Actor: "reader", Action: world.Verify("reader", "p.bin", "q.bin")})
	return purgeCaseSchedule("FS-65 two sweeps at once", world, steps, TierT2)
}

// ----- FS-66 -----

// See the file header.
func Fs66StagedAcrossEvacuation(net *Net) *Schedule {
	schedule := fs66Schedule(net, true)
	schedule.Twin = Fs66StagedNotKilled
	return schedule
}

// Fs66StagedAcrossEvacuation with the evacuation run once, killed nowhere.
func Fs66StagedNotKilled(net *Net) *Schedule {
	return fs66Schedule(net, false)
}

func fs66Schedule(net *Net, killed bool) *Schedule {
	world := newPurgeCaseWorld(net)
	settled := fsDropSettled(net)
	steps := []*Step{
		{Actor: "admin", Action: world.Setup},
		{Actor: "admin", Action: world.WriteVersioning("admin", "h.txt", fs72StagedContent("fs66 staged h 1"), sidecar.EvsVersioningOff)},
		{Actor: "admin", Action: world.WriteVersioning("admin", "s.txt", fs72StagedContent("fs66 staged s 1"), sidecar.EvsVersioningOff)},
		{Advance: 10 * time.Minute},
		{Actor: "admin", Action: world.WriteVersioning("admin", "h.txt", fs72StagedContent("fs66 staged h 2"), "")},
	}
	// inside its batch a replaced staged segment is evacuation's to drop, never the purge's
	steps = append(steps, purgeCaseAllowance(world, "evs1")...)
	steps = append(steps, []*Step{
		{Actor: "reader", Action: world.Verify("reader", "h.txt", "s.txt")},
		{Advance: purgeCaseAged},
	}...)
	if killed {
		steps = append(steps, []*Step{
			{Fault: fs60Kill(sidecartest.FaultOpDelete, evsWorldBatchPrefix, 1)},
			{Actor: "evacuator", Action: world.EvacuateKilled(nil)},
			{Actor: "check", Action: holdCaseVersionStored(world, "s.txt", 1, true)},
			{Actor: "check", Action: holdCaseVersionStored(world, "h.txt", 2, true)},
			{Actor: "reader", Action: world.Verify("reader", "h.txt", "s.txt")},
		}...)
	}
	steps = append(steps, []*Step{
		{Actor: "evacuator", Action: world.EvacuateWith(nil, nil)},
		{Actor: "check", Action: holdCaseVersionStored(world, "h.txt", 1, false)},
		{Actor: "check", Action: holdCaseVersionStored(world, "h.txt", 2, true)},
		{Actor: "check", Action: holdCaseVersionStored(world, "s.txt", 1, true)},
		{Actor: "reader", Action: world.Verify("reader", "h.txt", "s.txt")},
		{Actor: "reader", Action: world.ReadVersionEnds("reader", "h.txt", 1, EvsWorldReadsCollected())},
		// past its batch, a staged segment is at seg/, and its replacement's purge takes it
		{Actor: "admin", Action: world.WriteVersioning("admin", "s.txt", fs72StagedContent("fs66 staged s 2"), "")},
	}...)
	steps = append(steps, purgeCaseAllowance(world, "evs1")...)
	steps = append(steps, []*Step{
		{Actor: "check", Action: holdCaseVersionStored(world, "s.txt", 1, !settled)},
		{Actor: "reader", Action: world.Verify("reader", "h.txt", "s.txt")},
	}...)
	steps = append(steps, purgeCaseSweep(world)...)
	steps = append(steps, &Step{Actor: "reader", Action: world.Verify("reader", "h.txt", "s.txt")})
	return purgeCaseSchedule("FS-66", world, steps, TierT2, TierT3)
}

// See the file header.
func Fs66ReplacementPending(net *Net) *Schedule {
	// evs1 alone, so nothing resolves the push once it is killed
	world := newPurgeCaseWorld(net, "evs1")
	first := fs72StagedContent("fs66 pending d 1")
	steps := []*Step{
		{Actor: "admin", Action: world.Setup},
		{Actor: "admin", Action: world.WriteVersioning("admin", "d.txt", first, sidecar.EvsVersioningOff)},
		{Actor: "admin", Action: world.WriteVersioningAny("admin", "d.txt", fs72StagedContent("fs66 pending d 2"), ""), Background: true},
		{Actor: "evs1", Await: evsservice.BarrierHeadCasBefore, AwaitSkip: 1},
		{Actor: "evs1", Kill: true},
		{Actor: "admin", Join: true},
		{Actor: "evs1", Restart: "evs1"},
		{Advance: purgeCaseAged},
		{Actor: "taskworker", Action: world.EvacuateAt(sidecar.EvsRepoFormat2, holdCaseNoAlarms)},
		{Actor: "check", Action: holdCaseVersionStored(world, "d.txt", 1, true)},
		{Actor: "check", Action: world.ExpectStoredKeyCount("the committed version's segment alone", true, "seg/", 1)},
		{Actor: "reader", Action: world.ReadVersionEnds("reader", "d.txt", 1, EvsWorldReadsContent(first))},
	}
	return purgeCaseSchedule("FS-66 the replacement pending", world, steps, TierT2)
}

// ----- FS-67 -----

// See the file header.
func Fs67DirectoryRemoved(net *Net) *Schedule {
	schedule := fs67Schedule(net, true)
	schedule.Twin = Fs67NothingRemoved
	return schedule
}

// Fs67DirectoryRemoved with no removal: nothing is deleted.
func Fs67NothingRemoved(net *Net) *Schedule {
	return fs67Schedule(net, false)
}

func fs67Schedule(net *Net, removed bool) *Schedule {
	world := newPurgeCaseWorld(net)
	mark := &EvsWorldStoreMark{}
	again := fs72Kind5Content("fs67 a again")
	steps := []*Step{
		{Actor: "admin", Action: world.Setup},
		{Actor: "admin", Action: world.WriteVersioning("admin", "dir/a.bin", fs72Kind5Content("fs67 a"), sidecar.EvsVersioningOff)},
		{Actor: "admin", Action: world.WriteVersioning("admin", "dir/b.txt", fs72StagedContent("fs67 b"), sidecar.EvsVersioningOff)},
		{Actor: "admin", Action: world.WriteVersioning("admin", "keep.bin", fs72Kind5Content("fs67 keep"), sidecar.EvsVersioningOff)},
		{Actor: "check", Action: world.MarkStore(mark)},
	}
	if removed {
		steps = append(steps, &Step{Actor: "admin", Action: world.Remove("admin", "dir")})
	}
	steps = append(steps, purgeCaseAllowance(world, "evs1")...)
	if !removed {
		steps = append(steps, purgeCaseSweep(world)...)
		steps = append(steps, []*Step{
			{Actor: "check", Action: world.NoSegmentDeletesSince(mark)},
			{Actor: "reader", Action: world.Verify("reader", "dir/a.bin", "dir/b.txt", "keep.bin")},
		}...)
		return purgeCaseSchedule("FS-67", world, steps, TierT2)
	}
	steps = append(steps, []*Step{
		{Actor: "check", Action: holdCaseVersionStored(world, "dir/a.bin", 1, false)},
		{Actor: "reader", Action: world.Verify("reader", "keep.bin")},
		// below the removed directory, content of its own
		{Actor: "admin", Action: world.WriteVersioning("admin", "dir/a.bin", again, sidecar.EvsVersioningOff)},
		{Actor: "evs1", Action: world.Fold("evs1")},
	}...)
	steps = append(steps, purgeCaseSweep(world)...)
	steps = append(steps, []*Step{
		{Actor: "check", Action: holdCaseVersionStored(world, "dir/b.txt", 1, false)},
		{Actor: "check", Action: holdCaseVersionStored(world, "dir/a.bin", 2, true)},
		{Actor: "reader", Action: world.Verify("reader", "dir/a.bin", "keep.bin")},
		// a marker is collectable once the fold has passed its removal by a base range, whatever time has gone by
		{Actor: "writer", Action: world.WriteMany("writer", "n/%03d.txt", 0, 35)},
		{Actor: "writer", Action: world.WriteMany("writer", "n/%03d.txt", 35, 35)},
		{Actor: "evs1", Action: world.Fold("evs1")},
		// raises folded_through past dir's removal by that range
		{Actor: "admin", Action: world.WriteVersioning("admin", "y.txt", fs72StagedContent("fs67 y"), sidecar.EvsVersioningOff)},
		{Actor: "taskworker", Action: world.CollectMarkers()},
		{Actor: "reader", Action: world.Verify("reader", "dir/a.bin", "keep.bin")},
	}...)
	return purgeCaseSchedule("FS-67", world, steps, TierT2)
}

// See the file header.
func Fs67RemovalRacesAWrite(net *Net) *Schedule {
	world := newPurgeCaseWorld(net)
	replacement := fs72Kind5Content("fs67 race 2")
	steps := []*Step{
		{Actor: "admin", Action: world.Setup},
		{Actor: "admin", Action: world.WriteVersioning("admin", "dir/a.bin", fs72Kind5Content("fs67 race 1"), sidecar.EvsVersioningOff)},
		{Actor: "admin", Action: world.WriteAny("admin", "dir", nil), Background: true},
		{Actor: "evs1", Await: evsservice.BarrierHeadCasBefore, AwaitSkip: 1},
		{Actor: "writer", Action: world.WriteVersioning("writer", "dir/a.bin", replacement, "")},
		{Release: []string{sidecartest.ActorBarrierSite("evs1", evsservice.BarrierHeadCasBefore)}},
		{Actor: "admin", Join: true},
	}
	steps = append(steps, purgeCaseAllowance(world, "evs1", "evs2")...)
	// the removal either lost to the write or was planned again over it, which lists the replacement
	read := func(ctx context.Context, net *Net) error {
		out := &bytes.Buffer{}
		_, err := world.Device("reader").Repo.ReadHead(ctx, &sidecar.EvsReadArgs{Path: "dir/a.bin", Fresh: true}, out)
		_, _, removal := world.CommittedVersion("admin", "dir")
		switch {
		case removal == nil && errors.Is(err, sidecar.ErrEvsPathAbsent):
			return nil
		case removal != nil && err == nil && bytes.Equal(out.Bytes(), replacement):
			return nil
		}
		return fmt.Errorf("dir/a.bin read %d bytes, %v, with the removal ended %v", out.Len(), err, removal)
	}
	steps = append(steps, &Step{Actor: "reader", Action: read})
	steps = append(steps, purgeCaseSweep(world)...)
	steps = append(steps, &Step{Actor: "reader", Action: read})
	return purgeCaseSchedule("FS-67 a removal racing a write", world, steps, TierT2)
}
