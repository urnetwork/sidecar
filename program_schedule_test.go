//go:build !ios_extension && !sidecar_http

package sidecar_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Apply a local limit to the same daemon component and fixture gate as the standing tests.
func (self *testStandingWorld) scheduleLimit(limit int) {
	self.t.Helper()
	settings := sidecar.DefaultProgramSettings()
	settings.ScheduleMaxCount = limit
	standing, err := sidecar.NewProgramStanding(&sidecar.ProgramStandingArgs{
		Record:    func() (*sidecar.SidecarRecord, error) { return self.record, nil },
		Authorize: self.gate.authorize, Models: testStandingModels{}, Program: settings,
		Settings: self.settings, SupportLog: self.log,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	sidecar.StandingReviewersForTest(standing)
	self.standing = standing
}

// An approval already waiting when the last slot is taken cannot create schedule 21.
// None of this writer's schedules need have reached a push. The original effect remains
// recoverable after restart, even if new schedules have since been disabled.
func TestScheduleLimitTwenty(t *testing.T) {
	ctx := t.Context()
	world := newTestStandingWorld(t)
	world.settings.LandTimeout = 0
	world.open()
	waiting := world.review(world.request())
	waitingId := world.gate.approvalId
	var pending *sidecar.ApprovalPendingError
	if _, err := world.standing.File(ctx, waiting); !errors.As(err, &pending) || pending.ApprovalId != waitingId {
		t.Fatalf("before approval: %v", err)
	}
	var first *sidecar.ProgramStandingFiled
	var original *sidecar.ProgramStandingReview
	var approvalId sidecar.Id
	for i := range 20 {
		world.gate.approvalId = sidecar.NewId()
		review := world.review(world.request())
		filed := world.approve(review)
		if i == 0 {
			first, original, approvalId = filed, review, world.gate.approvalId
		}
	}
	if entries, _ := world.record.Reader().EntriesOfKinds(world.records.vaultId, 0, sidecar.RecordKindProgramSchedule); len(entries) != 0 {
		t.Fatalf("the pending fixture already published %d schedules", len(entries))
	}
	world.gate.approvalId = waitingId
	if filed, err := world.standing.File(ctx, waiting); filed != nil || !errors.Is(err, sidecar.ErrProgramScheduleLimit) ||
		!errors.Is(err, sidecar.ErrSidecarEffectNotDone) {
		t.Fatalf("the 21st schedule: %+v, %v", filed, err)
	}
	world.open()
	world.scheduleLimit(0)
	world.gate.approvalId = approvalId
	if again := world.approve(original); *again != *first {
		t.Fatalf("the original use changed: %+v, want %+v", again, first)
	}
	world.gate.approvalId = sidecar.NewId()
	if filed, err := world.standing.File(ctx, world.review(world.request())); filed != nil || !errors.Is(err, sidecar.ErrProgramScheduleLimit) {
		t.Fatalf("new schedule with scheduling disabled: %+v, %v", filed, err)
	}
	if bodies := world.schedules(waiting.Approval.Schedule.ScheduleId); len(bodies) != 0 {
		t.Fatal("the excess approval wrote a schedule")
	}
	entries, _ := world.record.Reader().EntriesOfKinds(world.records.vaultId, 0, sidecar.RecordKindProgramSchedule)
	if len(entries) != 20 {
		t.Fatalf("landed %d versions", len(entries))
	}
}

func TestProgramScheduleDisabledWithNoPriorSchedules(t *testing.T) {
	world := newTestStandingWorld(t)
	world.scheduleLimit(0)
	world.gate.approved = true
	review := world.review(world.request())
	if filed, err := world.standing.File(t.Context(), review); filed != nil ||
		!errors.Is(err, sidecar.ErrProgramScheduleLimit) || len(world.schedules(review.Approval.Schedule.ScheduleId)) != 0 {
		t.Fatalf("first schedule with scheduling disabled: %+v, %v", filed, err)
	}
}

// A new approval for the same active schedule replaces it at the limit. A different
// program cannot take over that schedule's identity, last run or slot.
func TestProgramScheduleReplacementAtLimit(t *testing.T) {
	world := newTestStandingWorld(t)
	world.scheduleLimit(1)
	original := world.review(world.request())
	first := world.approve(original)
	request := world.request()
	request.ScheduleId = first.ScheduleId
	request.Previous = original.Approval
	request.Trigger = "weekly wed,mon 07:00"
	request.Zone = "Europe/London"
	world.gate.approvalId = sidecar.NewId()
	second := world.approve(world.review(request))
	versions := world.schedules(first.ScheduleId)
	if len(versions) != 2 || second.ScheduleEntryId == first.ScheduleEntryId ||
		!bytes.Equal(versions[1].GetReplaces(), first.ScheduleEntryId[:]) ||
		versions[1].GetTrigger() != request.Trigger || versions[1].GetZone() != request.Zone {
		t.Fatalf("the replacement: %+v, %v", second, versions)
	}
	other := testVaultProgram()
	world.put(other, nil, sidecar.RecordSourceObserved)
	request.ProgramId = other.Id
	request.Previous = nil
	world.gate.approvalId = sidecar.NewId()
	if filed, err := world.standing.File(t.Context(), world.review(request)); filed != nil ||
		!errors.Is(err, sidecar.ErrProgramVersionConflict) || !errors.Is(err, sidecar.ErrSidecarEffectNotDone) {
		t.Fatalf("reused another program's schedule: %+v, %v", filed, err)
	}
	if len(world.schedules(first.ScheduleId)) != 2 {
		t.Fatal("the collision wrote a version")
	}
}

// Two inactive versions branching from the same active schedule leave the state
// unproved. A single inactive successor frees one slot for the member.
func TestProgramScheduleCountsOnlyUnambiguousActiveHeads(t *testing.T) {
	for _, state := range []uint32{2, 3} {
		world := newTestStandingWorld(t)
		world.scheduleLimit(1)
		first := world.approve(world.review(world.request()))
		_, body := world.schedule(first.ScheduleId)
		deactivate := func() {
			version := proto.Clone(body).(*protocol.ProgramScheduleBody)
			version.Replaces = first.ScheduleEntryId.Bytes()
			version.State = state
			testRecordAppend(t, world.record, &sidecar.RecordDraft{
				Kind: sidecar.RecordKindProgramSchedule, Source: sidecar.RecordSourceApprover,
				NoSession: true, Body: version, LogId: &world.records.vaultId,
			})
		}
		deactivate()
		world.gate.approvalId = sidecar.NewId()
		second := world.approve(world.review(world.request()))
		deactivate()
		world.gate.approvalId = sidecar.NewId()
		if filed, err := world.standing.File(t.Context(), world.review(world.request())); filed != nil ||
			!errors.Is(err, sidecar.ErrProgramStandingHistoryUnproved) {
			t.Fatalf("state %d with a forked history: %+v, %v", state, filed, err)
		}
		if len(world.schedules(first.ScheduleId)) != 3 || len(world.schedules(second.ScheduleId)) != 1 {
			t.Fatalf("unexpected successor count for state %d", state)
		}
	}
}

// A pinned stream wound back cannot support a fresh publication or a definitive
// negative lookup. A verified header already held still resolves its original use.
func TestProgramScheduleIncompleteVault(t *testing.T) {
	ctx := t.Context()
	world := newTestStandingWorld(t)
	first := world.review(world.request())
	filed := world.approve(first)
	world.schedule(filed.ScheduleId)
	another := world.review(world.request())
	world.device.tap.RecordStreams = &testRecordWoundStreams{
		RecordStreams: world.device.tap.RecordStreams, writerId: world.device.sidecarId,
	}
	if recovered := world.approve(first); *recovered != *filed {
		t.Fatalf("lost an existing effect: %+v", recovered)
	}
	world.gate.approvalId = sidecar.NewId()
	if created, err := world.standing.File(ctx, another); created != nil || !errors.Is(err, sidecar.ErrProgramStandingHistoryUnproved) ||
		errors.Is(err, sidecar.ErrSidecarEffectNotDone) {
		t.Fatalf("incomplete schedule view: %+v, %v", created, err)
	}
	outcome, err := world.standing.Lookup(world.gate.spend(ctx, another.Action.Bytes), another.Action.Bytes, world.gate.effectKey)
	if err != nil || outcome == nil || outcome.State != sidecar.ApprovalOutcomeUncertain {
		t.Fatalf("missing use in an incomplete vault: %+v, %v", outcome, err)
	}
}

func TestProgramScheduleRechecksLocalWriterHead(t *testing.T) {
	world := newTestStandingWorld(t)
	review := world.review(world.request())
	world.gate.approved = true
	world.device.tap.RecordStreams = &testProgramJournalInterleave{
		RecordStreams: world.device.tap.RecordStreams,
		beforeRead: func() {
			testRecordAppend(t, world.record, testRecordNote(nil, "After the schedule journal snapshot."))
		},
	}
	if filed, err := world.standing.File(t.Context(), review); filed != nil || !errors.Is(err, sidecar.ErrProgramJournalUnavailable) {
		t.Fatalf("stale journal head: %+v, %v", filed, err)
	}
	if len(world.schedules(review.Approval.Schedule.ScheduleId)) != 0 {
		t.Fatal("the stale append reached the vault")
	}
	filed := world.approve(review)
	world.schedule(filed.ScheduleId)
}

// Another signed writer takes the last slot between the schedule read and the
// program history sync. That sync sees the new version, so the first device must
// refresh the catalog before deciding. This does not simulate a distributed lock.
func TestProgramScheduleRechecksVaultRevision(t *testing.T) {
	world := newTestStandingWorld(t)
	world.scheduleLimit(1)
	peer := &testStandingWorld{
		t: t, records: world.records, device: world.records.device(true), program: world.program,
		gate: &testStandingGate{approvalId: sidecar.NewId()}, settings: sidecar.DefaultProgramStandingSettings(),
		log: &testStandingSupportLog{},
	}
	peer.open()
	peer.scheduleLimit(1)
	here := world.review(world.request())
	there := peer.review(peer.request())
	world.gate.approved = true
	var other *sidecar.ProgramStandingFiled
	interleave := &testProgramJournalInterleave{RecordStreams: world.device.tap.RecordStreams}
	interleave.beforeRead = func() {
		interleave.beforeRead = func() { other = peer.approve(there) }
	}
	world.device.tap.RecordStreams = interleave
	if filed, err := world.standing.File(t.Context(), here); other == nil || filed != nil ||
		!errors.Is(err, sidecar.ErrProgramStandingHistoryUnproved) {
		t.Fatalf("changed schedule view: peer %+v, local %+v, %v", other, filed, err)
	}
	if filed, err := world.standing.File(t.Context(), here); filed != nil || !errors.Is(err, sidecar.ErrProgramScheduleLimit) {
		t.Fatalf("the other device's schedule did not occupy the slot: %+v, %v", filed, err)
	}
	world.schedule(other.ScheduleId)
	if len(world.schedules(here.Approval.Schedule.ScheduleId)) != 0 {
		t.Fatal("the stale local version reached the vault")
	}
}

// A missing body cannot be treated as a freed slot or a fresh schedule. Its
// surviving signed header still answers the original approval's effect.
func TestProgramScheduleErasedVersionHoldsPublication(t *testing.T) {
	ctx := t.Context()
	world := newTestStandingWorld(t)
	review := world.review(world.request())
	filed := world.approve(review)
	world.schedule(filed.ScheduleId)
	eraser, _ := world.records.eraserDevice()
	erasure, err := eraser.open().Eraser().Erase(ctx, &sidecar.RecordEraseArgs{
		LogId: world.records.vaultId, EntryIds: []sidecar.Id{filed.ScheduleEntryId},
		Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	})
	if err != nil || erasure == nil || len(erasure.Erased) != 1 || erasure.Erased[0] != filed.ScheduleEntryId {
		t.Fatalf("the erased version: %+v, %v", erasure, err)
	}
	if recovered := world.approve(review); *recovered != *filed {
		t.Fatalf("changed the erased effect: %+v", recovered)
	}
	if entry, ok := world.record.Reader().Entry(world.records.vaultId, filed.ScheduleEntryId); !ok ||
		entry.State != sidecar.RecordEntryErased || entry.Body != nil || len(entry.SignedBytes) == 0 {
		t.Fatal("the writer did not retain the signed schedule header without its erased body")
	}
	world.gate.approvalId = sidecar.NewId()
	if next, err := world.standing.File(ctx, world.review(world.request())); next != nil ||
		!errors.Is(err, sidecar.ErrProgramStandingHistoryUnproved) {
		t.Fatalf("new use after erasure: %+v, %v", next, err)
	}
}

// The same writer's verified stream contradicts its pending schedule or an earlier
// journal link. A signed header on that branch cannot recover a completed use.
func TestProgramScheduleRecoveryHoldsOnJournalFork(t *testing.T) {
	ctx := t.Context()
	for _, notes := range []int{0, 2} {
		world := newTestStandingWorld(t)
		world.settings.LandTimeout = 0
		world.open()
		review := world.review(world.request())
		for range notes {
			testRecordAppend(t, world.record, testRecordNote(nil, "Before the pending schedule."))
		}
		filed := world.approve(review)
		chain := sidecar.NewRecordChainStore(world.device.store, world.device.sidecarId)
		head, err := chain.Head(world.records.vaultId)
		if err != nil || head.Seq != world.ref.Seq+uint64(notes)+1 {
			t.Fatalf("the pending schedule's journal position: %+v, %v", head, err)
		}
		spend := world.gate.spend(ctx, review.Action.Bytes)
		lookup := func() *sidecar.SidecarOutcome {
			outcome, err := world.standing.Lookup(spend, review.Action.Bytes, world.gate.effectKey)
			if err != nil || outcome == nil {
				t.Fatalf("recover a pending use: %+v, %v", outcome, err)
			}
			return outcome
		}
		if recovered := lookup(); recovered.State != sidecar.ApprovalOutcomeDone || !bytes.Equal(recovered.EffectRef, filed.ScheduleEntryId[:]) {
			t.Fatalf("lost the undisputed journaled schedule: %+v", recovered)
		}
		hand := world.device.handChain()
		if _, err := hand.env.Chain.Adopt(world.records.vaultId, sidecar.RecordChainHead{Seq: world.ref.Seq, Leaf: world.ref.Leaf}); err != nil {
			t.Fatal(err)
		}
		other := hand.seal("The confirmed note on the other branch.")
		defer other.Clear()
		world.device.pushHand([]uint64{2}, []*sidecar.RecordSealedEntry{other}, nil)
		if outcome := lookup(); outcome.State != sidecar.ApprovalOutcomeUncertain || len(outcome.EffectRef) != 0 {
			t.Fatalf("recovered the disputed schedule after %d preceding notes: %+v", notes, outcome)
		}
		if entry, ok := world.record.Reader().Entry(world.records.vaultId, other.EntryId); !ok ||
			entry.State != sidecar.RecordEntryLive || entry.Leaf != other.Leaf {
			t.Fatal("the competing note did not verify")
		}
		if again, err := world.standing.File(ctx, review); again != nil || !errors.Is(err, sidecar.ErrProgramStandingHistoryUnproved) {
			t.Fatalf("retried a disputed approval: %+v, %v", again, err)
		}
		if after, err := sidecar.NewRecordChainStore(world.device.store, world.device.sidecarId).Head(world.records.vaultId); err != nil || after != head {
			t.Fatalf("changed a disputed journal: %+v, %v", after, err)
		}
	}
}

// The schedule's own entry stands in the vault and another entry was signed for the seq before it. Neither the recovery
// nor a second filing takes the schedule for done, whichever of the two was read first.
func TestProgramScheduleHoldsOnAForkReadInAnyOrder(t *testing.T) {
	ctx := t.Context()
	const note, schedule, other = "note", "schedule", "another note"
	for _, order := range [][]string{
		{schedule, note},
		{note, schedule, other},
		{note, other, schedule},
		{schedule, other, note},
		{schedule, note, other},
		{schedule, other},
	} {
		world := newTestStandingWorld(t)
		world.settings.LandTimeout = 0
		world.open()
		review := world.review(world.request())
		testRecordAppend(t, world.record, testRecordNote(nil, "Before the pending schedule."))
		filed := world.approve(review)
		chain := sidecar.NewRecordChainStore(world.device.store, world.device.sidecarId)
		pending, err := chain.Pending(world.records.vaultId)
		if err != nil || len(pending) != 2 || pending[1].EntryId != filed.ScheduleEntryId {
			t.Fatalf("the pending chain: %d, %v", len(pending), err)
		}
		hand := world.device.handChain()
		if _, err := hand.env.Chain.Adopt(world.records.vaultId, sidecar.RecordChainHead{Seq: world.ref.Seq, Leaf: world.ref.Leaf}); err != nil {
			t.Fatal(err)
		}
		entries := map[string]*sidecar.RecordSealedEntry{note: pending[0], schedule: pending[1], other: hand.seal("Another note at the same seq.")}
		for index, name := range order {
			world.device.pushHand([]uint64{uint64(index + 2)}, []*sidecar.RecordSealedEntry{entries[name]}, nil)
		}
		head, err := chain.Head(world.records.vaultId)
		if err != nil {
			t.Fatal(err)
		}
		outcome, err := world.standing.Lookup(world.gate.spend(ctx, review.Action.Bytes), review.Action.Bytes, world.gate.effectKey)
		if err != nil || outcome == nil {
			t.Fatalf("read as %v, the recovery: %+v, %v", order, outcome, err)
		}
		if !slices.Contains(order, other) {
			if outcome.State != sidecar.ApprovalOutcomeDone || !bytes.Equal(outcome.EffectRef, filed.ScheduleEntryId[:]) {
				t.Errorf("read as %v, a whole chain lost the schedule: %+v", order, outcome)
			}
			continue
		}
		if outcome.State != sidecar.ApprovalOutcomeUncertain || len(outcome.EffectRef) != 0 {
			t.Errorf("read as %v, the recovery took a schedule past a fork: %+v", order, outcome)
		}
		if again, err := world.standing.File(ctx, review); again != nil || !errors.Is(err, sidecar.ErrProgramStandingHistoryUnproved) {
			t.Errorf("read as %v, the schedule was filed again: %+v, %v", order, again, err)
		}
		if after, err := chain.Head(world.records.vaultId); err != nil || after != head {
			t.Errorf("read as %v, the journal changed: %+v, %v", order, after, err)
		}
	}
}
