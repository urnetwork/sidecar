//go:build !ios_extension && !sidecar_http

// Exercise catch-up, skipped occurrences and recovery against the signed journal.
package sidecar_test

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// An actual kind 29 review and kind 59 activation on the synthetic record
// streams. No runtime, real mailbox or external provider is involved.
type testProgramRunner struct {
	world     *testStandingWorld
	scheduler *sidecar.ProgramScheduler
	schedule  sidecar.Id
	activated time.Time
	calls     atomic.Int32
	// what the person allowed before the approval that the gate has now, by its id
	decided map[sidecar.Id][]byte
}

// The clock is set to the exact activation header, independent of how long
// the review and synthetic log took to write.
func newTestProgramRunner(t *testing.T, catchUp time.Duration) *testProgramRunner {
	t.Helper()
	w := newTestStandingWorld(t)
	request := w.request()
	request.Trigger = "every 1h"
	request.Zone = "Etc/UTC"
	request.CatchUp = &catchUp
	review := w.review(request)
	filed := w.approve(review)
	entry, _ := w.schedule(filed.ScheduleId)
	activated := time.UnixMilli(entry.Header.Header.GetTimeMillis())
	runner := &testProgramRunner{world: w, schedule: filed.ScheduleId, activated: activated}
	runner.scheduler = &sidecar.ProgramScheduler{
		Standing: w.standing, Clock: w.records.clock, RunnerId: w.device.sidecarId,
		Eligible: func(ctx context.Context, device sidecar.Id) error {
			if device != w.device.sidecarId {
				return sidecar.ErrProgramScheduleRefused
			}
			return ctx.Err()
		},
		Decision: func(ctx context.Context, id sidecar.Id) ([]byte, error) {
			if id != w.gate.approvalId {
				return nil, sidecar.ErrProgramScheduleRefused
			}
			return review.Action.Bytes, ctx.Err()
		},
		Run: func(ctx context.Context, start *sidecar.ProgramScheduledStart) error {
			if start.RunId == (sidecar.Id{}) || start.ApprovalId != w.gate.approvalId || start.Approval.Schedule.ProgramId != w.program.Id ||
				len(start.Approval.Agents) == 0 || start.Approval.Agents[0].Model == "" || start.Version.Program.Id != w.program.Id {
				return sidecar.ErrProgramScheduleRefused
			}
			runner.calls.Add(1)
			return ctx.Err()
		},
	}
	return runner
}

// Compare the exact persisted time, not a wake time or the daemon start.
func (self *testProgramRunner) at(after time.Duration) *sidecar.ProgramScheduleResult {
	t := self.world.t
	t.Helper()
	self.world.records.clock.AdvanceTo(self.activated.Add(after))
	result, err := self.scheduler.RunDue(t.Context(), self.schedule)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// At the edge of the window run only the latest occurrence.
func TestSchedulerCatchUpWithinWindow(t *testing.T) {
	r := newTestProgramRunner(t, 30*time.Minute)
	result := r.at(3*time.Hour + 30*time.Minute)
	if !result.Missed || !result.Due.Equal(r.activated.Add(3*time.Hour)) || !result.Next.Equal(r.activated.Add(4*time.Hour)) ||
		result.Outcome != sidecar.ProgramScheduleCompleted || r.calls.Load() != 1 {
		t.Fatal(result, r.calls.Load())
	}
}

// An expired fire is noted. A window of zero still permits the next on-time one, which starts the moments after its due
// time that an awake runner takes to read the schedule.
func TestSchedulerSkipsPastWindowAndNotes(t *testing.T) {
	r := newTestProgramRunner(t, 0)
	grace := sidecar.DefaultProgramSettings().ScheduleStartGrace
	if grace <= 0 {
		t.Fatal("a schedule whose window is zero never starts")
	}
	result := r.at(time.Hour + grace + time.Millisecond)
	if result.Outcome != sidecar.ProgramScheduleSkippedLate || r.calls.Load() != 0 {
		t.Fatal(result)
	}
	bodies := r.world.schedules(r.schedule)
	found := false
	for _, body := range bodies {
		if body.GetLastTimeMillis() == r.activated.Add(time.Hour).UnixMilli() && body.GetLastOutcome() == result.Outcome {
			found = true
		}
	}
	if !found || len(bodies) != 2 {
		t.Fatal(bodies)
	}
	if result := r.at(2*time.Hour + grace); result.Outcome != sidecar.ProgramScheduleCompleted || r.calls.Load() != 1 {
		t.Fatal(result)
	}
}

// A program's page says which time its schedule passed over, and why, until a
// later one has another outcome.
func TestScheduleListSaysWhichTimeWasSkipped(t *testing.T) {
	r := newTestProgramRunner(t, 0)
	sheet := sidecar.NewProgramSchedules(r.world.standing, r.world.records.clock, nil, nil)
	last := func() (string, time.Time) {
		t.Helper()
		rows, err := sheet.List(t.Context())
		if err != nil || len(rows) != 1 {
			t.Fatalf("%+v, %v", rows, err)
		}
		return rows[0].LastOutcome, rows[0].LastTime
	}
	if outcome, at := last(); outcome != "" || !at.IsZero() {
		t.Fatal("before the first time", outcome, at)
	}
	r.at(time.Hour + 20*time.Minute)
	if outcome, at := last(); outcome != sidecar.ProgramScheduleSkippedLate || !at.Equal(r.activated.Add(time.Hour)) {
		t.Fatal("a time it passed over", outcome, at)
	}
	r.at(2 * time.Hour)
	if outcome, at := last(); outcome != sidecar.ProgramScheduleCompleted || !at.Equal(r.activated.Add(2*time.Hour)) {
		t.Fatal("the run after it", outcome, at)
	}
}

// The pending journal survives restarting even without waiting for a push.
// Neither a rollback nor the original fire may consume the same time twice.
func TestSchedulerRestartNeverFiresTwice(t *testing.T) {
	r := newTestProgramRunner(t, 30*time.Minute)
	if result := r.at(time.Hour); result.Outcome != sidecar.ProgramScheduleCompleted {
		t.Fatal(result)
	}
	r.world.open()
	r.scheduler.Standing = r.world.standing
	r.scheduler.Clock = r.world.records.clock.WithOffset(-10 * time.Minute)
	result, err := r.scheduler.RunDue(t.Context(), r.schedule)
	if err != nil || result.Outcome != "" || !result.Next.Equal(r.activated.Add(2*time.Hour)) {
		t.Fatal(result, err)
	}
	r.scheduler.Clock = r.world.records.clock
	if result := r.at(time.Hour); result.Outcome != "" || r.calls.Load() != 1 {
		t.Fatal(result)
	}
}

// Competing wakeups can inspect the same schedule, but exactly one may
// cross the writer's durable claim and enter the execution callback.
func TestSchedulerSimultaneousClaims(t *testing.T) {
	r := newTestProgramRunner(t, 30*time.Minute)
	r.world.records.clock.AdvanceTo(r.activated.Add(time.Hour))
	start := make(chan struct{})
	done := make(chan error, 2)
	for range 2 {
		go func() {
			<-start
			_, err := r.scheduler.RunDue(t.Context(), r.schedule)
			done <- err
		}()
	}
	close(start)
	for range 2 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	if r.calls.Load() != 1 {
		t.Fatal("starts", r.calls.Load())
	}
}

// A clock whose next reading comes with an entry of the vault: a scheduler asks it the time between its read of the
// vault and its write, as it claims a run and as it finishes one.
type testScheduleMovingClock struct {
	sidecar.Clock
	move func()
}

// The test's move once, then the clock's time.
func (self *testScheduleMovingClock) Now() time.Time {
	if move := self.move; move != nil {
		self.move = nil
		move()
	}
	return self.Clock.Now()
}

// Another entry that gets in between a runner's read and its write costs neither the claim nor the outcome, whether
// another device wrote it or this one did: the step is taken again on a fresh read, and the run starts once.
func TestSchedulerWritesPastAnEntryBetween(t *testing.T) {
	r := newTestProgramRunner(t, 30*time.Minute)
	world := r.world
	other := world.records.device(true).open()
	moves := map[string]func(){
		"another device's entry": func() {
			ref := testRecordAppend(t, other, testRecordNote(nil, "from another device"))
			if err := other.Land(t.Context(), []*sidecar.RecordEntryRef{ref}); err != nil {
				t.Error(err)
			}
			if err := world.record.Reader().Sync(t.Context(), world.records.vaultId); err != nil {
				t.Error(err)
			}
		},
		"this device's own entry": func() { testRecordAppend(t, world.record, testRecordNote(nil, "from this device")) },
	}
	hour := 0
	for name, move := range moves {
		for _, step := range []string{"claim", "finish"} {
			hour++
			world.records.clock.AdvanceTo(r.activated.Add(time.Duration(hour) * time.Hour))
			clock := &testScheduleMovingClock{Clock: world.records.clock}
			r.scheduler.Clock = clock
			start := r.scheduler.Run
			if step == "claim" {
				clock.move = move
			}
			r.scheduler.Run = func(ctx context.Context, plan *sidecar.ProgramScheduledStart) error {
				if clock.move != nil {
					t.Error(name, step, "the entry did not come before the claim")
				}
				if step == "finish" {
					clock.move = move
				}
				return start(ctx, plan)
			}
			result, err := r.scheduler.RunDue(t.Context(), r.schedule)
			r.scheduler.Run = start
			if err != nil || result.Outcome != sidecar.ProgramScheduleCompleted || clock.move != nil || int(r.calls.Load()) != hour {
				t.Fatal(name, step, result, err, r.calls.Load())
			}
			written := map[string]int{}
			for _, body := range world.schedules(r.schedule) {
				written[body.GetLastOutcome()]++
			}
			if written[sidecar.ProgramScheduleRunning] != hour || written[sidecar.ProgramScheduleCompleted] != hour {
				t.Fatal(name, step, "the schedule holds", written)
			}
		}
	}
}

// Streams whose every listing first tells between its number, from 1. What between does may list them again.
type testScheduleListings struct {
	sidecar.RecordStreams
	between func(listing int)

	stateLock sync.Mutex
	count     int
	within    bool
}

// Tells between of a listing that is not made within another's.
func (self *testScheduleListings) Streams(ctx context.Context, logId sidecar.Id) ([]*sidecar.RecordStreamHead, error) {
	listing := func() int {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.within {
			return 0
		}
		self.count++
		self.within = true
		return self.count
	}()
	if listing != 0 {
		self.between(listing)
		self.stateLock.Lock()
		self.within = false
		self.stateLock.Unlock()
	}
	return self.RecordStreams.Streams(ctx, logId)
}

// An entry this device signs and sends as one of an occurrence's reads is under way, after that read took the journal
// and before it lists the vault, does not stop the run at any of them, and the run starts once.
func TestSchedulerReadsPastAnEntrySentBetween(t *testing.T) {
	r := newTestProgramRunner(t, 30*time.Minute)
	world := r.world
	at := 0
	listings := &testScheduleListings{RecordStreams: world.device.tap.RecordStreams}
	listings.between = func(listing int) {
		if listing != at {
			return
		}
		ref := testRecordAppend(t, world.record, testRecordNote(nil, "sent between"))
		if err := world.record.Land(t.Context(), []*sidecar.RecordEntryRef{ref}); err != nil {
			t.Error(err)
		}
	}
	world.device.tap.RecordStreams = listings
	r.at(time.Hour)
	reads := listings.count
	if reads < 4 {
		t.Fatalf("an occurrence listed the vault %d times", reads)
	}
	for read := range reads {
		listings.count, at = 0, read+1
		world.records.clock.AdvanceTo(r.activated.Add(time.Duration(read+2) * time.Hour))
		result, err := r.scheduler.RunDue(t.Context(), r.schedule)
		if err != nil || result.Outcome != sidecar.ProgramScheduleCompleted || int(r.calls.Load()) != read+2 {
			t.Errorf("with an entry in listing %d of %d: %+v, %v, after %d runs", at, reads, result, err, r.calls.Load())
		}
	}
}

// Streams whose listing at fails with err, nil for one that is overtaken by the vault's other writers, as evs's reads
// again were.
type testScheduleOvertaken struct {
	sidecar.RecordStreams
	err   error
	at    int
	count int
}

func (self *testScheduleOvertaken) Streams(ctx context.Context, logId sidecar.Id) ([]*sidecar.RecordStreamHead, error) {
	if self.count++; self.count == self.at {
		if self.err != nil {
			return nil, self.err
		}
		return nil, sidecar.ErrEvsReadStale
	}
	return self.RecordStreams.Streams(ctx, logId)
}

// PROG-3. The vault's other writers overtake one read of an occurrence, whichever it is. One before the claim is written
// leaves the occurrence due for the watch's next try. One after it is made again: the run starts, once. It was used up
// with nothing run, although nothing had been refused.
func TestSchedulerRunsPastAnOvertakenRead(t *testing.T) {
	again := 0
	for at := 1; ; at++ {
		r := newTestProgramRunner(t, 30*time.Minute)
		sidecar.StandingReviewersReadForTest(r.world.standing)
		overtaken := &testScheduleOvertaken{RecordStreams: r.world.device.tap.RecordStreams, at: at}
		r.world.device.tap.RecordStreams = overtaken
		r.world.records.clock.AdvanceTo(r.activated.Add(time.Hour))
		result, err := r.scheduler.RunDue(t.Context(), r.schedule)
		if overtaken.count < at {
			if err != nil || again == 0 {
				t.Fatalf("an occurrence made %d reads, %d of them again: %v", overtaken.count, again, err)
			}
			return
		}
		if r.calls.Load() == 0 && errors.Is(err, sidecar.ErrEvsReadStale) {
			result, err = r.scheduler.RunDue(t.Context(), r.schedule)
		} else if err == nil {
			again++
		}
		if r.calls.Load() != 1 || err == nil && result.Outcome != sidecar.ProgramScheduleCompleted {
			t.Errorf("with its read %d overtaken an occurrence ran %d times: %+v, %v", at, r.calls.Load(), result, err)
		}
	}
}

// PROG-3. The store goes out of reach at one read of an occurrence that is not claimed yet, whichever it is. Nothing was
// refused, so the occurrence stays due and the next try runs it. At the read of its reviewers it counted as a refusal,
// which ends the schedule's timer until the person approves it again.
func TestSchedulerStaysDueWhereItsStoreGoesAway(t *testing.T) {
	due := 0
	for at := 1; ; at++ {
		r := newTestProgramRunner(t, 30*time.Minute)
		sidecar.StandingReviewersReadForTest(r.world.standing)
		away := &testScheduleOvertaken{RecordStreams: r.world.device.tap.RecordStreams, err: &sidecar.EvsError{Status: http.StatusServiceUnavailable}, at: at}
		r.world.device.tap.RecordStreams = away
		r.world.records.clock.AdvanceTo(r.activated.Add(time.Hour))
		result, err := r.scheduler.RunDue(t.Context(), r.schedule)
		switch {
		case away.count < at:
			if err != nil || due == 0 {
				t.Fatalf("an occurrence made %d reads, %d of them before its claim: %v", away.count, due, err)
			}
			return
		case err != nil && result == nil:
			due++
			if errors.Is(err, sidecar.ErrProgramScheduleRefused) {
				t.Errorf("with its store away at read %d an occurrence was refused: %v", at, err)
			}
			if result, err := r.scheduler.RunDue(t.Context(), r.schedule); err != nil || result.Outcome != sidecar.ProgramScheduleCompleted {
				t.Errorf("with its store away at read %d an occurrence did not run once it was back: %+v, %v", at, result, err)
			}
			if r.calls.Load() != 1 {
				t.Errorf("with its store away at read %d an occurrence ran %d times", at, r.calls.Load())
			}
		}
	}
}

// The context of a read that ends with its caller, as a view closed while it loads does.
type testScheduleCutOffKey struct{}

// Streams that list a new push to a read of the key above, and then end it.
type testScheduleCutOffs struct {
	*testScheduleListings
}

// Lists a push that is not there yet to the read marked for it.
func (self *testScheduleCutOffs) Streams(ctx context.Context, logId sidecar.Id) ([]*sidecar.RecordStreamHead, error) {
	if ctx.Value(testScheduleCutOffKey{}) == nil {
		return self.testScheduleListings.Streams(ctx, logId)
	}
	heads, err := self.RecordStreams.Streams(ctx, logId)
	for i, head := range heads {
		ahead := *head
		ahead.Version++
		heads[i] = &ahead
	}
	return heads, err
}

// Ends the read marked for it.
func (self *testScheduleCutOffs) ReadStream(ctx context.Context, logId, writerId sidecar.Id, after uint64) ([]*sidecar.RecordStreamVersion, error) {
	if ctx.Value(testScheduleCutOffKey{}) != nil {
		return nil, context.Canceled
	}
	return self.testScheduleListings.ReadStream(ctx, logId, writerId, after)
}

// Nor does another read of the vault that waits for one of the occurrence's reads and is then cut off, which leaves the
// reader's log with a push unread until the next read. The run starts once, and its end gets in.
func TestSchedulerReadsPastAReadCutOff(t *testing.T) {
	r := newTestProgramRunner(t, 30*time.Minute)
	world := r.world
	at := 0
	var others sync.WaitGroup
	streams := &testScheduleCutOffs{testScheduleListings: &testScheduleListings{RecordStreams: world.device.tap.RecordStreams}}
	streams.between = func(listing int) {
		if listing != at {
			return
		}
		for range 4 {
			others.Add(1)
			go func() {
				defer others.Done()
				// A read that waited while another read the whole vault takes that one's answer, and is not cut off. It is made
				// again until it lists the vault itself.
				var err error
				for err == nil && t.Context().Err() == nil {
					err = world.record.Reader().Sync(context.WithValue(t.Context(), testScheduleCutOffKey{}, true), world.records.vaultId)
				}
				if !errors.Is(err, context.Canceled) {
					t.Errorf("the read cut off: %v", err)
				}
			}()
		}
	}
	world.device.tap.RecordStreams = streams
	r.at(time.Hour)
	reads := streams.count
	for read := range reads {
		streams.count, at = 0, read+1
		world.records.clock.AdvanceTo(r.activated.Add(time.Duration(read+2) * time.Hour))
		result, err := r.scheduler.RunDue(t.Context(), r.schedule)
		if err != nil || result.Outcome != sidecar.ProgramScheduleCompleted || int(r.calls.Load()) != read+2 {
			t.Errorf("with reads cut off after listing %d of %d: %+v, %v, after %d runs", at, reads, result, err, r.calls.Load())
		}
		others.Wait()
	}
}

// A second fire cannot overtake an earlier run. Its skipped time remains
// the high-water mark after the first run finishes.
func TestSchedulerSkipsWhilePreviousRuns(t *testing.T) {
	r := newTestProgramRunner(t, 30*time.Minute)
	start := r.scheduler.Run
	r.scheduler.Run = func(ctx context.Context, plan *sidecar.ProgramScheduledStart) error {
		if r.calls.Load() != 0 {
			return sidecar.ErrProgramScheduleRefused
		}
		if err := start(ctx, plan); err != nil {
			return err
		}
		if skipped := r.at(2 * time.Hour); skipped.Outcome != sidecar.ProgramScheduleSkippedBusy {
			t.Fatal(skipped)
		}
		return nil
	}
	if result := r.at(time.Hour); result.Outcome != sidecar.ProgramScheduleCompleted {
		t.Fatal(result)
	}
	if result := r.at(2 * time.Hour); result.Outcome != "" || r.calls.Load() != 1 {
		t.Fatal(result)
	}
}

// A changed or unauthorized decision cannot consume this occurrence.
func TestSchedulerArmsOnlyItsRunner(t *testing.T) {
	r := newTestProgramRunner(t, 30*time.Minute)
	r.world.records.clock.AdvanceTo(r.activated.Add(time.Hour))
	r.scheduler.RunnerId = sidecar.NewId()
	if _, err := r.scheduler.RunDue(t.Context(), r.schedule); !errors.Is(err, sidecar.ErrProgramScheduleRefused) {
		t.Fatal(err)
	}
	r.scheduler.RunnerId = r.world.device.sidecarId
	r.scheduler.Decision = func(context.Context, sidecar.Id) ([]byte, error) { return []byte("different"), nil }
	if _, err := r.scheduler.RunDue(t.Context(), r.schedule); !errors.Is(err, sidecar.ErrProgramScheduleRefused) {
		t.Fatal(err)
	}
	if r.calls.Load() != 0 || len(r.world.schedules(r.schedule)) != 1 {
		t.Fatal("consumed an unauthorized occurrence")
	}
}

// A program that changed since its approval does not start, and the runner's report says that is why.
func TestSchedulerSaysWhyAStartIsRefused(t *testing.T) {
	r := newTestProgramRunner(t, 30*time.Minute)
	r.world.edit(func(program *sidecar.Program) {
		program.Agents[0].Spec.Instructions = "Review a different example.\n"
	})
	r.world.records.clock.AdvanceTo(r.activated.Add(time.Hour))
	_, err := r.scheduler.RunDue(t.Context(), r.schedule)
	if !errors.Is(err, sidecar.ErrProgramScheduleRefused) || !strings.Contains(err.Error(), "the program changed since its approval") {
		t.Fatal(err)
	}
	if r.calls.Load() != 0 {
		t.Fatal("ran a program its person did not approve")
	}
}

// The reason is there whichever check refuses the start: the one before the run is claimed, the one after it, and the one
// that finds a history it cannot prove.
func TestSchedulerSaysWhyAnyStartIsRefused(t *testing.T) {
	untrust := func(r *testProgramRunner) {
		r.world.edit(func(program *sidecar.Program) { program.Trusted = false })
	}
	for _, c := range []struct {
		what    string
		before  func(r *testProgramRunner)
		refusal error
		reason  string
	}{
		{what: "a program its person trusts no longer", before: untrust, refusal: sidecar.ErrProgramScheduleRefused, reason: "the program is no longer trusted"},
		{what: "one they stopped trusting as its run was claimed", before: func(r *testProgramRunner) {
			decide, reads := r.scheduler.Decision, 0
			r.scheduler.Decision = func(ctx context.Context, id sidecar.Id) ([]byte, error) {
				if reads += 1; reads == 2 {
					untrust(r)
				}
				return decide(ctx, id)
			}
		}, refusal: sidecar.ErrProgramScheduleRefused, reason: "the program is no longer trusted"},
		{what: "one with a change that was erased", before: func(r *testProgramRunner) {
			original := r.world.program
			eraser, _ := r.world.records.eraserDevice()
			eraserRecord := eraser.open()
			changed := *original
			changed.Agents = slices.Clone(original.Agents)
			changed.Agents[0].Spec.Instructions = "Review a different example.\n"
			r.world.records.clock.Advance(time.Second)
			changedRef := testPutVaultProgram(t, testOpenProgramStore(t, eraserRecord), &changed, &r.world.ref.EntryId, sidecar.RecordSourceApprover)
			if err := eraserRecord.Land(t.Context(), []*sidecar.RecordEntryRef{changedRef}); err != nil {
				t.Fatal(err)
			}
			r.world.put(original, &changedRef.EntryId, sidecar.RecordSourceApprover)
			if _, err := eraserRecord.Eraser().Erase(t.Context(), &sidecar.RecordEraseArgs{
				LogId: r.world.records.vaultId, EntryIds: []sidecar.Id{changedRef.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
			}); err != nil {
				t.Fatal(err)
			}
			r.world.open()
			r.scheduler.Standing = r.world.standing
		}, refusal: sidecar.ErrProgramStandingHistoryUnproved, reason: "a version after the approved one is erased or cannot be proved"},
	} {
		r := newTestProgramRunner(t, 30*time.Minute)
		c.before(r)
		r.world.records.clock.AdvanceTo(r.activated.Add(time.Hour))
		if _, err := r.scheduler.RunDue(t.Context(), r.schedule); !errors.Is(err, c.refusal) || !strings.Contains(err.Error(), c.reason) {
			t.Errorf("%s: %v", c.what, err)
		}
		if r.calls.Load() != 0 {
			t.Errorf("%s ran", c.what)
		}
	}
}

// What a run found is redacted in the outcome that its schedule's entry holds, though the run's own words name a secret.
func TestSchedulerRecordsNoSecretOfARun(t *testing.T) {
	r := newTestProgramRunner(t, 30*time.Minute)
	redactor, err := sidecar.NewRedactor(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r.world.record.RedactForTest(redactor)
	run := r.scheduler.Run
	r.scheduler.Run = func(ctx context.Context, start *sidecar.ProgramScheduledStart) error {
		sidecar.SetProgramScheduledResultForTest(start, &sidecar.ProgramTemplateRunResult{State: sidecar.ProgramTemplateRunFailed,
			Words: "Digest: found ur_sk_" + strings.Repeat("ab", 16) + " here"})
		return run(ctx, start)
	}
	if result := r.at(time.Hour); result.Outcome != sidecar.ProgramScheduleCompleted || r.calls.Load() != 1 {
		t.Fatalf("%+v after %d runs", result, r.calls.Load())
	}
	kept := strings.Builder{}
	for _, body := range r.world.schedules(r.schedule) {
		kept.Write(body.GetLastResultJson())
	}
	if !strings.Contains(kept.String(), "Digest: found [REDA") || strings.Contains(kept.String(), "ur_sk_") {
		t.Fatalf("the schedule's entries hold %s", kept.String())
	}
}

// A plan refusal is a terminal, person-visible error. The next wake does
// not retry an already consumed occurrence.
func TestSchedulerPlanRefusalStopsWithoutRetry(t *testing.T) {
	r := newTestProgramRunner(t, 30*time.Minute)
	r.world.records.clock.AdvanceTo(r.activated.Add(time.Hour))
	ended := errors.New("the chosen model is no longer available")
	r.scheduler.Run = func(context.Context, *sidecar.ProgramScheduledStart) error { r.calls.Add(1); return ended }
	result, err := r.scheduler.RunDue(t.Context(), r.schedule)
	if !errors.Is(err, ended) || result.Outcome != sidecar.ProgramScheduleStopped {
		t.Fatal(result, err)
	}
	if again := r.at(time.Hour); again.Outcome != "" || r.calls.Load() != 1 {
		t.Fatal(again)
	}
}

// A run its plan stopped says so in the signed schedule, where the person reads it the next morning: the runner's notice
// of it is long gone. A limit resets, so the schedule goes on with the next occurrence. A plan whose login or model is
// gone stays so until the person acts, and pauses the schedule (owner decision 1256).
func TestSchedulerKeepsWhyThePlanStoppedARun(t *testing.T) {
	for want, refusal := range map[string]error{
		sidecar.ProgramScheduleStoppedPlanLimit: sidecar.ErrScheduledPlanLimit,
		sidecar.ProgramScheduleStoppedPlanEnded: sidecar.ErrScheduledPlanEnded,
	} {
		r := newTestProgramRunner(t, 0)
		run := r.scheduler.Run
		r.scheduler.Run = func(ctx context.Context, start *sidecar.ProgramScheduledStart) error {
			return errors.Join(run(ctx, start), refusal)
		}
		r.world.records.clock.AdvanceTo(r.activated.Add(time.Hour))
		if result, err := r.scheduler.RunDue(t.Context(), r.schedule); !errors.Is(err, refusal) || result.Outcome != want {
			t.Fatal(want, result, err)
		}
		rows, err := sidecar.NewProgramSchedules(r.world.standing, r.world.records.clock, nil, nil).List(t.Context())
		if err != nil || len(rows) != 1 || rows[0].LastOutcome != want {
			t.Fatalf("%s: the schedule reads %+v, %v", want, rows, err)
		}
		r.scheduler.Run = run
		if want == sidecar.ProgramScheduleStoppedPlanEnded {
			if !rows[0].Paused || rows[0].WaitsOn != sidecar.ProgramScheduleReasonModel || !rows[0].NextRun.IsZero() {
				t.Fatalf("%s: the schedule goes on: %+v", want, rows[0])
			}
			r.world.records.clock.AdvanceTo(r.activated.Add(2 * time.Hour))
			if _, err := r.scheduler.RunDue(t.Context(), r.schedule); !errors.Is(err, sidecar.ErrProgramScheduleRefused) || r.calls.Load() != 1 {
				t.Fatalf("%s: a paused schedule ran %d times, %v", want, r.calls.Load(), err)
			}
			continue
		}
		if next := r.at(2 * time.Hour); next.Outcome != sidecar.ProgramScheduleCompleted {
			t.Fatalf("%s: the next occurrence came to %+v", want, next)
		}
	}
}

// A run's words and refusals stay in the signed schedule: its end holds them, the next claim starts without, a skipped
// occurrence and an approved edit keep them, and the program's page shows the last finished run's while one is going.
func TestSchedulerKeepsTemplateResult(t *testing.T) {
	r := newTestProgramRunner(t, 0)
	sheet := sidecar.NewProgramSchedules(r.world.standing, r.world.records.clock, nil, nil)
	shown := func() *sidecar.ProgramTemplateRunResult {
		t.Helper()
		rows, err := sheet.List(t.Context())
		if err != nil || len(rows) != 1 {
			t.Fatal(rows, err)
		}
		return rows[0].LastResult
	}
	run := r.scheduler.Run
	result := &sidecar.ProgramTemplateRunResult{State: sidecar.ProgramTemplateRunRefused, Words: "Guardrails: two changes refused; nothing was pushed",
		Refusals: []string{"Refused: your change adds `//nolint:errcheck` at api/user.go:42. Fix the finding, or leave it and say why."}}
	during := result
	r.scheduler.Run = func(ctx context.Context, start *sidecar.ProgramScheduledStart) error {
		if kept := shown(); (kept == nil) != (during == nil) || kept != nil && kept.Words != during.Words {
			t.Errorf("during the run the page shows %+v", kept)
		}
		sidecar.SetProgramScheduledResultForTest(start, result)
		return errors.Join(run(ctx, start), errors.New("the checks failed"))
	}
	during = nil
	if _, err := r.scheduler.RunDue(t.Context(), r.schedule); err != nil || shown() != nil {
		t.Fatal("a schedule that never ran shows a result", err)
	}
	r.world.records.clock.AdvanceTo(r.activated.Add(time.Hour))
	if ended, err := r.scheduler.RunDue(t.Context(), r.schedule); err == nil || ended.Outcome != sidecar.ProgramScheduleStopped || ended.Template != result {
		t.Fatal(ended, err)
	}
	if kept := shown(); kept == nil || kept.Words != result.Words || len(kept.Refusals) != 1 || kept.Refusals[0] != result.Refusals[0] {
		t.Fatalf("the page shows %+v", kept)
	}
	// the next occurrence is missed, and keeps what the last run said
	r.at(2*time.Hour + time.Hour/2)
	if kept := shown(); kept == nil || kept.Words != result.Words {
		t.Fatalf("after a skipped run the page shows %+v", kept)
	}
	during, result = result, &sidecar.ProgramTemplateRunResult{State: sidecar.ProgramTemplateRunQuiet, Words: "Guardrails: nothing to fix; checks pass"}
	r.world.records.clock.AdvanceTo(r.activated.Add(3 * time.Hour))
	if _, err := r.scheduler.RunDue(t.Context(), r.schedule); err == nil {
		t.Fatal("the run's failure was lost")
	}
	if kept := shown(); kept == nil || kept.Words != result.Words || len(kept.Refusals) != 0 {
		t.Fatalf("the page shows %+v", kept)
	}
	counts := map[string]int{}
	for _, body := range r.world.schedules(r.schedule) {
		if kept := sidecar.ProgramTemplateRunResultForTest(body); (kept != nil) != (body.GetLastOutcome() == sidecar.ProgramScheduleStopped || body.GetLastOutcome() == sidecar.ProgramScheduleSkippedLate) {
			t.Errorf("a version with the outcome %q holds %+v", body.GetLastOutcome(), kept)
		}
		counts[body.GetLastOutcome()]++
	}
	if counts[sidecar.ProgramScheduleRunning] != 2 || counts[sidecar.ProgramScheduleStopped] != 2 || counts[sidecar.ProgramScheduleSkippedLate] != 1 {
		t.Error(counts)
	}
}
