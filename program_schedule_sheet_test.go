//go:build !ios_extension && !sidecar_http

// Only the exact reviewed schedule can be filed, including after a pending decision.
package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Exercise the app sheet against the same synthetic signed record and
// approval gate as the standing approval tests. No service is contacted.
func newTestScheduleSheet(t *testing.T) (*testStandingWorld, *sidecar.ProgramSchedules, *sidecar.ProgramPageScheduleRequest, *bridge.SidecarRow) {
	t.Helper()
	w := newTestStandingWorld(t)
	sheet, draft, row := testScheduleSheetOf(w)
	return w, sheet, draft, row
}

func testScheduleSheetOf(w *testStandingWorld, others ...*bridge.SidecarRow) (*sidecar.ProgramSchedules, *sidecar.ProgramPageScheduleRequest, *bridge.SidecarRow) {
	request := w.request()
	row := &bridge.SidecarRow{SidecarId: w.device.sidecarId.Bytes(), MemberId: w.records.memberId.Bytes()}
	sheet := sidecar.NewProgramSchedules(w.standing, w.records.clock, func() (*sidecar.ProgramPageDevices, error) {
		return &sidecar.ProgramPageDevices{SidecarId: w.device.sidecarId, Devices: &sidecar.ProgramCommunityDevices{
			Ref: sidecar.StorageStoreRef{Mode: sidecar.StorageModeHosted}, MemberId: w.records.memberId, Rows: append([]*bridge.SidecarRow{row}, others...),
		}}, nil
	}, func(ctx context.Context, id sidecar.Id) ([]byte, error) {
		action := w.gate.decided[id]
		if action == nil {
			return nil, sidecar.ErrProgramStandingHistoryUnproved
		}
		return bytes.Clone(action), nil
	})
	draft := &sidecar.ProgramPageScheduleRequest{Trigger: request.Trigger, Zone: request.Zone, Runner: w.device.sidecarId.String(), RunnerName: request.RunnerName,
		Tools: request.Tools, Scope: &request.Scope, RunBudgetNanoUsd: request.RunBudgetNanoUsd, MonthBudgetNanoUsd: request.MonthBudgetNanoUsd}
	return sheet, draft, row
}

// Editing the displayed object cannot alter the sealed action. A pending
// retry files only the approved schedule. A spent handle cannot file twice.
func TestProgramScheduleSheetPendingAndFiled(t *testing.T) {
	w, sheet, draft, _ := newTestScheduleSheet(t)
	preview, err := sheet.Review(t.Context(), w.program.Id, draft)
	if err != nil {
		t.Fatal(err)
	}
	if preview.ReviewId == "" || len(w.gate.presented) != 0 || len(preview.Approval.Agents) != 2 || preview.Approval.Schedule.ProgramEntryId != w.ref.EntryId {
		t.Fatal("incomplete or prematurely filed review")
	}
	reviewed, err := sidecar.NewProgramScheduleAction(preview.Approval, nil)
	if err != nil {
		t.Fatal(err)
	}
	preview.Approval.Schedule.Trigger = "daily 23:59"
	draft.Tools = nil
	pending, err := sheet.Schedule(t.Context(), preview.ReviewId)
	if err != nil || pending.State != sidecar.ProgramPageStatePending || pending.ApprovalId == nil || *pending.ApprovalId != w.gate.approvalId || pending.ScheduleId != nil {
		t.Fatalf("pending = %+v, %v", pending, err)
	}
	w.gate.approved = true
	filed, err := sheet.Schedule(t.Context(), preview.ReviewId)
	if err != nil || filed.State != sidecar.ProgramPageStateFiled || filed.ScheduleId == nil || *filed.ScheduleId != preview.Approval.Schedule.ScheduleId {
		t.Fatalf("filed = %+v, %v", filed, err)
	}
	if len(w.gate.presented) != 2 || !bytes.Equal(w.gate.presented[0], reviewed.Bytes) || !bytes.Equal(w.gate.presented[1], reviewed.Bytes) {
		t.Fatal("the gate saw different terms")
	}
	if _, err := sheet.Schedule(t.Context(), preview.ReviewId); !errors.Is(err, sidecar.ErrProgramPageScheduleReviewExpired) {
		t.Fatalf("spent review returned %v", err)
	}
}

// Re-read the current program, enrollment and expiry before entering the
// approval gate, including a fresh review after an earlier refusal.
func TestProgramScheduleSheetDrift(t *testing.T) {
	w, sheet, draft, row := newTestScheduleSheet(t)
	preview, err := sheet.Review(t.Context(), w.program.Id, draft)
	if err != nil {
		t.Fatal(err)
	}
	row.RevokedAt = 1
	if _, err := sheet.Schedule(t.Context(), preview.ReviewId); !errors.Is(err, sidecar.ErrProgramCommunityNotReader) {
		t.Fatalf("revoked runner returned %v", err)
	}
	row.RevokedAt = 0
	preview, err = sheet.Review(t.Context(), w.program.Id, draft)
	if err != nil {
		t.Fatal(err)
	}
	w.records.clock.Advance(sidecar.DefaultProgramSettings().ReviewTtl)
	if _, err := sheet.Schedule(t.Context(), preview.ReviewId); !errors.Is(err, sidecar.ErrProgramPageScheduleReviewExpired) {
		t.Fatalf("expired review returned %v", err)
	}
	preview, err = sheet.Review(t.Context(), w.program.Id, draft)
	if err != nil {
		t.Fatal(err)
	}
	w.edit(func(program *sidecar.Program) { program.Name = "Renamed after review" })
	if _, err := sheet.Schedule(t.Context(), preview.ReviewId); !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Fatalf("changed program returned %v", err)
	}
	if len(w.gate.presented) != 0 {
		t.Fatal("stale review reached the gate")
	}
}

// ur.io's page files a schedule for another of the member's devices, never for itself or a read-only browser, and never
// for the cheaper time. Its sheet does not offer the page as a candidate.
func TestProgramScheduleSheetOfPage(t *testing.T) {
	w, _, draft, page := newTestScheduleSheet(t)
	desktop := &bridge.SidecarRow{SidecarId: sidecar.NewId().Bytes(), MemberId: w.records.memberId.Bytes()}
	browser := &bridge.SidecarRow{SidecarId: sidecar.NewId().Bytes(), MemberId: w.records.memberId.Bytes(),
		Capabilities: uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)}
	rows := []*bridge.SidecarRow{page, desktop, browser}
	sheet := sidecar.NewProgramSchedules(w.standing, w.records.clock, func() (*sidecar.ProgramPageDevices, error) {
		return &sidecar.ProgramPageDevices{SidecarId: w.device.sidecarId, Devices: &sidecar.ProgramCommunityDevices{
			Ref: sidecar.StorageStoreRef{Mode: sidecar.StorageModeHosted}, MemberId: w.records.memberId, Rows: rows,
		}}, nil
	}, nil)
	desktopId, _ := sidecar.IdFromBytes(desktop.SidecarId)
	browserId, _ := sidecar.IdFromBytes(browser.SidecarId)
	for _, runner := range []sidecar.Id{w.device.sidecarId, browserId} {
		draft.Runner = runner.String()
		if review, err := sheet.ReviewForPage(t.Context(), w.program.Id, draft); err == nil || err.Error() != sidecar.ProgramPageReasonPageRunsNoSchedule {
			t.Fatalf("a schedule run by a page: %+v, %v", review, err)
		}
	}
	draft.Runner = desktopId.String()
	draft.CheapestBy = true
	if review, err := sheet.ReviewForPage(t.Context(), w.program.Id, draft); !errors.Is(err, sidecar.ErrProgramStandingInvalid) {
		t.Fatalf("a page's cheaper time: %+v, %v", review, err)
	}
	draft.CheapestBy = false
	review, err := sheet.ReviewForPage(t.Context(), w.program.Id, draft)
	if err != nil {
		t.Fatal(err)
	}
	if len(review.Runners) != 0 || len(review.Candidates) != 1 || review.Candidates[0].SidecarId != desktopId || review.Approval.Schedule.RunnerSidecarId != desktopId {
		t.Fatalf("the page's sheet: %+v", review)
	}
	filed, err := sheet.Schedule(t.Context(), review.ReviewId)
	if err != nil || filed.State != sidecar.ProgramPageStatePending || len(w.gate.presented) != 1 {
		t.Fatalf("the page's filing: %+v, %v", filed, err)
	}
}

// An off version preserves history and disarms the runner. The earlier
// preview must not resurrect the prior schedule.
func TestProgramScheduleOffAndReplacement(t *testing.T) {
	w, sheet, draft, _ := newTestScheduleSheet(t)
	review := w.review(w.request())
	filed := w.approve(review)
	rows, err := sheet.List(t.Context())
	if err != nil || len(rows) != 1 || rows[0].State != "active" || rows[0].ScheduleId == nil || *rows[0].ScheduleId != filed.ScheduleId || rows[0].NextRun.IsZero() {
		t.Fatalf("active schedules = %+v, %v", rows, err)
	}
	draft.ScheduleId = filed.ScheduleId.String()
	draft.Trigger = "every 2h"
	preview, err := sheet.Review(t.Context(), w.program.Id, draft)
	if err != nil {
		t.Fatal(err)
	}
	off, err := sheet.Unschedule(t.Context(), w.program.Id)
	if err != nil || off.ScheduleId != filed.ScheduleId || off.ScheduleEntryId == filed.ScheduleEntryId {
		t.Fatalf("off = %+v, %v", off, err)
	}
	rows, err = sheet.List(t.Context())
	if err != nil || len(rows) != 1 || rows[0].State != "off" || rows[0].ScheduleId == nil || *rows[0].ScheduleId != filed.ScheduleId || !rows[0].NextRun.IsZero() {
		t.Fatalf("off schedules = %+v, %v", rows, err)
	}
	again, err := sheet.Unschedule(t.Context(), w.program.Id)
	if err != nil || *again != *off {
		t.Fatalf("repeat = %+v, %v", again, err)
	}
	if _, err := sheet.Schedule(t.Context(), preview.ReviewId); !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Fatalf("stale edit returned %v", err)
	}
	if len(w.gate.presented) != 1 {
		t.Fatal("off or stale edit filed an approval")
	}
}

// The phone pauses a schedule before it has read that the laptop turned it off. The row on the phone says that its change was
// overtaken, when it was made and by which device, until the schedule is set anew. The laptop's row says nothing of it.
func TestProgramScheduleListSaysThatAChangeWasOvertaken(t *testing.T) {
	w, sheet, _, _ := newTestScheduleSheet(t)
	filed := w.approve(w.review(w.request()))
	_, body := w.schedule(filed.ScheduleId)
	if _, err := sheet.Unschedule(t.Context(), w.program.Id); err != nil {
		t.Fatal(err)
	}
	// the phone reads what reached the vault, not what the laptop still holds
	if err := w.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	phone := newTestStandingDevice(t, w.records, w.records.device(true))
	phone.program = w.program
	w.records.clock.Advance(time.Minute)
	paused := proto.Clone(body).(*protocol.ProgramScheduleBody)
	paused.Replaces, paused.State = filed.ScheduleEntryId.Bytes(), 2
	testRecordAppend(t, phone.record, &sidecar.RecordDraft{
		Kind: sidecar.RecordKindProgramSchedule, Source: sidecar.RecordSourceApprover, NoSession: true, Body: paused, LogId: &w.records.vaultId,
	})
	if err := phone.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	made := w.records.clock.Now()
	phoneSheet, _, _ := testScheduleSheetOf(phone)
	row := func(label string, sheet *sidecar.ProgramSchedules, state string) *sidecar.ProgramListSchedule {
		t.Helper()
		rows, err := sheet.List(t.Context())
		if err != nil || len(rows) != 1 || rows[0].State != state {
			t.Fatalf("%s: %+v, %v", label, rows, err)
		}
		return rows[0]
	}
	if told := row("the phone", phoneSheet, "off").Overtaken; told == nil || told.Device != w.device.sidecarId.String() || !told.Time.Equal(made.Truncate(time.Millisecond)) {
		t.Fatalf("the phone's row says %+v of its change of %s", told, made)
	}
	if told := row("the laptop", sheet, "off").Overtaken; told != nil {
		t.Fatalf("the laptop's row says %+v", told)
	}
	w.records.clock.Advance(time.Minute)
	phone.approve(phone.review(phone.request()))
	if told := row("the phone, set anew", phoneSheet, "active").Overtaken; told != nil {
		t.Fatalf("the phone still says %+v", told)
	}
}

// §29.10: a change to what the program does holds its next run until the person approves again, and the row says so. A
// change outside the manifest does not.
func TestProgramScheduleListShowsAChangedProgramHeld(t *testing.T) {
	w, sheet, draft, _ := newTestScheduleSheet(t)
	w.gate.approved = true
	file := func(scheduleId string) string {
		t.Helper()
		draft.ScheduleId = scheduleId
		preview, err := sheet.Review(t.Context(), w.program.Id, draft)
		if err != nil {
			t.Fatal(err)
		}
		w.gate.approvalId = sidecar.NewId()
		filed, err := sheet.Schedule(t.Context(), preview.ReviewId)
		if err != nil || filed.State != sidecar.ProgramPageStateFiled || filed.ScheduleId == nil {
			t.Fatalf("filed = %+v, %v", filed, err)
		}
		return filed.ScheduleId.String()
	}
	requireRow := func(label, state, waitsOn string) {
		t.Helper()
		rows, err := sheet.List(t.Context())
		if err != nil || len(rows) != 1 || rows[0].State != state || rows[0].WaitsOn != waitsOn || rows[0].Paused != (state == "paused") {
			t.Fatalf("%s: %+v, %v", label, rows, err)
		}
	}
	scheduleId := file("")
	requireRow("as approved", "active", "")
	w.edit(func(program *sidecar.Program) { program.Favorite = !program.Favorite })
	requireRow("starred", "active", "")
	w.edit(func(program *sidecar.Program) { program.Agents[0].Spec.Instructions += " Also mail the team." })
	requireRow("changed", "paused", "approval")
	w.records.clock.Advance(time.Second)
	file(scheduleId)
	requireRow("approved again", "active", "")
}

// A runner that is revoked or removed starts nothing again, so its schedule shows as waiting for the person, who approves
// it for another device. A list of devices that doesn't read says nothing of the runner.
func TestProgramScheduleListShowsARevokedRunnerHeld(t *testing.T) {
	w, sheet, _, row := newTestScheduleSheet(t)
	filed := w.approve(w.review(w.request()))
	for _, step := range []struct {
		label     string
		sidecarId sidecar.Id
		revokedAt uint64
		state     string
	}{
		{label: "enrolled", sidecarId: w.device.sidecarId, state: "active"},
		{label: "revoked", sidecarId: w.device.sidecarId, revokedAt: 7, state: "paused"},
		{label: "removed", sidecarId: sidecar.NewId(), state: "paused"},
	} {
		row.SidecarId, row.RevokedAt = step.sidecarId.Bytes(), step.revokedAt
		rows, err := sheet.List(t.Context())
		if err != nil || len(rows) != 1 || *rows[0].ScheduleId != filed.ScheduleId || rows[0].State != step.state ||
			rows[0].Paused != (step.state == "paused") || (rows[0].WaitsOn == "approval") != rows[0].Paused || rows[0].NextRun.IsZero() != rows[0].Paused {
			t.Fatalf("%s: %+v, %v", step.label, rows, err)
		}
	}
}

// Selecting a program is insufficient when the vault holds two active
// schedules for it. No implicit choice of the most recent is acceptable.
func TestProgramScheduleOffAmbiguous(t *testing.T) {
	w, sheet, _, _ := newTestScheduleSheet(t)
	w.approve(w.review(w.request()))
	w.records.clock.Advance(time.Second)
	w.gate.approvalId = sidecar.NewId()
	w.approve(w.review(w.request()))
	if _, err := sheet.Unschedule(t.Context(), w.program.Id); !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Fatalf("two schedules returned %v", err)
	}
}

// The review signs the due text. A start delayed by 10 minutes keeps the
// full 30 minutes. No wall-clock sleep or live daemon is involved.
func TestProgramScheduleLateWindow(t *testing.T) {
	w := newTestStandingWorld(t)
	request := w.request()
	request.Trigger = "every 1h due in 30m"
	review := w.review(request)
	filed := w.approve(review)
	entry, _ := w.schedule(filed.ScheduleId)
	due := time.UnixMilli(entry.Header.Header.GetTimeMillis()).Add(time.Hour)
	start := due.Add(10 * time.Minute)
	w.records.clock.Advance(start.Sub(w.records.clock.Now()))
	ran := false
	scheduler := &sidecar.ProgramScheduler{Standing: w.standing, Clock: w.records.clock, RunnerId: w.device.sidecarId,
		Eligible: func(context.Context, sidecar.Id) error { return nil },
		Decision: func(context.Context, sidecar.Id) ([]byte, error) { return review.Action.Bytes, nil },
		Run: func(ctx context.Context, call *sidecar.ProgramScheduledStart) error {
			ran = true
			if !call.Due.Equal(due) || !call.Deadline.Equal(start.Add(30*time.Minute)) {
				t.Fatalf("due %v, deadline %v", call.Due, call.Deadline)
			}
			return nil
		},
	}
	if _, err := scheduler.RunDue(t.Context(), filed.ScheduleId); err != nil || !ran {
		t.Fatalf("ran %v, %v", ran, err)
	}
}

// An entry of another kind that lands as one of the sheet's reads of the vault is under way, whichever read that is, says
// nothing of the schedule: the person's review, approval, smaller terms and switching off go through, each once. Nor does
// one this device writes once the vault is read and before the schedule is written: each time the act asks for the
// authorization, but as an entry is sealed, which keeps every other out.
func TestProgramScheduleSheetReadsPastAnEntrySentBetween(t *testing.T) {
	type sheetAct func(t *testing.T, w *testStandingWorld, sheet *sidecar.ProgramSchedules, draft *sidecar.ProgramPageScheduleRequest) (act func() (*sidecar.Id, error), versions int)
	file := func(t *testing.T, w *testStandingWorld, sheet *sidecar.ProgramSchedules, draft *sidecar.ProgramPageScheduleRequest) (sidecar.Id, func() (*sidecar.Id, error)) {
		t.Helper()
		preview, err := sheet.Review(t.Context(), w.program.Id, draft)
		if err != nil {
			t.Fatal(err)
		}
		w.gate.approved = true
		return preview.Approval.Schedule.ScheduleId, func() (*sidecar.Id, error) {
			filed, err := sheet.Schedule(t.Context(), preview.ReviewId)
			if err != nil {
				return nil, err
			}
			return filed.ScheduleId, nil
		}
	}
	stands := func(t *testing.T, w *testStandingWorld, sheet *sidecar.ProgramSchedules, draft *sidecar.ProgramPageScheduleRequest) {
		t.Helper()
		scheduleId, schedule := file(t, w, sheet, draft)
		if _, err := schedule(); err != nil {
			t.Fatal(err)
		}
		draft.ScheduleId = scheduleId.String()
	}
	for _, step := range []struct {
		label string
		act   sheetAct
	}{
		{label: "review", act: func(t *testing.T, w *testStandingWorld, sheet *sidecar.ProgramSchedules, draft *sidecar.ProgramPageScheduleRequest) (func() (*sidecar.Id, error), int) {
			return func() (*sidecar.Id, error) {
				preview, err := sheet.Review(t.Context(), w.program.Id, draft)
				if err != nil {
					return nil, err
				}
				return &preview.Approval.Schedule.ScheduleId, nil
			}, 0
		}},
		{label: "schedule", act: func(t *testing.T, w *testStandingWorld, sheet *sidecar.ProgramSchedules, draft *sidecar.ProgramPageScheduleRequest) (func() (*sidecar.Id, error), int) {
			_, schedule := file(t, w, sheet, draft)
			return schedule, 1
		}},
		{label: "smaller terms", act: func(t *testing.T, w *testStandingWorld, sheet *sidecar.ProgramSchedules, draft *sidecar.ProgramPageScheduleRequest) (func() (*sidecar.Id, error), int) {
			stands(t, w, sheet, draft)
			draft.Tools = []string{"fetch"}
			_, schedule := file(t, w, sheet, draft)
			return schedule, 2
		}},
		{label: "off", act: func(t *testing.T, w *testStandingWorld, sheet *sidecar.ProgramSchedules, draft *sidecar.ProgramPageScheduleRequest) (func() (*sidecar.Id, error), int) {
			stands(t, w, sheet, draft)
			return func() (*sidecar.Id, error) {
				off, err := sheet.Unschedule(t.Context(), w.program.Id)
				if err != nil {
					return nil, err
				}
				return &off.ScheduleId, nil
			}, 2
		}},
	} {
		for _, in := range []string{"read", "ask"} {
			// a world for each read or ask an entry comes in, until the act ends before the one it would come in
			reached := 0
			for at := 1; reached == at-1; at++ {
				w, sheet, draft, _ := newTestScheduleSheet(t)
				act, versions := step.act(t, w, sheet, draft)
				if in == "read" {
					listings := &testScheduleListings{RecordStreams: w.device.tap.RecordStreams}
					listings.between = func(listing int) {
						if listing != at {
							return
						}
						reached = at
						ref := testRecordAppend(t, w.record, testRecordNote(nil, "sent between"))
						if err := w.record.Land(t.Context(), []*sidecar.RecordEntryRef{ref}); err != nil {
							t.Error(err)
						}
					}
					w.device.tap.RecordStreams = listings
				} else {
					asks := 0
					w.device.setAsked(func() {
						asks++
						if asks != at {
							return
						}
						reached = at
						if !sidecar.RecordSealingForTest(w.record) {
							testRecordAppend(t, w.record, testRecordNote(nil, "written between"))
						}
					})
				}
				scheduleId, err := act()
				w.device.setAsked(nil)
				if err != nil || scheduleId == nil {
					t.Errorf("%s with an entry in its %s %d: %v, %v", step.label, in, at, scheduleId, err)
					continue
				}
				if held := len(w.schedules(*scheduleId)); held != versions {
					t.Errorf("%s with an entry in its %s %d left %d versions of the schedule, not %d", step.label, in, at, held, versions)
				}
			}
			if reached < 2 {
				t.Errorf("%s had %d of its %ss", step.label, reached, in)
			}
		}
	}
}

// PROG-3. The vault's other writers overtake one read of a review, of the approval that files it, or of turning the
// schedule off, whichever it is. evs refused nothing, so it is made again, and what the person did is done once. It ended
// there, and an approval took the person's review with it.
func TestProgramScheduleSheetReadsPastAnOvertakenRead(t *testing.T) {
	// an act of the person's, and how many versions of the schedule stand after it
	type sheetAct func(ctx context.Context, w *testStandingWorld, sheet *sidecar.ProgramSchedules, draft *sidecar.ProgramPageScheduleRequest) (func() (sidecar.Id, error), int, error)
	files := func(ctx context.Context, w *testStandingWorld, sheet *sidecar.ProgramSchedules, draft *sidecar.ProgramPageScheduleRequest) (func() (sidecar.Id, error), int, error) {
		preview, err := sheet.Review(ctx, w.program.Id, draft)
		if err != nil {
			return nil, 0, err
		}
		w.gate.approved = true
		return func() (sidecar.Id, error) {
			filed, err := sheet.Schedule(ctx, preview.ReviewId)
			if err != nil {
				return sidecar.Id{}, err
			}
			if filed.State != sidecar.ProgramPageStateFiled {
				return sidecar.Id{}, fmt.Errorf("the schedule is %s", filed.State)
			}
			return *filed.ScheduleId, nil
		}, 1, nil
	}
	stands := func(ctx context.Context, w *testStandingWorld, sheet *sidecar.ProgramSchedules, draft *sidecar.ProgramPageScheduleRequest) error {
		file, _, err := files(ctx, w, sheet, draft)
		if err != nil {
			return err
		}
		scheduleId, err := file()
		draft.ScheduleId = scheduleId.String()
		return err
	}
	for label, step := range map[string]sheetAct{
		"a review": func(ctx context.Context, w *testStandingWorld, sheet *sidecar.ProgramSchedules, draft *sidecar.ProgramPageScheduleRequest) (func() (sidecar.Id, error), int, error) {
			return func() (sidecar.Id, error) {
				preview, err := sheet.Review(ctx, w.program.Id, draft)
				if err != nil {
					return sidecar.Id{}, err
				}
				return preview.Approval.Schedule.ScheduleId, nil
			}, 0, nil
		},
		"a review at a terminal": func(ctx context.Context, w *testStandingWorld, sheet *sidecar.ProgramSchedules, draft *sidecar.ProgramPageScheduleRequest) (func() (sidecar.Id, error), int, error) {
			err := stands(ctx, w, sheet, draft)
			return func() (sidecar.Id, error) {
				preview, err := sheet.ReviewOwn(ctx, w.program.Id, draft)
				if err != nil {
					return sidecar.Id{}, err
				}
				return preview.Approval.Schedule.ScheduleId, nil
			}, 1, err
		},
		"an approval": files,
		"an approval of smaller terms": func(ctx context.Context, w *testStandingWorld, sheet *sidecar.ProgramSchedules, draft *sidecar.ProgramPageScheduleRequest) (func() (sidecar.Id, error), int, error) {
			if err := stands(ctx, w, sheet, draft); err != nil {
				return nil, 0, err
			}
			draft.Tools = []string{"fetch"}
			file, _, err := files(ctx, w, sheet, draft)
			return file, 2, err
		},
		"turning it off": func(ctx context.Context, w *testStandingWorld, sheet *sidecar.ProgramSchedules, draft *sidecar.ProgramPageScheduleRequest) (func() (sidecar.Id, error), int, error) {
			err := stands(ctx, w, sheet, draft)
			return func() (sidecar.Id, error) {
				off, err := sheet.Unschedule(ctx, w.program.Id)
				if err != nil {
					return sidecar.Id{}, err
				}
				return off.ScheduleId, nil
			}, 2, err
		},
	} {
		// a world for each read overtaken, until the act ends before the read that would be
		for at := 1; ; at++ {
			w, sheet, draft, _ := newTestScheduleSheet(t)
			act, versions, err := step(t.Context(), w, sheet, draft)
			if err != nil {
				t.Fatal(err)
			}
			overtaken := &testScheduleOvertaken{RecordStreams: w.device.tap.RecordStreams, at: at}
			w.device.tap.RecordStreams = overtaken
			scheduleId, err := act()
			count := overtaken.count
			// the test's own read of what stands is overtaken by nobody
			w.device.tap.RecordStreams = overtaken.RecordStreams
			if err != nil {
				t.Errorf("%s, its read %d overtaken: %v", label, at, err)
			} else if held := len(w.schedules(scheduleId)); held != versions {
				t.Errorf("%s, its read %d overtaken, left %d versions of the schedule, not %d", label, at, held, versions)
			}
			if count < at {
				if at < 2 {
					t.Errorf("%s read nothing of the vault", label)
				}
				break
			}
		}
	}
}

// Renewing the same draft after a narrower version must compare to that
// version. A restoration of even one removed tool is a widening.
func TestProgramScheduleSheetNarrowThenWiden(t *testing.T) {
	w, sheet, draft, _ := newTestScheduleSheet(t)
	preview, err := sheet.Review(t.Context(), w.program.Id, draft)
	if err != nil {
		t.Fatal(err)
	}
	w.gate.approved = true
	first, err := sheet.Schedule(t.Context(), preview.ReviewId)
	if err != nil {
		t.Fatal(err)
	}
	draft.ScheduleId = first.ScheduleId.String()
	before := draft.Tools
	draft.Tools = []string{"fetch"}
	smaller, err := sheet.Review(t.Context(), w.program.Id, draft)
	if err != nil || !smaller.Narrows || smaller.Unchanged || len(smaller.Approval.Widens) != 0 {
		t.Fatalf("narrower review = %+v, %v", smaller, err)
	}
	second, err := sheet.Schedule(t.Context(), smaller.ReviewId)
	if err != nil || *second.ScheduleId != *first.ScheduleId || *second.ScheduleEntryId == *first.ScheduleEntryId || len(w.gate.presented) != 1 {
		t.Fatalf("narrowing = %+v, %v", second, err)
	}
	if same, err := sheet.Review(t.Context(), w.program.Id, draft); err != nil || !same.Narrows || !same.Unchanged {
		t.Fatalf("the same terms again = %+v, %v", same, err)
	}
	draft.Tools = before
	wider, err := sheet.Review(t.Context(), w.program.Id, draft)
	if err != nil || wider.Narrows || wider.Unchanged || len(wider.Approval.Widens) == 0 {
		t.Fatalf("widening = %+v, %v", wider, err)
	}
}

// §29.10: a terminal has no picker, so its schedule asks for the tools the program's agents name, which the approval
// lists. Scheduled again it changes only what is asked, and a changed program asks for its tools anew.
func TestProgramScheduleSheetOwnTools(t *testing.T) {
	w, sheet, full, _ := newTestScheduleSheet(t)
	w.edit(func(program *sidecar.Program) {
		program.Agents[0].Spec.Tools = []string{"write", "work_plan"}
		program.Agents[1].Spec.Tools = []string{"read", "write"}
	})
	draft := &sidecar.ProgramPageScheduleRequest{Trigger: "daily 07:00 due 07:30", Zone: full.Zone, Runner: full.Runner,
		RunBudgetNanoUsd: full.RunBudgetNanoUsd, MonthBudgetNanoUsd: full.MonthBudgetNanoUsd}
	bare, err := sheet.Review(t.Context(), w.program.Id, draft)
	if err != nil || len(bare.Approval.Tools) != 0 {
		t.Fatalf("a sheet with no tools chosen reviews %+v, %v", bare, err)
	}
	preview, err := sheet.ReviewOwn(t.Context(), w.program.Id, draft)
	if err != nil || !slices.Equal(preview.Approval.Tools, []string{"read", "work_plan", "write"}) || len(draft.Tools) != 0 {
		t.Fatalf("the program's own review = %+v, %v", preview, err)
	}
	if !slices.Contains(preview.Approval.Lines(), "Tools: read, work_plan, write") {
		t.Fatalf("the approval shows %q", preview.Approval.Lines())
	}
	w.gate.approved = true
	first, err := sheet.Schedule(t.Context(), preview.ReviewId)
	if err != nil {
		t.Fatal(err)
	}

	// the person narrows it on the sheet, and a new time from the terminal keeps that
	narrow := *draft
	narrow.ScheduleId, narrow.Tools = first.ScheduleId.String(), []string{"write", "work_plan"}
	smaller, err := sheet.Review(t.Context(), w.program.Id, &narrow)
	if err != nil || !smaller.Narrows {
		t.Fatalf("the narrower review = %+v, %v", smaller, err)
	}
	if _, err := sheet.Schedule(t.Context(), smaller.ReviewId); err != nil {
		t.Fatal(err)
	}
	draft.Trigger, draft.RunBudgetNanoUsd, draft.MonthBudgetNanoUsd = "daily 07:00 due 07:20", 0, 0
	again, err := sheet.ReviewOwn(t.Context(), w.program.Id, draft)
	if err != nil || again.Approval.Schedule.ScheduleId != *first.ScheduleId || again.Approval.Schedule.Trigger != draft.Trigger ||
		!slices.Equal(again.Approval.Tools, []string{"work_plan", "write"}) || again.Approval.RunBudget != smaller.Approval.RunBudget ||
		again.Approval.MonthBudget != smaller.Approval.MonthBudget {
		t.Fatalf("the changed window's review = %+v, %v", again, err)
	}

	w.edit(func(program *sidecar.Program) { program.Agents[1].Spec.Tools = []string{"grep"} })
	changed, err := sheet.ReviewOwn(t.Context(), w.program.Id, draft)
	if err != nil || !slices.Equal(changed.Approval.Tools, []string{"grep", "work_plan", "write"}) {
		t.Fatalf("the changed program's review = %+v, %v", changed, err)
	}
}

// The same bytes filed by a different approval request cannot satisfy
// the pending review. Check the effect before any activation is written.
func TestProgramScheduleSheetChangedPendingId(t *testing.T) {
	w, sheet, draft, _ := newTestScheduleSheet(t)
	review, err := sheet.Review(t.Context(), w.program.Id, draft)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := sheet.Schedule(t.Context(), review.ReviewId)
	if err != nil || pending.ApprovalId == nil {
		t.Fatalf("pending = %+v, %v", pending, err)
	}
	w.gate.approved = true
	w.gate.approvalId = sidecar.NewId()
	if _, err := sheet.Schedule(t.Context(), review.ReviewId); !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Fatalf("changed approval = %v", err)
	}
	if rows, err := sheet.List(t.Context()); err != nil || len(rows) != 0 {
		t.Fatalf("unexpected activation = %+v, %v", rows, err)
	}
}
