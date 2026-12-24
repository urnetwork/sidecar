//go:build !ios_extension && !sidecar_http

// Only the exact reviewed schedule can be filed, including after a pending decision.
package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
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

func testScheduleSheetOf(w *testStandingWorld) (*sidecar.ProgramSchedules, *sidecar.ProgramPageScheduleRequest, *bridge.SidecarRow) {
	request := w.request()
	row := &bridge.SidecarRow{SidecarId: w.device.sidecarId.Bytes(), MemberId: w.records.memberId.Bytes()}
	sheet := sidecar.NewProgramSchedules(w.standing, w.records.clock, func() (*sidecar.ProgramPageDevices, error) {
		return &sidecar.ProgramPageDevices{SidecarId: w.device.sidecarId, Devices: &sidecar.ProgramCommunityDevices{
			Ref: sidecar.StorageStoreRef{Mode: sidecar.StorageModeHosted}, MemberId: w.records.memberId, Rows: []*bridge.SidecarRow{row},
		}}, nil
	}, func(ctx context.Context, id sidecar.Id) ([]byte, error) {
		if id != w.gate.approvalId || len(w.gate.presented) == 0 {
			return nil, sidecar.ErrProgramStandingHistoryUnproved
		}
		return bytes.Clone(w.gate.presented[0]), nil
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
