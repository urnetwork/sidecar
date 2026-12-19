//go:build !ios_extension && !sidecar_http && !js

// The same canonical device decision and signed activation as the
// regular schedule sheet, with a local synthetic seller observation.
package sidecar_test

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A personal timing change in either direction has to reach the
// original kind 29 gate. A withdrawal before confirmation never files.
func TestProgramScheduleTimingAppointment(t *testing.T) {
	w, sheet, draft, _ := newTestScheduleSheet(t)
	draft.Trigger = "every 1h due in 30m"
	draft.CheapestBy = true
	if _, err := sheet.Review(t.Context(), w.program.Id, draft); err == nil || len(w.gate.presented) != 0 {
		t.Fatal("unpublished seller received approval")
	}
	withdraw := sidecar.ProgramTimingForTest(w.standing)
	offer, err := sheet.Review(t.Context(), w.program.Id, draft)
	if err != nil || !offer.Approval.Schedule.CheapestBy || offer.Narrows {
		t.Fatal("eligible timing", err)
	}
	withdraw()
	if _, err := sheet.Schedule(t.Context(), offer.ReviewId); err == nil || len(w.gate.presented) != 0 {
		t.Fatal("lost eligibility still filed")
	}
	defer sidecar.ProgramTimingForTest(w.standing)()
	offer, err = sheet.Review(t.Context(), w.program.Id, draft)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := sheet.Schedule(t.Context(), offer.ReviewId)
	if err != nil || pending.State != sidecar.ProgramPageStatePending || len(w.gate.presented) != 1 {
		t.Fatal("omitted personal decision", err)
	}
	// A new last run may still save 30 percent. Its quote is different.
	defer sidecar.ProgramTimingForTest(w.standing)()
	w.gate.approved = true
	if _, err := sheet.Schedule(t.Context(), offer.ReviewId); !errors.Is(err, sidecar.ErrProgramVersionConflict) || len(w.gate.presented) != 1 {
		t.Fatal("pending approval replaced its inspected run", err)
	}
}

// A new action signs the personal choice. No automatic review can
// recreate it, and a scope-only edit cannot change the choice to Off.
func TestProgramScheduleTimingActivation(t *testing.T) {
	w, sheet, draft, _ := newTestScheduleSheet(t)
	draft.Trigger = "every 1h due in 30m"
	draft.CheapestBy = true
	defer sidecar.ProgramTimingForTest(w.standing)()
	offer, err := sheet.Review(t.Context(), w.program.Id, draft)
	if err != nil {
		t.Fatal(err)
	}
	w.gate.approved = true
	result, err := sheet.Schedule(t.Context(), offer.ReviewId)
	if err != nil || result.ScheduleId == nil || len(w.gate.presented) != 1 {
		t.Fatal("activation", err)
	}
	_, body := w.schedule(*result.ScheduleId)
	approved, err := w.standing.Scope(w.gate.approvalId, w.gate.presented[0], body)
	if err != nil || !approved.Schedule.CheapestBy || len(body.ProtoReflect().GetUnknown()) != 0 {
		t.Fatal("lost exact timing or changed kind 59", err)
	}
	if _, err := w.standing.Rereview(t.Context(), w.gate.presented[0]); err == nil {
		t.Fatal("automatic renewal gave permission to wait")
	}
	draft.ScheduleId = result.ScheduleId.String()
	draft.CheapestBy = false
	back, err := sheet.Review(t.Context(), w.program.Id, draft)
	if err != nil || back.Narrows || back.Approval.Schedule.CheapestBy || len(back.Approval.Widens) == 0 {
		t.Fatal("mode changed by narrowing", err)
	}
}
