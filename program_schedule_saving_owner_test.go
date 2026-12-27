//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"testing"

	"github.com/urnetwork/sidecar"
)

// The amount requires both signed entries on this device. A changed
// grant, another member or the previous page after revocation has none.
func TestProgramScheduleSavingOwner(t *testing.T) {
	w, sheet, draft, _ := newTestScheduleSheet(t)
	defer sidecar.ProgramTimingForTest(w.standing)()
	draft.Trigger = "every 1h due in 30m"
	draft.CheapestBy = true
	preview, err := sheet.Review(t.Context(), w.program.Id, draft)
	if err != nil {
		t.Fatal(err)
	}
	w.gate.approved = true
	filed, err := sheet.Schedule(t.Context(), preview.ReviewId)
	if err != nil || filed.ScheduleId == nil {
		t.Fatal("activation", err)
	}
	rows, err := sheet.List(t.Context())
	if err != nil || len(rows) != 1 {
		t.Fatal("schedule", err)
	}
	row := rows[0]
	member, device := w.records.memberId, w.device.sidecarId
	approval := func(member, device sidecar.Id, row *sidecar.ProgramListSchedule) sidecar.Id {
		return sidecar.ProgramScheduleSavingForTest(t.Context(), sheet, member, device, row)
	}
	if got := approval(member, device, row); got != w.gate.approvalId {
		t.Fatal("current owner lost the activation", got)
	}
	if approval(sidecar.NewId(), device, row) != (sidecar.Id{}) || approval(member, sidecar.NewId(), row) != (sidecar.Id{}) {
		t.Fatal("other owner")
	}
	moved := *row
	moved.Trigger = "daily 23:57"
	if approval(member, device, &moved) != (sidecar.Id{}) {
		t.Fatal("changed terms")
	}
	action := w.gate.decided[w.gate.approvalId]
	delete(w.gate.decided, w.gate.approvalId)
	if approval(member, device, row) != (sidecar.Id{}) {
		t.Fatal("missing approval")
	}
	w.gate.decided[w.gate.approvalId] = action
	if _, err := sheet.Unschedule(t.Context(), w.program.Id); err != nil {
		t.Fatal(err)
	}
	if approval(member, device, row) != (sidecar.Id{}) {
		t.Fatal("old page inherited revoked grant")
	}
}

// A window alone is not the choice, even on a current signed schedule
// with complete personal authority and a later eligible price.
func TestProgramScheduleSavingOnTime(t *testing.T) {
	w, sheet, draft, _ := newTestScheduleSheet(t)
	draft.Trigger = "every 1h due in 30m"
	preview, err := sheet.Review(t.Context(), w.program.Id, draft)
	if err != nil {
		t.Fatal(err)
	}
	w.gate.approved = true
	filed, err := sheet.Schedule(t.Context(), preview.ReviewId)
	if err != nil || filed.ScheduleId == nil {
		t.Fatal("activation", err)
	}
	rows, err := sheet.List(t.Context())
	if err != nil || len(rows) != 1 {
		t.Fatal("schedule", err)
	}
	defer sidecar.ProgramTimingForTest(w.standing)()
	if sidecar.ProgramScheduleSavingForTest(t.Context(), sheet, w.records.memberId, w.device.sidecarId, rows[0]) != (sidecar.Id{}) {
		t.Fatal("an ordinary schedule gained waiting savings")
	}
}
