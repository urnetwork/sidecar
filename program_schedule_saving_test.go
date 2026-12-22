//go:build !ios_extension && !sidecar_http && !js

// Native-only schedule reads. The same signed history is exercised
// from the external record fixture in program_schedule_saving_owner_test.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// Ask the private reader about an activation from the signed record
// fixture. A real enrollment context is still required in the product.
func ProgramScheduleSavingForTest(ctx context.Context, sheet *ProgramSchedules, member, device Id, row *ProgramListSchedule) Id {
	pin, ok := sheet.savingPin(ctx, computeSavingScope{done: ctx.Done(), network: NewId(), generation: 1, device: device, member: member}, row)
	if !ok {
		return Id{}
	}
	return pin.target.approval
}

// The remote and list shapes stay byte-identical. Only the selected
// native schedule can display a saving for its signed owner.
func TestProgramScheduleSavingShape(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	scope := computeSavingScope{done: ctx.Done(), device: NewId(), generation: 2, network: NewId(), member: NewId()}
	program, id := NewId(), NewId()
	for _, tc := range []string{"valid", "detached", "other", "untrusted", "no owner", "no scope", "paused", "off", "missing", "spend", "moved", "expired"} {
		row := &ProgramListSchedule{ProgramId: program, ScheduleId: &id, State: "active", Runner: scope.device.String()}
		page := &ProgramPage{Program: &ProgramListRow{Trusted: true, Id: program, SpendTodayNanoUsd: new(int64), Schedule: row}, Schedule: row, Actions: []string{"favorite", "schedule"}}
		switch tc {
		case "detached":
			detached := *row
			page.Program.Schedule = &detached
		case "other":
			row.ProgramId = NewId()
		case "untrusted":
			page.Program.Trusted = false
		case "no owner":
			page.Actions = []string{"schedule"}
		case "no scope":
			page.Actions = []string{"favorite"}
		case "paused":
			row.Paused = true
		case "off":
			row.State = "off"
		case "missing":
			row.ScheduleId = nil
		case "spend":
			page.Program.SpendTodayNanoUsd = nil
		case "moved":
			row.Runner = NewId().String()
		case "expired":
			cancel()
		}
		if (programSavingRow(page, program, scope) != nil) != (tc == "valid") {
			t.Fatal(tc)
		}
		original, err := json.Marshal(page)
		if err != nil {
			t.Fatal(err)
		}
		legacy, err := programDevicePageJSON(page, 0)
		if err != nil || !bytes.Equal([]byte(legacy), original) || strings.Contains(legacy, "saved_by_waiting") {
			t.Fatal(tc, err)
		}
		if tc == "valid" {
			local, err := programDevicePageJSON(page, 5)
			var decoded struct {
				Schedule struct {
					Amount uint64 `json:"saved_by_waiting_nano_usd"`
				} `json:"schedule"`
			}
			if err != nil || json.Unmarshal([]byte(local), &decoded) != nil || decoded.Schedule.Amount != 5 || strings.Count(local, "saved_by_waiting") != 1 ||
				strings.Count(local, id.String()) != 2 {
				t.Fatal("local saving leaked into shared row", err)
			}
		}
	}
}
