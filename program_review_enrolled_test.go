//go:build !sidecar_page && !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// A public app review over a synthetic enrolled writer and real kind 29 bytes.
package sidecar_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A cancellation after a quote and a restart while the approval is pending
// must both prevent filing, even on the same member's original device.
func TestProgramScheduleTimingEnrolled(t *testing.T) {
	w, sheet, draft, _ := newTestScheduleSheet(t)
	ctx := t.Context()
	draft.Trigger = "every 1h due in 30m"
	w.records.clock.Advance(time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC).Sub(w.records.clock.Now()))
	host := sidecar.EnrolledStandingHostForTest(t, w.device.sidecarId, w.device.key.Seed(), w.records.clock)
	read := func(wantOffer bool) *sidecar.ProgramPageScheduleReview {
		t.Helper()
		body, err := sheet.ReviewForDeviceJSON(ctx, w.program.Id, draft)
		if err != nil {
			t.Fatal(err)
		}
		var reply struct {
			sidecar.ProgramPageScheduleReview
			Offer *struct {
				Window int64  `json:"window_seconds"`
				Saving uint64 `json:"saving_nano_usd"`
			} `json:"timing_offer"`
		}
		if err := json.Unmarshal([]byte(body), &reply); err != nil || reply.Approval == nil || reply.ReviewId == "" ||
			reply.Approval.Schedule.CheapestBy != draft.CheapestBy || wantOffer != (reply.Offer != nil) ||
			wantOffer && (reply.Offer.Window != 1800 || reply.Offer.Saving == 0) {
			t.Fatal("missing or inconsistent local terms", err)
		}
		return &reply.ProgramPageScheduleReview
	}
	if body, err := sheet.ReviewForDeviceJSON(ctx, w.program.Id, draft); err == nil || body != "" {
		t.Fatal("review without an enrolled app")
	}
	cancel := sidecar.ScheduleDisplayHostForTest(t, sheet, host, w.records.memberId)
	read(false)
	defer sidecar.ProgramTimingForTest(w.standing)()
	read(true)
	draft.CheapestBy = true
	first := read(true)
	cancel()
	if _, err := sheet.Schedule(ctx, first.ReviewId); !errors.Is(err, sidecar.ErrProgramPageScheduleReviewExpired) || len(w.gate.presented) != 0 {
		t.Fatal("cancelled enrollment reached the gate", err)
	}
	cancel = sidecar.ScheduleDisplayHostForTest(t, sheet, host, w.records.memberId)
	next := read(true)
	action, err := sidecar.NewProgramScheduleAction(next.Approval, nil)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := sheet.Schedule(ctx, next.ReviewId)
	if err != nil || pending.State != sidecar.ProgramPageStatePending || pending.ApprovalId == nil ||
		*pending.ApprovalId != w.gate.approvalId || len(w.gate.presented) != 1 || !bytes.Equal(w.gate.presented[0], action.Bytes) {
		t.Fatal("display changed the action or its approval", err)
	}
	cancel()
	w.gate.approved = true
	defer sidecar.ScheduleDisplayHostForTest(t, sheet, host, w.records.memberId)()
	if _, err := sheet.Schedule(ctx, next.ReviewId); !errors.Is(err, sidecar.ErrProgramPageScheduleReviewExpired) || len(w.gate.presented) != 1 {
		t.Fatal("replacement app inherited a pending review", err)
	}
}
