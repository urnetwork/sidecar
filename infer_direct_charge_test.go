//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The sentence of what a direct call charged (infer_direct_charge.go).

import (
	"context"
	"strings"
	"testing"
)

// The sentence of a direct call's charge: the budget by whose it is and its period, the model served and the one
// declared, and nothing at all for an ordinary charge (DESIGN-COMPUTE §44.4).
func TestInferDirectChargeNoteText(t *testing.T) {
	const name = "saygm-deepseek-v4.1-flash-off"
	for _, c := range []struct {
		usage *InferUsage
		agent string
		want  string
	}{
		{usage: &InferUsage{ChargeNanoUsd: 2_000_000_000, OverrunNanoUsd: 1_950_000_000, BindingBudget: "agent_day", ServedModel: "deepseek-r2"},
			agent: "build-helper",
			want:  "SayGM charged $2.00: $1.95 past build-helper's daily budget. It served deepseek-r2, not deepseek-v4.1-flash."},
		{usage: &InferUsage{ChargeNanoUsd: 30_000_000, ServedModel: "other"}, want: "SayGM charged $0.03. It served another model, not deepseek-v4.1-flash."},
		{usage: &InferUsage{ChargeNanoUsd: 3_000_000_000, OverrunNanoUsd: 2_500_000_000, BindingBudget: "device_day"},
			want: "SayGM charged $3.00: $2.50 past the device's daily budget."},
		{usage: &InferUsage{ChargeNanoUsd: 3_000_000_000, OverrunNanoUsd: 2_500_000_000, BindingBudget: "ceiling_month"},
			want: "SayGM charged $3.00: $2.50 past the device's monthly ceiling."},
		{usage: &InferUsage{ChargeNanoUsd: 3_000_000_000, OverrunNanoUsd: 2_500_000_000}, agent: "build-helper",
			want: "SayGM charged $3.00: $2.50 past its budget."},
	} {
		note := newInferDirectChargeNote(name, c.agent, c.usage)
		if note == nil || note.Text() != c.want {
			t.Errorf("%+v: %+v, want %q", c.usage, note, c.want)
		}
	}
	if note := newInferDirectChargeNote(name, "build-helper", &InferUsage{ChargeNanoUsd: 5}); note != nil {
		t.Errorf("an ordinary charge says %q", note.Text())
	}
}

// A usage event carries the note to the terminal, which prints its sentence once, and an ordinary one prints none.
func TestHarnessUsageSaysWhatADirectCallCharged(t *testing.T) {
	renderer, out := newTestHarnessRenderer(false, nil)
	usage := &InferUsage{ChargeNanoUsd: 2_000_000_000, OverrunNanoUsd: 1_950_000_000, BindingBudget: "agent_day", ServedModel: "deepseek-r2"}
	event := NewHarnessUsageEvent(&HarnessUsage{Model: "saygm-deepseek-v4.1-flash-off", ChargeNanoUsd: usage.ChargeNanoUsd,
		DirectCharge: newInferDirectChargeNote("saygm-deepseek-v4.1-flash-off", "build-helper", usage)})
	renderer.Render(context.Background(), event)
	renderer.Render(context.Background(), NewHarnessUsageEvent(&HarnessUsage{Model: "saygm-deepseek-v4.1-flash-off", ChargeNanoUsd: 5}))
	want := "SayGM charged $2.00: $1.95 past build-helper's daily budget. It served deepseek-r2, not deepseek-v4.1-flash."
	if printed := strings.Join(strings.Fields(out.String()), " "); strings.Count(printed, want) != 1 || strings.Count(printed, "SayGM charged") != 1 {
		t.Fatalf("the terminal printed:\n%s", out.String())
	}
}
