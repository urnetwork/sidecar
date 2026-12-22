package harnessbench

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
)

// A fixture-only route. Each request is inspected directly. Provider content and inputs are overwritten
// after delivery to detect accidental aliasing when the next turn appends to the transcript.
func TestBaselinePreservesThinkingAfterClearing(t *testing.T) {
	pins := testProvenance(MilestoneM13b, BillingMetered)
	pins.ModelVersion = "fixture-opus-5-5"
	trial := CalibrationRequest{TaskId: "HB-1", Provenance: pins, Effort: "max", Strength: StrengthWeak, Limit: RunLimit{BudgetNanoUsd: 2_000_000_000}}
	const thinking = `[{"type":"thinking","thinking":"fixture","signature":"signed-fixture"},{"type":"tool_use","id":"r"}]`
	const user = `[{"type":"text","text":"Run the checks."}]`
	const answer = `[{"type":"tool_result","tool_use_id":"r","content":"ok"}]`
	calls := 0
	session, err := NewBaselineSession(trial, "2026-12-14", 8192, "", []BaselineTool{
		{Name: "ur", InputSchema: json.RawMessage(`{"type":"object"}`)},
		{Name: "tools_load"}, {Name: "context_edit"},
		{Name: "report_problem", InputSchema: json.RawMessage(`{"type":"object"}`), Deferred: true},
	}, func(ctx context.Context, request BaselineRequest) (BaselineReply, error) {
		calls++
		body := request.Messages
		if request.Trial != trial || body.Model != pins.ModelVersion || !body.Stream || body.MaxTokens != 8192 || body.OutputConfig.Effort != "max" || body.Thinking.Type != "adaptive" || body.ToolChoice.Type != "auto" || !request.Operations.ToolSearch {
			return BaselineReply{}, errors.New("baseline route settings changed")
		}
		if len(body.Tools) != 2 || !body.Tools[0].Strict || !body.Tools[1].Strict || !body.Tools[1].Deferred {
			return BaselineReply{}, errors.New("baseline offered a history edit or non-strict tool")
		}
		wire, err := json.Marshal(body)
		if err != nil {
			return BaselineReply{}, err
		}
		for _, field := range []string{`"temperature"`, `"top_p"`, `"top_k"`, `"budget_tokens"`, `"fallback"`, `"disabled"`} {
			if bytes.Contains(wire, []byte(field)) {
				return BaselineReply{}, errors.New("invalid baseline field")
			}
		}
		history := body.Messages
		if len(history) != 2*calls-1 || string(history[0].Content) != user {
			return BaselineReply{}, errors.New("history prefix changed")
		}
		if calls > 1 {
			if string(history[1].Content) != thinking || history[1].Role != "assistant" || string(history[2].Content) != answer {
				return BaselineReply{}, errors.New("signed thinking or tool result changed")
			}
		}
		if calls == 2 && (!request.Operations.ClearOldResults || !request.Operations.Compact) {
			return BaselineReply{}, errors.New("provider controls missing at the working budget")
		}
		history[0].Content[0] = 0
		if calls == 3 {
			return BaselineReply{Model: body.Model, StopReason: "refusal", Category: "fixture_category"}, nil
		}
		return BaselineReply{Model: body.Model, StopReason: "tool_use", Content: json.RawMessage(thinking)}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for i, text := range []string{user, answer, answer} {
		content := json.RawMessage(text)
		reply, err := session.Next(t.Context(), content, i == 1)
		if err != nil {
			t.Fatal(err)
		}
		content[0] = 0
		if len(reply.Content) > 0 {
			reply.Content[0] = 0
		}
	}
	if _, err := session.Next(t.Context(), json.RawMessage(answer), false); err == nil || calls != 3 {
		t.Fatal("adapter attempted fallback after a refusal")
	}
	report := session.Report()
	if report.Category != "fixture_category" || report.Failure != "refusal" || report.Turns != 3 || !report.Features.Compact || !report.Features.ClearOldResults || report.Strength != trial.Strength || report.Effort != trial.Effort || report.BudgetNanoUsd != trial.Limit.BudgetNanoUsd || report.MeasuredOn != "2026-12-14" {
		t.Fatalf("baseline report %+v", report)
	}
}

// Each calibration request reaches a fake adapter with its actual effort. A cut is distinct from a
// provider substitution, and neither can be retried as if the requested model had answered.
func TestBaselineSweepAndStops(t *testing.T) {
	pins := testProvenance(MilestoneM11, BillingMetered)
	pins.ModelVersion = "fixture-opus-5-5"
	source := testCalibrationSource(t)
	levels := map[string]bool{}
	calibration, err := CalibrateModel(t.Context(), pins, StrengthWeak, []string{"low", "medium", "high", "xhigh", "max"}, func(ctx context.Context, trial CalibrationRequest) (CalibrationObservation, error) {
		session, err := NewBaselineSession(trial, "2026-12-14", 8192, "", nil, func(ctx context.Context, r BaselineRequest) (BaselineReply, error) {
			if r.Messages.OutputConfig.Effort != trial.Effort {
				return BaselineReply{}, errors.New("sweep effort absent")
			}
			levels[trial.Effort] = true
			return BaselineReply{Model: pins.ModelVersion, StopReason: "end_turn", Content: json.RawMessage(`[{"type":"text","text":"done"}]`)}, nil
		})
		if err != nil {
			return CalibrationObservation{}, err
		}
		if _, err := session.Next(ctx, json.RawMessage(`[{"type":"text","text":"fixture"}]`), false); err != nil {
			return CalibrationObservation{}, err
		}
		return source(ctx, trial)
	})
	if err != nil || len(levels) != 5 || calibration.Effort != "medium" {
		t.Fatalf("sweep %+v, %v", calibration, err)
	}
	limit, ok := calibration.Limit("HB-1")
	if !ok {
		t.Fatal("no limit")
	}
	for _, row := range []struct{ model, reason, want string }{
		{pins.ModelVersion, "max_tokens", "cut"},
		{"other-model", "end_turn", "model_changed"},
	} {
		request := CalibrationRequest{Provenance: pins, TaskId: "HB-1", Strength: StrengthStrong, Effort: calibration.Effort, Limit: limit}
		session, err := NewBaselineSession(request, "2026-12-14", 8192, "", nil, func(ctx context.Context, request BaselineRequest) (BaselineReply, error) {
			return BaselineReply{Model: row.model, StopReason: row.reason}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = session.Next(t.Context(), json.RawMessage(`[{"type":"text","text":"fixture"}]`), false)
		if session.Report().Failure != row.want || (err != nil) != (row.want == "model_changed") {
			t.Fatalf("failed run %+v, %v", session.Report(), err)
		}
	}
}
