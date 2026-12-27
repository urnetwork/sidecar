// The host-only baseline route (§42.18). This package accepts a fixture transport and has no catalog,
// account, client library or network path. K-115 remains a prerequisite for a live comparison.

package harnessbench

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Messages preserve the provider's content blocks, including signed thinking and tool results, as received.
type BaselineMessage struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

// A strict typed declaration. Deferred tools are served by provider tool search.
type BaselineTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"input_schema"`
	Strict      bool            `json:"strict"`
	Deferred    bool            `json:"defer_loading,omitempty"`
}

// Fixed Messages API settings. Sampling, budget_tokens and fallback fields have no representation.
type BaselineMessages struct {
	Model        string `json:"model"`
	MaxTokens    int    `json:"max_tokens"`
	Stream       bool   `json:"stream"`
	OutputConfig struct {
		Effort string `json:"effort"`
	} `json:"output_config"`
	Thinking struct {
		Type string `json:"type"`
	} `json:"thinking"`
	ToolChoice struct {
		Type string `json:"type"`
	} `json:"tool_choice"`
	// The strength's prompt, which the run's thinking is bound to with its tools.
	System   string            `json:"system,omitempty"`
	Tools    []BaselineTool    `json:"tools"`
	Messages []BaselineMessage `json:"messages"`
}

// Provider operations, ordered outside message content. A fixture can implement these server-side
// controls without a provider account or credentials. The route never edits earlier context locally.
type BaselineOperations struct {
	ToolSearch      bool `json:"tool_search"`
	ClearOldResults bool `json:"clear_old_results"`
	Compact         bool `json:"compact"`
}

// One request and the exact bench pin and budget behind it.
type BaselineRequest struct {
	Trial      CalibrationRequest
	Messages   BaselineMessages
	Operations BaselineOperations
	// The API's versions its wire form uses.
	Api BaselineApiSettings
}

// The tokens an answer was charged for, by class.
type BaselineUsage struct {
	InputTokens      int64 `json:"input_tokens"`
	CacheReadTokens  int64 `json:"cache_read_input_tokens"`
	CacheWriteTokens int64 `json:"cache_creation_input_tokens"`
	OutputTokens     int64 `json:"output_tokens"`
}

// A fixture's complete streaming reply. An API refusal and a truncated turn remain distinct failures.
type BaselineReply struct {
	Model      string
	Content    json.RawMessage
	StopReason string
	Category   string
	Usage      BaselineUsage
	// How many old tool results the API cleared for this answer.
	ClearedToolUses int
}

// The bench supplies a deterministic fixture with no device or broker connection.
type BaselineFixture func(context.Context, BaselineRequest) (BaselineReply, error)

// A result row written beside task scores and projections, with the measurement date provided by the release.
type BaselineReport struct {
	Model         string             `json:"model"`
	Strength      Strength           `json:"harness"`
	Effort        string             `json:"effort"`
	MeasuredOn    string             `json:"measured_on"`
	BudgetNanoUsd uint64             `json:"budget_nano_usd"`
	Features      BaselineOperations `json:"features"`
	// The API's version and those of the features the run used, since a later one may measure otherwise (Q-HSTR-14).
	Api      []string `json:"api"`
	Turns    int      `json:"turns"`
	Failure  string   `json:"failure,omitempty"`
	Category string   `json:"refusal_category,omitempty"`
}

// One serial run of a single baseline task. Its history is private and only grows at the tail.
type BaselineSession struct {
	run     BaselineFixture
	request BaselineRequest
	report  BaselineReport
	done    bool
}

// Build one baseline request from a calibration trial or a measured run. Pin the model revision explicitly,
// including the output limit from its fixture. system is the prompt the trial's strength renders. The task is one of the
// milestone's or, for a tag's baseline, one of the private tag set's: calibration, a paired round and a tag cell each
// hold its id against their own committed list. The adapter always chooses automatic, strict tool use.
func NewBaselineSession(trial CalibrationRequest, measuredOn string, maxOutputTokens int, system string, tools []BaselineTool, run BaselineFixture) (*BaselineSession, error) {
	pins := trial.Provenance
	if run == nil || pins.Billing != BillingMetered || !hasPin(pins.Model) || !hasPin(pins.ModelVersion) || !hasPin(pins.HarnessVersion) || !hasPin(pins.FixtureVersion) ||
		len(TaskIds(pins.Milestone)) == 0 || !hasPin(trial.TaskId) || trial.Limit.BudgetNanoUsd == 0 || trial.Limit.Duration != 0 || maxOutputTokens <= 0 ||
		(trial.Strength != StrengthStrong && trial.Strength != StrengthWeak) {
		return nil, errors.New("missing or invalid baseline trial")
	}
	if _, err := time.Parse(time.DateOnly, measuredOn); err != nil {
		return nil, errors.New("baseline needs its measurement date")
	}
	if levels, err := calibrationEfforts([]string{trial.Effort}); err != nil || len(levels) != 1 {
		return nil, errors.New("baseline requires an explicit swept effort")
	}
	request := BaselineRequest{Trial: trial, Api: DefaultBaselineApiSettings()}
	body := &request.Messages
	body.Model = pins.ModelVersion
	body.System = system
	body.Stream = true
	body.MaxTokens = maxOutputTokens
	body.OutputConfig.Effort = trial.Effort
	body.Thinking.Type = "adaptive"
	body.ToolChoice.Type = "auto"
	body.Tools = []BaselineTool{}
	seen := map[string]bool{}
	for _, tool := range tools {
		if !hasPin(tool.Name) || seen[tool.Name] {
			return nil, errors.New("missing or repeated baseline tool")
		}
		seen[tool.Name] = true
		switch tool.Name {
		case "context_edit":
			continue
		case "tools_load":
			request.Operations.ToolSearch = true
			continue
		}
		var schema map[string]json.RawMessage
		if json.Unmarshal(tool.InputSchema, &schema) != nil || schema == nil {
			return nil, errors.New("invalid baseline tool schema")
		}
		tool.InputSchema = bytes.Clone(tool.InputSchema)
		tool.Strict = true
		body.Tools = append(body.Tools, tool)
		request.Operations.ToolSearch = request.Operations.ToolSearch || tool.Deferred
	}
	report := BaselineReport{Model: body.Model, Strength: trial.Strength, Effort: trial.Effort, MeasuredOn: measuredOn, BudgetNanoUsd: trial.Limit.BudgetNanoUsd, Features: request.Operations}
	return &BaselineSession{run: run, request: request, report: report}, nil
}

// Detach the transport's view, including nested byte slices. Neither the transport nor its caller may
// overwrite the signed thinking blocks that must be sent back next turn.
func (self BaselineRequest) clone() BaselineRequest {
	self.Messages.Tools = slices.Clone(self.Messages.Tools)
	for i, tool := range self.Messages.Tools {
		self.Messages.Tools[i].InputSchema = bytes.Clone(tool.InputSchema)
	}
	self.Messages.Messages = slices.Clone(self.Messages.Messages)
	for i, message := range self.Messages.Messages {
		self.Messages.Messages[i].Content = bytes.Clone(message.Content)
	}
	return self
}

// Append only the next user or tool-result content. At the working budget ask the provider to clear old
// results and compact there. A refusal is final, including its original category, with no fallback call.
func (self *BaselineSession) Next(ctx context.Context, content json.RawMessage, workingBudget bool) (BaselineReply, error) {
	if self.done {
		return BaselineReply{}, errors.New("the baseline task has stopped")
	}
	if err := ctx.Err(); err != nil {
		return BaselineReply{}, err
	}
	if !baselineBlocks(content) {
		return BaselineReply{}, errors.New("missing baseline input blocks")
	}
	body := &self.request.Messages
	body.Messages = append(body.Messages, BaselineMessage{Role: "user", Content: bytes.Clone(content)})
	self.request.Operations.ClearOldResults = workingBudget
	self.request.Operations.Compact = workingBudget
	self.report.Features.ClearOldResults = self.report.Features.ClearOldResults || workingBudget
	self.report.Features.Compact = self.report.Features.Compact || workingBudget
	self.report.Turns++
	reply, err := self.run(ctx, self.request.clone())
	self.done = true
	if err != nil {
		self.report.Failure = "transport"
		return BaselineReply{}, err
	}
	if reply.Model != body.Model {
		self.report.Failure = "model_changed"
		return BaselineReply{}, errors.New("baseline model changed")
	}
	switch reply.StopReason {
	case "refusal":
		self.report.Failure = "refusal"
		self.report.Category = reply.Category
	case "max_tokens":
		self.report.Failure = "cut"
	case "tool_use", "end_turn":
		if !baselineBlocks(reply.Content) {
			self.report.Failure = "invalid_reply"
			return BaselineReply{}, errors.New("missing baseline output blocks")
		}
		body.Messages = append(body.Messages, BaselineMessage{Role: "assistant", Content: bytes.Clone(reply.Content)})
		self.done = reply.StopReason == "end_turn"
	default:
		self.report.Failure = "invalid_reply"
		return BaselineReply{}, errors.New("unknown stop from baseline")
	}
	return reply, nil
}

// The fixture interface only accepts a nonempty list of typed content blocks.
func baselineBlocks(data json.RawMessage) bool {
	var blocks []struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(data, &blocks) != nil || len(blocks) == 0 {
		return false
	}
	for _, block := range blocks {
		if block.Type == "" {
			return false
		}
	}
	return true
}

// The report is a snapshot, independent of future turns.
func (self *BaselineSession) Report() BaselineReport {
	report := self.report
	report.Api = self.request.Api.used(report.Features)
	return report
}

// §31.4's check that reasoning sent back is accepted, on the baseline's own route: the reasoning of a turn that calls a
// tool goes back with the call's result, and once more after a server-side clearing (Q-HSTR-19). result answers a turn's
// calls. An error says which turn the API didn't take, and the route measures nothing then. The session is the probe's
// own: its clearing starts at once and leaves one result, since so short a history never reaches the API's own trigger.
func (self *BaselineSession) ProbeReasoning(ctx context.Context, opening json.RawMessage, result func(reply BaselineReply) (json.RawMessage, error)) error {
	content := opening
	self.request.Api.ClearTriggerTokens, self.request.Api.ClearKeepToolUses = 1, 1
	for _, turn := range []struct {
		name     string
		clearing bool
		last     bool
	}{{name: "the opening"}, {name: "reasoning sent back"}, {name: "the server-side clearing", clearing: true}, {name: "reasoning sent back after the clearing", last: true}} {
		reply, err := self.Next(ctx, content, turn.clearing)
		if err != nil {
			return fmt.Errorf("the baseline's reasoning check at %s: %w", turn.name, err)
		}
		if turn.clearing && reply.ClearedToolUses == 0 {
			return fmt.Errorf("the baseline's reasoning check at %s: the API cleared nothing", turn.name)
		}
		if turn.last && (reply.StopReason == "tool_use" || reply.StopReason == "end_turn") {
			return nil
		}
		if reply.StopReason != "tool_use" || !baselineHolds(reply.Content, "thinking") {
			return fmt.Errorf("the baseline's reasoning check at %s: the answer has no reasoning and tool call to send back", turn.name)
		}
		if content, err = result(reply); err != nil {
			return err
		}
	}
	return nil
}
