//go:build !ios_extension && !sidecar_http

// Optional, pin-specific measurements from the Harness bench (§42.9, QD-1952). Only the verified
// policy and release readers supply these. A running agent never consults a new model's switches.

package sidecar

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"time"
)

// A measured switch has three states. Omission keeps the strength default, including in signed copies.
type HarnessSwitch uint8

const (
	HarnessSwitchDefault HarnessSwitch = iota
	HarnessSwitchOn
	HarnessSwitchOff
)

// Only booleans can set a switch in a signed row.
func (self *HarnessSwitch) UnmarshalJSON(data []byte) error {
	switch string(data) {
	case "true":
		*self = HarnessSwitchOn
	case "false":
		*self = HarnessSwitchOff
	default:
		return errors.New("a harness switch must be a boolean")
	}
	return nil
}

// A measured off must survive encoding even though a boolean false would normally be omitted.
func (self HarnessSwitch) MarshalJSON() ([]byte, error) {
	switch self {
	case HarnessSwitchOn:
		return []byte("true"), nil
	case HarnessSwitchOff:
		return []byte("false"), nil
	default:
		return nil, errors.New("invalid harness switch")
	}
}

// Resolve a measured override, retaining the strength default when omitted.
func (self HarnessSwitch) enabled(fallback bool) bool {
	if self == HarnessSwitchDefault {
		return fallback
	}
	return self == HarnessSwitchOn
}

// A model's settings for new runs only. There is deliberately no switch for the final check, approvals,
// taint, retention, redaction or the run's enforced budgets. Every field has value semantics.
type HarnessModelSettings struct {
	DeadlineClock           string      `json:"deadline_clock,omitempty"`
	DeadlineEffort          InferEffort `json:"deadline_effort,omitempty"`
	DeadlineDriftTurns      int         `json:"deadline_drift_turns,omitempty"`
	DeadlineEstimatePercent int         `json:"deadline_estimate_percent,omitempty"`
	DeadlineWrapPercent     int         `json:"deadline_wrap_percent,omitempty"`
	DeadlineDeliveryMs      int64       `json:"deadline_delivery_ms,omitempty"`
	// Turn delayed deliveries off only when paired trials show a loss.
	ParkCalls        HarnessSwitch `json:"park_calls,omitempty"`
	AskAndContinue   HarnessSwitch `json:"ask_and_continue,omitempty"`
	Jobs             HarnessSwitch `json:"jobs,omitempty"`
	PushChildAnswers HarnessSwitch `json:"push_child_answers,omitempty"`
	// Foreground time for a polling model, in milliseconds.
	JobForegroundMs int64 `json:"job_foreground_ms,omitempty"`
	// Observations of the pinned provider from the bench probe.
	FirstTokenP95     InferEffortTimings `json:"first_token_p95_ms,omitzero"`
	MeasuredOn        string             `json:"measured_on"`
	Effort            InferEffort        `json:"effort,omitempty"`
	StepChecks        HarnessSwitch      `json:"step_checks,omitempty"`
	FreshRetries      HarnessSwitch      `json:"fresh_retries,omitempty"`
	ParseGates        HarnessSwitch      `json:"parse_gates,omitempty"`
	CommandSyntax     HarnessSwitch      `json:"command_syntax,omitempty"`
	FreshSessions     HarnessSwitch      `json:"fresh_sessions,omitempty"`
	RefuseLater       HarnessSwitch      `json:"refuse_later,omitempty"`
	StepReviews       HarnessSwitch      `json:"step_reviews,omitempty"`
	TypedTools        HarnessSwitch      `json:"typed_tools,omitempty"`
	SummaryReminders  HarnessSwitch      `json:"summary_reminders,omitempty"`
	PlanReminders     HarnessSwitch      `json:"plan_reminders,omitempty"`
	BatchReminders    HarnessSwitch      `json:"batch_reminders,omitempty"`
	DeadlineReminders HarnessSwitch      `json:"deadline_reminders,omitempty"`
	RequireIntent     HarnessSwitch      `json:"require_intent,omitempty"`
	RequireAsks       HarnessSwitch      `json:"require_asks,omitempty"`
	RequirePasses     HarnessSwitch      `json:"require_passes,omitempty"`
	TaughtPrompt      HarnessSwitch      `json:"taught_prompt,omitempty"`
	Guards            HarnessSwitch      `json:"guards,omitempty"`
	TeacherPack       HarnessSwitch      `json:"teacher_pack,omitempty"`
	TunedPrompt       HarnessSwitch      `json:"tuned_prompt,omitempty"`
	Memory            HarnessSwitch      `json:"memory,omitempty"`
	PhaseSteers       HarnessSwitch      `json:"phase_steers,omitempty"`
	NoProgressTurns   int64              `json:"no_progress_turns,omitempty"`
	CostStopNanoUsd   uint64             `json:"cost_stop_nano_usd,omitempty"`
	QuestionCap       int64              `json:"question_cap,omitempty"`
}

// Strict even in a local manifest or recovered journal, where the surrounding document need not be a
// compute policy. Exact member names, no nulls or duplicates, explicit positive limits only.
func (self *HarnessModelSettings) UnmarshalJSON(data []byte) error {
	type row HarnessModelSettings
	if err := computePolicyJsonStrict(data, reflect.TypeFor[row](), DefaultAttestSettings()); err != nil {
		return err
	}
	var decoded row
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	next := HarnessModelSettings(decoded)
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	if !next.valid() || fields["deadline_clock"] != nil && next.DeadlineClock == "" ||
		fields["deadline_effort"] != nil && next.DeadlineEffort == "" ||
		fields["deadline_drift_turns"] != nil && next.DeadlineDriftTurns == 0 ||
		fields["deadline_estimate_percent"] != nil && next.DeadlineEstimatePercent == 0 ||
		fields["deadline_wrap_percent"] != nil && next.DeadlineWrapPercent == 0 ||
		fields["deadline_delivery_ms"] != nil && next.DeadlineDeliveryMs == 0 || fields["job_foreground_ms"] != nil && next.JobForegroundMs == 0 ||
		fields["first_token_p95_ms"] != nil && next.FirstTokenP95 == (InferEffortTimings{}) ||
		fields["no_progress_turns"] != nil && next.NoProgressTurns == 0 ||
		fields["cost_stop_nano_usd"] != nil && next.CostStopNanoUsd == 0 || fields["question_cap"] != nil && next.QuestionCap == 0 ||
		fields["effort"] != nil && next.Effort == "" {
		return errors.New("invalid harness settings measurement")
	}
	*self = next
	return nil
}

// A settings row has at least one decision and a calendar date. The actual model's efforts are checked
// separately, at the manifest or broker join where they are known.
func (self *HarnessModelSettings) valid() bool {
	if self == nil {
		return true
	}
	if _, err := time.Parse(time.DateOnly, self.MeasuredOn); err != nil || self.NoProgressTurns < 0 || self.QuestionCap < 0 || self.JobForegroundMs < 0 ||
		self.JobForegroundMs > int64((1<<63-1)/time.Millisecond) || !self.FirstTokenP95.valid(nil) ||
		self.DeadlineClock != "" && self.DeadlineClock != "phase" && self.DeadlineClock != "countdown" ||
		self.DeadlineEffort != "" && !self.DeadlineEffort.Valid() ||
		self.DeadlineDriftTurns < 0 || self.DeadlineEstimatePercent < 0 ||
		self.DeadlineWrapPercent < 0 || self.DeadlineWrapPercent > 100 ||
		self.DeadlineDeliveryMs < 0 || self.DeadlineDeliveryMs > int64((1<<63-1)/time.Millisecond) ||
		self.Effort != "" && !self.Effort.Valid() {
		return false
	}
	if *self == (HarnessModelSettings{MeasuredOn: self.MeasuredOn}) {
		return false
	}
	for _, toggle := range []HarnessSwitch{self.ParkCalls, self.AskAndContinue, self.Jobs, self.PushChildAnswers, self.StepChecks, self.FreshRetries, self.ParseGates, self.CommandSyntax, self.FreshSessions, self.RefuseLater, self.StepReviews, self.TypedTools, self.SummaryReminders, self.PlanReminders, self.BatchReminders, self.DeadlineReminders, self.RequireIntent, self.RequireAsks, self.RequirePasses, self.TaughtPrompt, self.Guards, self.TeacherPack, self.TunedPrompt, self.Memory, self.PhaseSteers} {
		if toggle > HarnessSwitchOff {
			return false
		}
	}
	return true
}

// A measured default can never add a provider effort to the model's declared list.
func (self *HarnessModelSettings) supports(efforts []InferEffort) bool {
	return self == nil || (self.Effort == "" || slices.Contains(efforts, self.Effort)) && (self.DeadlineEffort == "" || slices.Contains(efforts, self.DeadlineEffort)) && self.FirstTokenP95.valid(efforts)
}

// Make a detached value for the catalog, the agent and the policy builder.
func (self *HarnessModelSettings) clone() *HarnessModelSettings {
	if self == nil {
		return nil
	}
	clone := *self
	return &clone
}

// The exact measured row, including which defaults were implicit.
func (self *HarnessModelSettings) same(other *HarnessModelSettings) bool {
	return self == other || self != nil && other != nil && *self == *other
}

// The initial signed settings or the zero value for a router without binding admission.
func (self *Harness) selectedSettings(resolution *InferCatalogResolution) HarnessModelSettings {
	if _, bound := self.router.(harnessSelectionRouter); bound && resolution.Entry.HarnessSettings != nil {
		return *resolution.Entry.HarnessSettings
	}
	return HarnessModelSettings{}
}

// Earlier releases did not store this field. Preserve their strength defaults on recovery.
func harnessRecordedSettings(path []*HarnessJournalNode) (HarnessModelSettings, error) {
	for _, node := range path {
		if node.Entry == nil || node.Entry.Type() != HarnessPiEntryModelChange || !node.Entry.object.has("harnessSettings") {
			continue
		}
		var controls HarnessModelSettings
		if !node.Entry.object.decode("harnessSettings", &controls) {
			return HarnessModelSettings{}, errors.New("the run has invalid harness settings")
		}
		return controls, nil
	}
	return HarnessModelSettings{}, nil
}
