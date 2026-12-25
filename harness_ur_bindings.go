//go:build !ios_extension && !sidecar_http

// The ur command grammar needs these tool names and the model listing on every Harness build.
// The handlers stay native-only. A browser cannot run a command without its registered handler.
package sidecar

// The tools' names: git, and jj in its place where the person chose it (git_front.go).
const (
	HarnessToolGit = "git"
	HarnessToolJj  = "jj"
)

// The tools' names (§7.5, §15.2).
const (
	HarnessToolComputeBalance     = "compute_balance"
	HarnessToolComputeSpend       = "compute_spend"
	HarnessToolComputeBudgetRaise = "compute_budget_raise"
)

// The tool's name, as the Harness registers it.
const inferModelsListToolName = "models_list"

// A tool reports public estimates and measurements only. Member choices,
// combinations, disclosure texts and provider-supplied prose stay out of it.
type inferModelsListTag struct {
	Display   string `json:"display,omitempty"`
	Status    string `json:"status,omitempty"`
	Projected bool   `json:"projected"`
	Measured  string `json:"measured,omitempty"`
}

// One model as models_list gives it.
type inferModelsListEntry struct {
	// Keep seller claims outside the model context. Only the fixed anonymous holder text is offered here.
	Holder string `json:"holder,omitempty"`
	// Session display names are marked and taint the read. Use harness_run for these rows.
	Session         string                            `json:"session,omitempty"`
	PlanName        string                            `json:"plan_name,omitempty"`
	ModelsAtMs      int64                             `json:"models_at_ms,omitempty"`
	OwnKey          bool                              `json:"own_key,omitempty"`
	Local           bool                              `json:"local"`
	Free            bool                              `json:"free"`
	Tags            map[PickerTask]inferModelsListTag `json:"tags"`
	HarnessSettings *HarnessModelSettings             `json:"harness_settings,omitempty"`
	MeasuredOn      string                            `json:"measured_on,omitempty"`
	// The canonical name at its default effort, or the first effort the agent may call it at, plain or between the
	// markers.
	Name     string       `json:"name"`
	Label    ComputeLabel `json:"label"`
	Provider string       `json:"provider"`
	// The efforts this agent may call it at.
	Efforts       []InferEffort `json:"efforts"`
	ContextWindow int64         `json:"context_window"`
	Tools         bool          `json:"tools"`
	// The catalog's strength for new runs and whether the bench decided it.
	HarnessStrength HarnessStrength `json:"harness"`
	Measured        bool            `json:"measured"`
	// A remote model's prices per million tokens, in nano-USD; none for a local one, which is free (CO-9).
	InputNanoUsdPerMillion       int64 `json:"input_nano_usd_per_million,omitempty"`
	OutputNanoUsdPerMillion      int64 `json:"output_nano_usd_per_million,omitempty"`
	CachedInputNanoUsdPerMillion int64 `json:"cached_input_nano_usd_per_million,omitempty"`
	// Whether its provider's disclosure is acknowledged, or none is needed; false for a model labeled none that waits.
	DisclosureAcknowledged bool `json:"disclosure_acknowledged"`
}

// models_list's answer.
type inferModelsListAnswer struct {
	Models []*inferModelsListEntry `json:"models"`
}
