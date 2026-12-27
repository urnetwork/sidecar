//go:build !ios_extension && !sidecar_http

// What a question of the Harness's own is about (DESIGN-UI T1 and T23), beside the English it has for a terminal: an id
// and the facts in it, so an app asks it in the person's language and shows a price or a time as they read them. The
// answer is still one of the request's options. A tool's or a program's question has none, and no view may take it for
// one of these.

package sidecar

// See HarnessUiRequest.Purpose.
type HarnessUiPurpose string

const (
	// a model call failed: the options are the HarnessFailure* values
	HarnessUiPurposeModelFailure HarnessUiPurpose = "model_failure"
	// another model for the run: the options are models
	HarnessUiPurposeModel HarnessUiPurpose = "model"
	// another provider of the run's model: the options are providers
	HarnessUiPurposeProvider HarnessUiPurpose = "provider"
	// whether that provider is for this once or always
	HarnessUiPurposeProviderScope HarnessUiPurpose = "provider_scope"
	// a plan reached its limit: the options are the PlanLimit* values
	HarnessUiPurposePlanLimit HarnessUiPurpose = "plan_limit"
	// a provider key reached its limit or was refused, by Code and Reason: the options are HarnessFailureRetry, once the
	// person changed the key or its limit, HarnessFailureLocal and PlanLimitPaid
	HarnessUiPurposeProviderKey HarnessUiPurpose = "provider_key"
	// a paid model after a plan's or a key's stop: each option has its price
	HarnessUiPurposePaidModel HarnessUiPurpose = "paid_model"
	// a plan-first run's plan: the options are HarnessPlanGo, HarnessPlanSteer and HarnessPlanStop
	HarnessUiPurposePlanReview HarnessUiPurpose = "plan_review"
	// how that plan should change, in the person's words
	HarnessUiPurposePlanSteer HarnessUiPurpose = "plan_steer"
)

// What a plan-first run's review offers.
const (
	HarnessPlanGo    = "Go"
	HarnessPlanSteer = "Steer"
	HarnessPlanStop  = "Stop"
)

// What a question's message ends with, or is, where its facts say MaybeCharged. An app that says it in the person's
// language leaves this out of the message.
const HarnessUiMaybeChargedText = "The first try may have been charged. Trying again may cost you a second time."

// The facts of a question with a purpose: those that its purpose has.
type HarnessUiFacts struct {
	// the model the run is on, and the provider that was picked for it
	Model    string `json:"model,omitempty"`
	Provider string `json:"provider,omitempty"`
	// why its call failed, and for a quota which one
	Code   InferErrorCode `json:"code,omitempty"`
	Reason string         `json:"reason,omitempty"`
	// the try that failed may have been charged, so only the person's Retry makes the call again
	MaybeCharged bool `json:"maybe_charged,omitempty"`
	// who may add credit, where the person may not
	Buyer string `json:"buyer,omitempty"`
	// what the company of a provider key said: its words, never ours, and for this person's screen alone
	ProviderText ProviderWords `json:"provider_text,omitzero"`
	// the plan at its limit, by its id, and when a plan's or a key's limit ends, in unix milliseconds
	Plan      string `json:"plan,omitempty"`
	ResetAtMs int64  `json:"reset_at_ms,omitempty"`
	// when a plan at its limit is asked again: its reset, or our own time where its company names none
	RetryAtMs int64 `json:"retry_at_ms,omitempty"`
	// the revision of the plan under review
	PlanRevision uint64 `json:"plan_revision,omitempty"`
	// the settings to confirm, each with the value that counts until then and why it waits
	Settings []*MemberHarnessConfigUnconfirmed `json:"settings,omitempty"`
	// the device whose settings aren't used since it was removed, the newest where there are several
	SettingsDevice *Id `json:"settings_device,omitempty"`
	// the paid models, in the order of the options
	Prices []HarnessUiPrice `json:"prices,omitempty"`
}

// One paid model, for a million tokens of each kind.
type HarnessUiPrice struct {
	// the option that picks it
	Option string `json:"option"`
	Model  string `json:"model"`
	// The model's pill.
	Tier                         ModelTier `json:"tier,omitempty"`
	InputNanoUsdPerMillion       int64     `json:"input_nano_usd_per_million"`
	CachedInputNanoUsdPerMillion int64     `json:"cached_input_nano_usd_per_million"`
	OutputNanoUsdPerMillion      int64     `json:"output_nano_usd_per_million"`
}
