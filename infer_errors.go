//go:build !ios_extension && !sidecar_http

// The router's errors (DESIGN-COMPUTE §6.4, §6.6): one InferError, coded, for a refusal before dispatch, which Infer and
// Check return, and for a dispatched call's failure, which its stream's error event carries. The codes are §6.4's and
// §25.10's, and each carries what its caller acts on: insufficient_quota its reason (balance, budget naming the budget
// and its period, or held with a retry time), disclosure_required the disclosure's id and version, model_refused the
// rule that refused. The Harness and the gateway turn a code into §7.4's choice or each API's own error; nothing turns
// one into a call to another model (R-INFER-3).
//
// A message is the router's or a path's own words, never text a provider or a server sent. What the provider of a
// person's own key said has a field of its own, ProviderText.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"unique"
)

// A pause affects paid requests only, on every device including the web build.
const ComputeRefusalPaused = "paused"

// What went wrong (§6.4).
type InferErrorCode string

const (
	// No instance passed §5's checks: the message names the failed ones (§6.6).
	InferErrorTeeUnverified InferErrorCode = "tee_unverified"
	// The provider is at capacity, or its account cannot cover the hold, with a retry time where one is known.
	InferErrorCapacity InferErrorCode = "capacity"
	// Operators paused paid calls. Offer the person's plan or a local model.
	InferErrorPaused InferErrorCode = ComputeRefusalPaused
	// An explicitly selected model exit could not open before its wait expired.
	InferErrorEgressUnavailable InferErrorCode = "egress_unavailable"
	// A login or the person's tier cannot serve this model.
	InferErrorPlanNotAllowed InferErrorCode = "plan_not_allowed"
	// The company gave the time at which the subscription's limit resets.
	InferErrorPlanLimit InferErrorCode = "plan_limit"
	// A call on the person's own provider key (DESIGN-THIRD-PASS §56.7): the key's monthly limit or the provider's own is
	// reached, which Reason tells apart, with a time where one is known.
	InferErrorKeyLimit InferErrorCode = "key_limit"
	// The provider doesn't take the key, or this device has none it may use, which Reason says.
	InferErrorKeyRefused InferErrorCode = "key_refused"
	// The provider doesn't serve the place the call left from.
	InferErrorKeyRegion InferErrorCode = "key_region"
	// The model is not at the provider, or not open to this key.
	InferErrorModelUnavailable InferErrorCode = "model_unavailable"
	// The provider refused this very request, and another try would be refused too.
	InferErrorRequestRefused InferErrorCode = "request_refused"
	// The balance, a budget or open holds stand in the way: Reason says which (§6.6).
	InferErrorInsufficientQuota InferErrorCode = "insufficient_quota"
	// The request is too large for the model, or for the direct path's window.
	InferErrorContextLength InferErrorCode = "context_length"
	// The model may not be called: not in the catalog, unavailable here, or refused by a rule that Reason names.
	InferErrorModelRefused InferErrorCode = "model_refused"
	// An attached model accepts whole tasks through the run tools (§7.12).
	InferErrorHarnessModel InferErrorCode = "harness_model"
	// The engine failed: a local engine's crash, a hostile model file, or a remote engine's error.
	InferErrorEngineFailed InferErrorCode = "engine_failed"
	// The caller's context ended, or its reader fell too far behind.
	InferErrorCanceled InferErrorCode = "canceled"
	// A model labeled none waits for its provider's disclosure to be acknowledged (§2.8, CO-34).
	InferErrorDisclosureRequired InferErrorCode = "disclosure_required"
	// A run carrying a connected service's limited_use mark may not reach this model (§25.10).
	InferErrorServiceModel InferErrorCode = "service_model"
)

// insufficient_quota's reasons (§6.6).
const (
	// The network cannot pay (§9.9).
	InferQuotaReasonBalance = "balance"
	// A budget ran out: Budget and Period name it (§16.4).
	InferQuotaReasonBudget = "budget"
	// The balance would pay, but open holds stand in the way until RetryAtMs (§9.7).
	InferQuotaReasonHeld = "held"
)

// Why a call is held where it is not the balance, as the broker's refusal names it: the network's own open calls fill
// its share of what URnetwork pays the provider in a day, so one of them has to end first (owner decision 1266).
const InferHeldNetworkCalls = "network_calls"

// disclosure_required's reasons (§2.8).
const (
	// No acknowledgment covers the disclosure's current version, or its previous one within the grace, and no person is
	// attached to the run to ask.
	InferDisclosureReasonUnacknowledged = "unacknowledged"
	// The person attached to the run was asked and answered "Not now": the call fails with §7.4's choice of another
	// model or local, and the run goes on.
	InferDisclosureReasonDeclined = "declined"
)

// What a question at a plan's limit needs beside the error: when the company says the limit ends, 0 where it says
// nothing, and what asks it again now for the person.
type inferPlanLimit struct {
	resetAtMs int64
	retry     func(context.Context) error
	// closed once the login is no longer at its limit here, before its time too; nil for never
	over <-chan struct{}
}

// One error of the router or of a call (§6.4).
type InferError struct {
	// Only the checked device's plan path can supply a standing wait.
	planWait bool
	// A plan's limit alone; nil for any other. By pointer, so that errors stay comparable.
	planLimit *inferPlanLimit
	// The device's own budget that has no room for the call, and what is left of it; nil for any other. By pointer too.
	exceeded *ComputeBudgetExceededError
	// The call cost nothing: its path sent nothing, or was refused unpaid. Only a provider key's path says so.
	unspent bool
	// The broker or the provider had taken the request and did not refuse it, so the call may have been charged though no
	// usage came. Every path that is paid by the call says so, and such a call is made again only when a person asks for
	// it (decision 1246): MaybeCharged.
	taken bool
	Code  InferErrorCode `json:"code"`
	// Why, in the router's or the path's own words.
	Message string `json:"message"`
	// The canonical name the call ran under, or the name asked where none resolved.
	Model string `json:"model,omitempty"`
	// insufficient_quota's reason; disclosure_required's; model_refused's rule, where a rule refused.
	Reason string `json:"reason,omitempty"`
	// Reason held: what holds the call where it is not the balance (InferHeldNetworkCalls); empty for the balance's holds.
	HeldBy string `json:"held_by,omitempty"`
	// insufficient_quota's budget and its period (day, month or run), where a budget ran out.
	Budget string `json:"budget,omitempty"`
	Period string `json:"period,omitempty"`
	// held and capacity: when to try again, in unix milliseconds; 0 for no time given.
	RetryAtMs int64 `json:"retry_at_ms,omitempty"`
	// disclosure_required: the disclosure and its current version.
	DisclosureId      string `json:"disclosure_id,omitempty"`
	DisclosureVersion uint32 `json:"disclosure_version,omitempty"`
	// What the provider of a person's own key said. Never part of Message or Error, which a model may read.
	ProviderText ProviderWords `json:"provider_text,omitzero"`
}

// What a provider said about a call on a person's own key: untrusted text, already without anything of the key
// (providerKeyErrorText), that may still quote what the person sent. It goes to their own session and screen and nowhere
// else, by Shown or as JSON. Formatted, as in a log line, an error's text or a panic's value, it is only that a provider
// said something.
//
// The words stand behind a handle, which is an address to whoever prints it. A verb that fits a value of fmt's own is not
// the only one that is ever used: under one that doesn't, fmt writes the whole value around it and asks no method of
// anything inside, so words held as a string would stand in the text of every struct that has them. Equal words are ==.
type ProviderWords struct {
	words unique.Handle[string]
}

// text as a provider's words; the zero value for none.
func NewProviderWords(text string) ProviderWords {
	if text == "" {
		return ProviderWords{}
	}
	return ProviderWords{words: unique.Make(text)}
}

// That there are words, and none of them.
func (self ProviderWords) String() string {
	if self == (ProviderWords{}) {
		return ""
	}
	return "[a provider's words]"
}

// String under every verb and flag, those that would show the value as Go code or as bytes too.
func (self ProviderWords) Format(state fmt.State, verb rune) {
	_, _ = io.WriteString(state, self.String())
}

// The words, for the screen or the session of the person who made the call.
func (self ProviderWords) Shown() string {
	if self == (ProviderWords{}) {
		return ""
	}
	return self.words.Value()
}

// The words as a JSON string, for the person's own session. Its field is omitzero, so that no words are no member.
// Which characters are escaped is the outer encoder's choice.
func (self ProviderWords) MarshalJSON() ([]byte, error) {
	return harnessPiMarshal(self.Shown())
}

// Takes the words back from the JSON string that MarshalJSON wrote.
func (self *ProviderWords) UnmarshalJSON(data []byte) error {
	text := ""
	if err := json.Unmarshal(data, &text); err != nil {
		return err
	}
	*self = NewProviderWords(text)
	return nil
}

// The code and why.
func (self *InferError) Error() string {
	if self.Model == "" {
		return fmt.Sprintf("inference %s: %s", self.Code, self.Message)
	}
	return fmt.Sprintf("inference %s: %s: %s", self.Code, self.Model, self.Message)
}

// Error under every verb and flag. Where a verb doesn't fit an unexported field, fmt writes the struct around it without
// asking any method, the provider's words with it.
func (self InferError) Format(state fmt.State, verb rune) {
	_, _ = io.WriteString(state, self.Error())
}

// errors.Is matches another *InferError of the same code, whatever its other fields: errors.Is(err,
// &InferError{Code: InferErrorCanceled}).
func (self *InferError) Is(target error) bool {
	other, ok := target.(*InferError)
	return ok && other.Code == self.Code
}

// A copy.
func (self *InferError) clone() *InferError {
	clone := *self
	return &clone
}

// Whether the call may have been paid although it failed. Nothing repeats such a call by itself, at any seller or
// alternate or with a person's own key: the person is asked, and told that the first try may have been charged.
// An answer that the context is too long says that nothing ran, however it came.
func (self *InferError) MaybeCharged() bool {
	return self != nil && self.taken && self.Code != InferErrorContextLength
}

// Whether an answer's status is a failure inside the provider or of a gateway before it, which says nothing of whether the
// call ran and was charged. Every other failure is a refusal: 4xx, and the two that say there is no room, 503 and 529.
func inferStatusFailedInside(status int) bool {
	return 500 <= status && status != 503 && status != 529
}

// err as the error of a call that may have been paid; nil for none.
func inferMaybeCharged(err error) error {
	if err == nil {
		return nil
	}
	charged := inferErrorOf(err).clone()
	charged.taken = true
	return charged
}

// Whether a call's failure stays until somebody does something about it, so that asking again helps nobody. A selection that
// changed before the call was sent is built again by the loop, another call's end frees what it held, and what this device
// could not read just now may read a moment later.
func HarnessTrialFailureStays(failure *InferError) bool {
	if failure == nil {
		return false
	}
	switch failure.Code {
	case InferErrorModelRefused:
		return !slices.Contains([]string{inferRefusedRuleSelectionChanged, InferRefusedRuleConnection, InferRefusedRuleSource, inferRefusedRuleKeyUnread}, failure.Reason)
	case InferErrorInsufficientQuota:
		return failure.Reason != InferQuotaReasonHeld
	case InferErrorPlanLimit, InferErrorPlanNotAllowed, InferErrorPaused, InferErrorDisclosureRequired, InferErrorServiceModel,
		InferErrorTeeUnverified, InferErrorKeyLimit, InferErrorKeyRefused, InferErrorKeyRegion, InferErrorModelUnavailable:
		return true
	}
	return false
}

// The error in err of a call that may have been paid, nil for any other.
func inferMaybeChargedOf(err error) *InferError {
	var failure *InferError
	if errors.As(err, &failure) && failure.MaybeCharged() {
		return failure
	}
	return nil
}

// An error of code, its message from format.
func newInferError(code InferErrorCode, format string, a ...any) *InferError {
	return &InferError{Code: code, Message: fmt.Sprintf(format, a...)}
}

// The code of the *InferError err holds, or empty for none.
func InferErrorCodeOf(err error) InferErrorCode {
	var inferError *InferError
	if errors.As(err, &inferError) {
		return inferError.Code
	}
	return ""
}

// What a call's failure answers: the *InferError err holds, a copy; canceled for a context's end; and engine_failed for
// anything else, which says only that the engine failed, since another error's text may carry what an engine read.
func inferErrorOf(err error) *InferError {
	var inferError *InferError
	switch {
	case errors.As(err, &inferError):
		return inferError.clone()
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return newInferError(InferErrorCanceled, "the call's context ended")
	case errors.Is(err, ErrHarnessWaitDeadline):
		return newInferError(InferErrorCanceled, "the call's wait reached its deadline")
	}
	return newInferError(InferErrorEngineFailed, "the engine failed")
}
