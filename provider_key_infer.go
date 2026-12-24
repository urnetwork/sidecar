//go:build !ios_extension && !sidecar_http

// What stops a call on a person's own provider key, in the router's words (DESIGN-THIRD-PASS §56.7; R-OWN-6): the codes a
// harness, a tuning run and a screen act on. Two of them say that the key itself stopped: key_limit and key_refused.
//
// A message names the key as its person knows it ("your Anthropic key") and what happened. It holds no amount, since an
// agent may read it, and no address, no host and nothing the provider said, which goes into ProviderText for the person's
// screen alone. An error nobody foresaw says only that the call failed.
//
// Functions here are pure and safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// key_limit's reasons.
const (
	// The limit the person set for the key.
	InferKeyLimitReasonLimit = "limit"
	// The account's money or limit at the provider.
	InferKeyLimitReasonProvider = "provider"
)

// key_refused's reasons, empty for a key the provider doesn't take.
const (
	// A device the person removed typed it, so it has to be typed again.
	InferKeyRefusedReasonTypeAgain = "type_again"
	// It was removed.
	InferKeyRefusedReasonRemoved = "removed"
	// This device waits for its copy from another of the person's devices.
	InferKeyRefusedReasonWaiting = "waiting_for_device"
	// The key belongs to an organization, and the provider asks which workspace it is for.
	InferKeyRefusedReasonWorkspace = "workspace"
)

// model_refused's rules for a key.
const (
	// A verified policy turned the provider off.
	inferRefusedRuleKeyProviderOff = "provider_off"
	// This device can't say whether the key may be used, or what it has cost.
	inferRefusedRuleKeyUnread = "key_unread"
	// The key has a limit, and nobody has said what the model costs.
	inferRefusedRuleKeyPriceUnknown = "price_unknown"
	// Nobody watches the run, or another program asks, and the key has no limit.
	inferRefusedRuleKeyNoLimit = "no_limit"
	// The address's name leads to no public address now.
	inferRefusedRuleKeyAddress = "address"
)

var (
	// The key has a monthly limit and the model no price, so nothing can hold the call to the limit.
	ErrProviderKeyPriceUnknown = errors.New("price_unknown: enter the model's price, or take the key's limit away")
	// A run nobody watches, and another program, spend only up to an amount the person set (§56.10).
	ErrProviderKeyNoLimit = errors.New("no_limit: a run nobody watches, and another program, need a monthly limit on the key")
)

// What err, which ended or refused a call to model on the key named keyName ("your Anthropic key"), is to the call's
// caller. now turns a provider's wait into a time.
func providerKeyInferError(err error, model string, keyName string, now time.Time) *InferError {
	answer := func(code InferErrorCode, reason string, format string, a ...any) *InferError {
		return &InferError{Code: code, Model: model, Reason: reason, Message: fmt.Sprintf(format, a...)}
	}
	var (
		inferError *InferError
		answered   *ProviderKeyError
		limit      *ProviderKeyLimitError
		disclosure *DisclosureRequiredError
		exit       *ModelEgressUnavailable
	)
	switch {
	case errors.As(err, &inferError):
		return inferError.clone()
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return answer(InferErrorCanceled, "", "the call's context ended")
	case errors.As(err, &answered):
		return providerKeyAnswerInferError(answered, answer, keyName, now)
	case errors.As(err, &limit):
		reached := answer(InferErrorKeyLimit, InferKeyLimitReasonLimit, "%s reached the monthly limit you set", keyName)
		reached.RetryAtMs = limit.EndsMs
		return reached
	case errors.As(err, &disclosure):
		waits := answer(InferErrorDisclosureRequired, InferDisclosureReasonUnacknowledged, "the disclosure %s waits for its person's yes", disclosure.Id)
		waits.DisclosureId, waits.DisclosureVersion = disclosure.Id, disclosure.Version
		return waits
	case errors.Is(err, ErrProviderKeyTypeAgain):
		return answer(InferErrorKeyRefused, InferKeyRefusedReasonTypeAgain, "%s was typed on a device you removed, so it has to be typed again", keyName)
	case errors.Is(err, ErrProviderKeyNotFound):
		return answer(InferErrorKeyRefused, InferKeyRefusedReasonRemoved, "%s was removed", keyName)
	case errors.Is(err, ErrProviderKeyWaitingForDevice):
		return answer(InferErrorKeyRefused, InferKeyRefusedReasonWaiting, "this device waits for its copy of %s from another of your devices", keyName)
	case errors.Is(err, ErrProviderKeyRefused):
		return answer(InferErrorKeyRefused, "", "%s doesn't work any more", keyName)
	case errors.Is(err, ErrProviderKeyOff):
		return answer(InferErrorModelRefused, inferRefusedRuleKeyProviderOff, "URnetwork has turned this provider off for now")
	case errors.Is(err, ErrProviderKeyPriceUnknown):
		return answer(InferErrorModelRefused, inferRefusedRuleKeyPriceUnknown, "nobody has said what this model costs, so the limit of %s can't count it", keyName)
	case errors.Is(err, ErrProviderKeyPolicyUnread), errors.Is(err, ErrProviderKeyUnadmitted), errors.Is(err, ErrProviderKeyMeterUnreadable), errors.Is(err, ErrProviderKeyDevice),
		errors.Is(err, ErrProviderKeyDisclosureNotPersonal):
		return answer(InferErrorModelRefused, inferRefusedRuleKeyUnread, "this device can't tell whether it may use %s", keyName)
	case errors.Is(err, ErrProviderKeyNoLimit):
		return answer(InferErrorModelRefused, inferRefusedRuleKeyNoLimit, "%s needs a monthly limit before a run nobody watches, or another program, can use it", keyName)
	case errors.Is(err, ErrProviderKeyAddress):
		return answer(InferErrorModelRefused, inferRefusedRuleKeyAddress, "the address of %s can't be used: its name leads to no public address now", keyName)
	case errors.As(err, &exit):
		return answer(InferErrorEgressUnavailable, "", "%s", exit)
	case errors.Is(err, ErrProviderKeyUnreachable):
		return answer(InferErrorEngineFailed, "", "the provider of %s could not be reached", keyName)
	}
	return answer(InferErrorEngineFailed, "", "the call on %s failed", keyName)
}

// What an error answer of the provider's is, its cleaned words beside.
func providerKeyAnswerInferError(answered *ProviderKeyError, answer func(code InferErrorCode, reason string, format string, a ...any) *InferError, keyName string, now time.Time) *InferError {
	var judged *InferError
	switch answered.Fault {
	case ProviderKeyFaultLimit:
		judged = answer(InferErrorKeyLimit, InferKeyLimitReasonProvider, "the account of %s has no money left at the provider, or reached a limit there", keyName)
	case ProviderKeyFaultRefused:
		judged = answer(InferErrorKeyRefused, "", "the provider doesn't take %s", keyName)
	case ProviderKeyFaultWorkspace:
		judged = answer(InferErrorKeyRefused, InferKeyRefusedReasonWorkspace, "the provider asks which workspace %s is for: make a key inside one workspace", keyName)
	case ProviderKeyFaultBusy:
		judged = answer(InferErrorCapacity, "", "the provider has too many requests from %s", keyName)
	case ProviderKeyFaultModel:
		judged = answer(InferErrorModelUnavailable, "", "the provider has no such model for %s", keyName)
	case ProviderKeyFaultRegion:
		judged = answer(InferErrorKeyRegion, "", "the provider of %s doesn't serve the place this call left from", keyName)
	case ProviderKeyFaultRequest:
		judged = answer(InferErrorRequestRefused, "", "the provider of %s refused this request", keyName)
	default:
		judged = answer(InferErrorEngineFailed, "", "the provider of %s failed", keyName)
	}
	judged.ProviderText = answered.Text
	if 0 < answered.RetryAfter {
		judged.RetryAtMs = now.Add(answered.RetryAfter).UnixMilli()
	}
	return judged
}
