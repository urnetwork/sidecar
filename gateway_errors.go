//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// Each API's error shapes (DESIGN-COMPUTE §8.4, §8.5; D-GW-4, D-GW-6, R-GW-5; GW-M12-03): one gatewayError for every
// refusal and failure a front answers, written in the words of the API the request came through, since Codex and
// Claude Code act on their own API's words alone (a reworded overflow stops their compaction, an unknown quota code is
// retried).
//
//	shapes     Responses and Chat Completions: OpenAI's {"error": {"message", "type", "param", "code"}}; Messages:
//	           Anthropic's {"type": "error", "error": {"type", "message"}}, the code leading its message, since that
//	           shape has no code member
//	router     the router's codes (§6.4) map to each API's words: insufficient_quota a 429 insufficient_quota (Codex
//	           does not retry it) and Messages' 402 billing_error, but for its reason held, a 429 rate_limit_exceeded
//	           (Messages' rate_limit_error) with Retry-After, which each harness waits out and sends again (§6.6);
//	           context_length Responses' and Chat Completions'
//	           context_length_exceeded and Messages' "prompt is too long" (gatewayMessagesOverflow); tee_unverified a
//	           503 naming the model; disclosure_required a 403 naming the disclosure, its summary line and the fix
//	           (Messages' permission_error); model_refused and service_model 403s; capacity a 503 with Retry-After where
//	           the router gave a time; engine_failed a 502. Nothing here sends a call to another model, provider or
//	           label (R-GW-5)
//	own key    a person's own provider key that reached a limit answers as a quota does, and one its provider refused as
//	           a model that may not be used: never a 401, which a harness takes for its own login's (THIRD-PASS §56.10)
//	charged    a call that may have been paid though it failed (InferError.MaybeCharged) answers a 400 of the code
//	           Codex does not retry, before the stream as within it: a harness sends a 502, a 503 and any other 5xx
//	           again by itself, and only the person decides to pay twice (decision 1246)
//	in stream  once a stream has carried any of the model's output, a failure is its terminal event with a code
//	           Codex does not retry (insufficient_quota, context_length_exceeded, else invalid_prompt), so a harness
//	           never re-runs a call that ran, and was charged, on its own; before any output it keeps the router's code
//
// A message is the gateway's or the router's own words, never text a provider sent. Package-level functions are safe
// for concurrent use.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// The APIs' error types and codes the gateway writes: format values of OpenAI's and Anthropic's APIs, and the
// gateway's own codes beside the router's.
const (
	gatewayErrorTypeInvalidRequest    = "invalid_request_error"
	gatewayErrorTypeInsufficientQuota = "insufficient_quota"
	gatewayErrorTypeServer            = "server_error"
	gatewayErrorTypePermission        = "permission_error"
	gatewayErrorTypeBilling           = "billing_error"
	gatewayErrorTypeApi               = "api_error"
	gatewayErrorTypeOverloaded        = "overloaded_error"
	gatewayErrorTypeTooLarge          = "request_too_large"
	gatewayErrorTypeNotFound          = "not_found_error"

	// The codes of a failed stream Codex does not retry (codex-api's error.rs at 5f645d73): the quota's, the overflow's,
	// and invalid_prompt for every other failure once the call began, which ended a call that ran.
	GatewayErrorCodeInsufficientQuota = "insufficient_quota"
	GatewayErrorCodeContextLength     = "context_length_exceeded"
	gatewayErrorCodeNotRetried        = "invalid_prompt"
	// Open holds in the way of a call the balance covers: the one code Codex waits out by its message's "try again in".
	GatewayErrorCodeRateLimitExceeded = "rate_limit_exceeded"
	gatewayErrorTypeRateLimit         = "rate_limit_error"

	// The gateway's own refusals, beside the router's codes (InferErrorCode).
	GatewayErrorCodeUnsupportedParameter = "unsupported_parameter"
	GatewayErrorCodeInvalidJson          = "invalid_json"
	GatewayErrorCodeMissingParameter     = "missing_required_parameter"
	GatewayErrorCodeInvalidValue         = "invalid_value"
	GatewayErrorCodeInvalidImage         = "invalid_image"
	GatewayErrorCodeTooLarge             = "request_too_large"
	GatewayErrorCodeModelNotInGrant      = "model_not_in_grant"
	GatewayErrorCodeRecordUnavailable    = "record_unavailable"
	GatewayErrorCodeBindingUnavailable   = "binding_unavailable"
	GatewayErrorCodeRouterUnavailable    = "router_unavailable"
	GatewayErrorCodeDraining             = "gateway_restarting"
	GatewayErrorCodeIdempotencyKeyReused = "idempotency_key_reused"
	GatewayErrorCodeCanceled             = "canceled"

	gatewayContentTypeJson = "application/json"
)

// One refusal or failure a front answers: its status, its words in each API's shape, and when to come back.
type gatewayError struct {
	Status int
	// OpenAI's type and code (Responses, Chat Completions).
	Type string
	Code string
	// The request member it concerns, or empty.
	Param string
	// Anthropic's error type (Messages).
	MessagesType string
	// Messages' status where it is not Status: 402 for insufficient_quota (D-GW-4). Zero answers Status.
	MessagesStatus int
	Message        string
	// Retry-After, rounded up to whole seconds; zero sends none.
	RetryAfter time.Duration
}

// The error in the gateway's own words.
func (self *gatewayError) Error() string {
	return fmt.Sprintf("%s: %s", self.Code, self.Message)
}

// The error's HTTP status in api.
func (self *gatewayError) status(api SessionGatewayApi) int {
	if api == SessionGatewayApiMessages && self.MessagesStatus != 0 {
		return self.MessagesStatus
	}
	return self.Status
}

// A 400 for a request a front does not take, naming param where one is at fault.
func gatewayInvalidRequest(code string, param string, format string, a ...any) *gatewayError {
	return &gatewayError{
		Status:       http.StatusBadRequest,
		Type:         gatewayErrorTypeInvalidRequest,
		Code:         code,
		Param:        param,
		MessagesType: gatewayErrorTypeInvalidRequest,
		Message:      fmt.Sprintf(format, a...),
	}
}

// A 400 unsupported_parameter for a member that needs state the gateway does not keep (Q-CTXH-9, D-GW-2).
func gatewayUnsupportedParameter(param string, why string) *gatewayError {
	return gatewayInvalidRequest(GatewayErrorCodeUnsupportedParameter, param, "%s is not supported: %s", param, why)
}

// A 503 for a part of the gateway that cannot serve now: a harness retries it.
func gatewayUnavailable(code string, format string, a ...any) *gatewayError {
	return &gatewayError{
		Status:       http.StatusServiceUnavailable,
		Type:         gatewayErrorTypeServer,
		Code:         code,
		MessagesType: gatewayErrorTypeApi,
		Message:      fmt.Sprintf(format, a...),
	}
}

// A 413 for a body past GatewaySettings.RequestByteCount.
func gatewayTooLarge(byteCount int64) *gatewayError {
	return &gatewayError{
		Status:       http.StatusRequestEntityTooLarge,
		Type:         gatewayErrorTypeInvalidRequest,
		Code:         GatewayErrorCodeTooLarge,
		MessagesType: gatewayErrorTypeTooLarge,
		Message:      fmt.Sprintf("a request's body is at most %d bytes", byteCount),
	}
}

// What a body's read failed with: a 413 past the guard's bound, else a 400.
func gatewayReadError(err error, byteCount int64) *gatewayError {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return gatewayTooLarge(byteCount)
	}
	return gatewayInvalidRequest(GatewayErrorCodeInvalidJson, "", "the request's body did not read whole")
}

// The disclosure words a network gives: CTRUST's check, whose refusal names the summary line in the caller's locale.
// *Sidecar is one.
type gatewayDisclosureNetwork interface {
	ComputeDisclosureCheck() (*ComputeDisclosureCheck, error)
}

// The router's error in the gateway's words, as one that no harness sends again by itself where the call may have been
// paid (see the file header's charged row).
func gatewayErrorOfInfer(ctx context.Context, inferError *InferError, network any, now time.Time) *gatewayError {
	failure := gatewayErrorOfCode(ctx, inferError, network, now)
	if !inferError.MaybeCharged() || failure.Status < http.StatusInternalServerError {
		return failure
	}
	return gatewayInvalidRequest(gatewayErrorCodeNotRetried, "",
		"%s. The call may have been charged, so it is only made again when you send it again", failure.Message)
}

// The router's error in the gateway's words (see the file header's router row). network gives a disclosure's summary
// line where it can; nil names the id and the fix alone. now is the gateway's clock, which capacity's retry time is
// counted from.
func gatewayErrorOfCode(ctx context.Context, inferError *InferError, network any, now time.Time) *gatewayError {
	if inferError == nil {
		return gatewayUnavailable(GatewayErrorCodeRouterUnavailable, "the call failed")
	}
	message := inferError.Message
	if inferError.Model != "" {
		message = inferError.Model + ": " + message
	}
	switch inferError.Code {
	case InferErrorInsufficientQuota:
		if inferError.Reason == InferQuotaReasonHeld {
			return gatewayHeldError(message, inferError.RetryAtMs, now)
		}
		quota := &gatewayError{
			Status:         http.StatusTooManyRequests,
			Type:           gatewayErrorTypeInsufficientQuota,
			Code:           GatewayErrorCodeInsufficientQuota,
			MessagesType:   gatewayErrorTypeBilling,
			MessagesStatus: http.StatusPaymentRequired,
			Message:        message,
		}
		if inferError.Reason == InferQuotaReasonBalance {
			// Messages' word for an empty balance (D-GW-4)
			quota.Message = "Your compute balance ran out. Compute Pro adds 15 compute credits each month: open sidecar, or run `ur compute plan`."
		}
		return quota
	case InferErrorContextLength:
		return &gatewayError{
			Status:       http.StatusBadRequest,
			Type:         gatewayErrorTypeInvalidRequest,
			Code:         GatewayErrorCodeContextLength,
			Param:        "input",
			MessagesType: gatewayErrorTypeInvalidRequest,
			Message:      message,
		}
	case InferErrorTeeUnverified:
		return &gatewayError{
			Status:       http.StatusServiceUnavailable,
			Type:         gatewayErrorTypeServer,
			Code:         string(InferErrorTeeUnverified),
			MessagesType: gatewayErrorTypeApi,
			// the router names its cause, a failed check or the network's rules on the instance's place
			Message: message + "; the gateway sends the call to no other model, provider or label",
		}
	case InferErrorDisclosureRequired:
		return &gatewayError{
			Status:       http.StatusForbidden,
			Type:         gatewayErrorTypeInvalidRequest,
			Code:         string(InferErrorDisclosureRequired),
			MessagesType: gatewayErrorTypePermission,
			Message:      gatewayDisclosureMessage(ctx, inferError, network),
		}
	case InferErrorPlanLimit:
		return &gatewayError{Status: http.StatusTooManyRequests, Type: gatewayErrorTypeRateLimit, MessagesType: gatewayErrorTypeRateLimit,
			Code: string(InferErrorPlanLimit), Message: message, RetryAfter: time.UnixMilli(inferError.RetryAtMs).Sub(now)}
	case InferErrorKeyLimit:
		// a harness that waited for a month's end would hang, and a code it doesn't know it would send again
		return &gatewayError{
			Status:         http.StatusTooManyRequests,
			Type:           gatewayErrorTypeInsufficientQuota,
			Code:           GatewayErrorCodeInsufficientQuota,
			MessagesType:   gatewayErrorTypeBilling,
			MessagesStatus: http.StatusPaymentRequired,
			Message:        message,
		}
	case InferErrorRequestRefused:
		return &gatewayError{
			Status:       http.StatusBadRequest,
			Type:         gatewayErrorTypeInvalidRequest,
			Code:         string(InferErrorRequestRefused),
			MessagesType: gatewayErrorTypeInvalidRequest,
			Message:      message,
		}
	case InferErrorModelRefused, InferErrorServiceModel, InferErrorPlanNotAllowed, InferErrorKeyRefused, InferErrorKeyRegion, InferErrorModelUnavailable:
		return &gatewayError{
			Status:       http.StatusForbidden,
			Type:         gatewayErrorTypeInvalidRequest,
			Code:         string(inferError.Code),
			Param:        "model",
			MessagesType: gatewayErrorTypePermission,
			Message:      message,
		}
	case InferErrorCapacity, InferErrorPaused:
		capacity := &gatewayError{
			Status:       http.StatusServiceUnavailable,
			Type:         gatewayErrorTypeServer,
			Code:         string(inferError.Code),
			MessagesType: gatewayErrorTypeOverloaded,
			Message:      message,
		}
		if 0 < inferError.RetryAtMs {
			capacity.RetryAfter = time.Duration(inferError.RetryAtMs-now.UnixMilli()) * time.Millisecond
		}
		return capacity
	case InferErrorCanceled:
		return &gatewayError{
			Status:       http.StatusServiceUnavailable,
			Type:         gatewayErrorTypeServer,
			Code:         GatewayErrorCodeCanceled,
			MessagesType: gatewayErrorTypeApi,
			Message:      message,
		}
	}
	// engine_failed, and a code this build does not know
	return &gatewayError{
		Status:       http.StatusBadGateway,
		Type:         gatewayErrorTypeServer,
		Code:         string(InferErrorEngineFailed),
		MessagesType: gatewayErrorTypeApi,
		Message:      message,
	}
}

// A 429 for a call the balance covers while open holds stand in its way (§6.6, §9.7), which a harness sends again on
// its own: Claude Code by Retry-After, Codex by the wait its message names. The wait ends at the broker's time, a
// second, the header's least, where that is past or it gave none.
func gatewayHeldError(message string, retryAtMs int64, now time.Time) *gatewayError {
	seconds := int64(1)
	if wait := time.UnixMilli(retryAtMs).Sub(now); 0 < retryAtMs && time.Second < wait {
		seconds = int64((wait + time.Second - 1) / time.Second)
	}
	return &gatewayError{
		Status:       http.StatusTooManyRequests,
		Type:         gatewayErrorTypeRateLimit,
		Code:         GatewayErrorCodeRateLimitExceeded,
		MessagesType: gatewayErrorTypeRateLimit,
		Message:      fmt.Sprintf("%s. Please try again in %ds.", strings.TrimSuffix(message, "."), seconds),
		RetryAfter:   time.Duration(seconds) * time.Second,
	}
}

// disclosure_required's words (§8.4, D-GW-6): the model, the disclosure's id, its summary line where the network's
// check gives it, and the fix, `ur disclosures ack <id>` or the app's settings, --network on a tagged or cloud sidecar.
func gatewayDisclosureMessage(ctx context.Context, inferError *InferError, network any) string {
	if disclosures, ok := network.(gatewayDisclosureNetwork); ok && inferError.DisclosureId != "" {
		if check, err := disclosures.ComputeDisclosureCheck(); err == nil {
			var required *DisclosureRequiredError
			if errors.As(check.Require(ctx, inferError.DisclosureId, ""), &required) && required.Summary != "" {
				return fmt.Sprintf("%s needs the disclosure %s version %d acknowledged first (%s): %s", inferError.Model,
					required.Id, required.Version, required.Summary, required.Fix())
			}
		}
	}
	return inferError.Message
}

// Messages' overflow words, exact, since Claude Code compacts only on them (§8.5): n the prompt's tokens, max the
// model's window.
func gatewayMessagesOverflow(tokenCount int64, maxTokenCount int64) string {
	return fmt.Sprintf("prompt is too long: %d tokens > %d maximum", tokenCount, maxTokenCount)
}

// The code a stream's terminal event carries for a failure (see the file header's in stream row): once the model's
// output began, one Codex does not retry; before, the error's own.
func (self *gatewayError) streamCode(began bool) string {
	if !began {
		return self.Code
	}
	switch self.Code {
	case GatewayErrorCodeInsufficientQuota, GatewayErrorCodeContextLength:
		return self.Code
	}
	return gatewayErrorCodeNotRetried
}

// The error's body in api's shape.
func (self *gatewayError) body(api SessionGatewayApi) []byte {
	var value any
	if api == SessionGatewayApiMessages {
		message := self.Message
		if self.Code != GatewayErrorCodeContextLength && self.Code != "" {
			// the shape has no code member: the code leads, so a harness shows it
			message = self.Code + ": " + message
		}
		value = map[string]any{"type": "error", "error": map[string]string{"type": self.MessagesType, "message": message}}
	} else {
		var param any
		if self.Param != "" {
			param = self.Param
		}
		value = map[string]any{"error": map[string]any{"message": self.Message, "type": self.Type, "param": param, "code": self.Code}}
	}
	encoded, _ := gatewayMarshal(value)
	return encoded
}

// Writes the error as a whole answer: its status, Retry-After where it has one, and its body in api's shape.
func (self *gatewayError) write(writer http.ResponseWriter, api SessionGatewayApi) {
	header := writer.Header()
	header.Set("Content-Type", gatewayContentTypeJson)
	if 0 < self.RetryAfter {
		header.Set("Retry-After", strconv.FormatInt(int64((self.RetryAfter+time.Second-1)/time.Second), 10))
	}
	writer.WriteHeader(self.status(api))
	writer.Write(self.body(api))
}

// JSON as the APIs write it: no HTML escaping, no trailing newline.
func gatewayMarshal(value any) ([]byte, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return gatewayUnescapeHtml(encoded), nil
}

// encoding/json's <, > and & back to <, > and &, which the APIs send as they are. Only those three
// escapes are undone, and only outside a preceding backslash, so a literal backslash-u sequence a string held stays.
func gatewayUnescapeHtml(encoded []byte) []byte {
	out := make([]byte, 0, len(encoded))
	for i := 0; i < len(encoded); i++ {
		if encoded[i] == '\\' && i+1 < len(encoded) {
			if encoded[i+1] == 'u' && i+5 < len(encoded) {
				switch string(encoded[i+2 : i+6]) {
				case "003c":
					out = append(out, '<')
					i += 5
					continue
				case "003e":
					out = append(out, '>')
					i += 5
					continue
				case "0026":
					out = append(out, '&')
					i += 5
					continue
				}
			}
			// any other escape is copied whole, its second byte included
			out = append(out, encoded[i], encoded[i+1])
			i++
			continue
		}
		out = append(out, encoded[i])
	}
	return out
}
