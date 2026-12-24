//go:build !ios_extension && !sidecar_http

// What a model is told where a connected service's tool refuses (DESIGN-COMPUTE §25.11's Errors; D-CONN-5, I-7, I-13;
// CONN-M13-08): each a code of §25.11's table with its constant text, which echoes no token, path, query or body and
// adds only what the table lets it: the reason, itself a constant of this package's refusals; the features a connection
// lacks and the typed tools to use, names of the definition's; a redirect's host alone; the connection's label; an
// approval's id; and when to retry, in whole seconds. The cause is kept for errors.Is and errors.As and never printed,
// since a transport's own error may carry a URL.

package sidecar

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"
)

// Where an approval is read (§25.11): an identifier, before its id.
const serviceApprovalUriPrefix = "ur://approval/"

// What the model is told for each code (§25.11's last column): constant texts, built into the release.
var serviceErrorTexts = map[ServiceErrorCode]string{
	ServiceCodeNoConnection:       "there is no such connection: see connections_list, ask for one with connection_request, or ask the person to connect the service in the app or with ur connect",
	ServiceCodeFeatureMissing:     "the connection does not hold a feature this call needs: ask for it with connection_request, or ask the person to add it in the app or with ur connect",
	ServiceCodeConnectionRejected: "the service ended the connection's grant: the person must reconnect it in the app or with ur connect",
	ServiceCodeServiceSuspended:   "the service has stopped URnetwork's app for everyone: reconnecting will not help until the app says so",
	ServiceCodeConnectOnDevice:    "the person must make the connection usable on this device once, with Use on this device in the app or ur connect <label> --here",
	ServiceCodeAccountMismatch:    "the sign-in on this device named another account: the person must make the connection usable on this device once, with Use on this device in the app or ur connect <label> --here",
	ServiceCodeScopeRefused:       "the service refused the call for a scope the connection lacks: ask for the feature with connection_request",
	ServiceCodeHostRefused:        "the host is not one of the connection's API hosts",
	ServiceCodeRefused:            "the call is refused",
	ServiceCodeUseTool:            "a typed tool owns this path: use it instead",
	ServiceCodeApprovalPending:    "the call waits for the person's approval: wait for it, and call again once it is decided",
	ServiceCodeDeclined:           "the person declined this call: do not ask again",
	ServiceCodeDisclosureRequired: "the service's disclosure is not acknowledged at its current version: the person must open the service once in the app or with ur connect",
	ServiceCodeServiceModel:       "this service's data may not reach this run's model: use a local model, or a remote one the service's rule admits",
	ServiceCodeRedirected:         "the API answered a redirect, which is not followed",
	ServiceCodeSecretInRequest:    "this run has read untrusted content, and the call holds what looks like a secret, so nothing was sent",
	ServiceCodeInvalidPath:        "the path is not canonical, so nothing was sent",
	ServiceCodeUnsupportedContent: "the response is neither JSON nor text",
	ServiceCodeTooLarge:           "past what a call carries",
	ServiceCodeRateLimited:        "too many calls: wait and try again",
	ServiceCodeTimeout:            "the service did not answer in time",
	ServiceCodeUnreachable:        "the service did not answer",
	ServiceCodeAddressRefused:     "the service's address is one URnetwork's network does not reach",
}

// A connected service's refusal as a model reads it: see the file header.
type ServiceToolError struct {
	// The service definition's own display name on an unavailable call.
	serviceName string
	Code        ServiceErrorCode
	// A constant of this package's refusals; empty for none.
	Reason string
	// For feature_missing and scope_refused: the features that would allow the call.
	Features []string
	// For use_tool: the typed tools to use instead.
	Tools []string
	// For redirected: the target's host.
	Host string
	// The connection's label, for what the person runs; empty for none.
	Label string
	// For approval_pending: the request that waits; nil for none.
	ApprovalId *Id
	// For rate_limited: how long to wait; zero for no time named.
	RetryAfter time.Duration
	// The request may have reached the service before the refusal, so a write may have applied.
	Sent bool
	// The refusal beneath, never printed.
	cause error
}

// The code, its constant text, and what the table lets it add: never the cause.
func (self *ServiceToolError) Error() string {
	var text strings.Builder
	text.WriteString("service: ")
	text.WriteString(string(self.Code))
	if self.serviceName != "" {
		text.WriteString(" (" + self.serviceName + ")")
	}
	if model, ok := serviceErrorTexts[self.Code]; ok {
		if self.Label != "" {
			model = strings.ReplaceAll(model, "<label>", self.Label)
		}
		text.WriteString(": ")
		text.WriteString(model)
	}
	if self.Reason != "" {
		text.WriteString(" (")
		text.WriteString(self.Reason)
		text.WriteString(")")
	}
	if 0 < len(self.Features) {
		text.WriteString("; features: ")
		text.WriteString(strings.Join(self.Features, ", "))
	}
	if 0 < len(self.Tools) {
		text.WriteString("; tools: ")
		text.WriteString(strings.Join(self.Tools, ", "))
	}
	if self.Host != "" {
		text.WriteString("; the target's host: ")
		text.WriteString(self.Host)
	}
	if self.ApprovalId != nil {
		text.WriteString("; ")
		text.WriteString(serviceApprovalUriPrefix)
		text.WriteString(self.ApprovalId.String())
	}
	if self.Code == ServiceCodeRateLimited && 0 < self.RetryAfter {
		text.WriteString("; retry in ")
		text.WriteString(strconv.FormatInt(int64((self.RetryAfter+time.Second-1)/time.Second), 10))
		text.WriteString(" s")
	}
	if self.Sent {
		text.WriteString("; the request may have reached the service and applied, and it is not sent again: the person must check there")
	}
	return text.String()
}

// Name the missing service without copying its transport error, request
// path or credentials into a result. Other refusals keep their own text.
func serviceUnavailableError(err error, label string, name string) error {
	if err == nil || name == "" {
		return err
	}
	refusal := serviceToolErrorOf(err, label)
	if refusal.Code != ServiceCodeTimeout && refusal.Code != ServiceCodeUnreachable {
		return err
	}
	told := *refusal
	told.serviceName = name
	return &told
}

// A *ServiceToolError or *ServiceError target matches one of its code.
func (self *ServiceToolError) Is(target error) bool {
	if other, ok := target.(*ServiceToolError); ok {
		return other.Code == self.Code
	}
	if other, ok := target.(*ServiceError); ok {
		return other.Code == self.Code
	}
	return false
}

// The refusal beneath, where one is.
func (self *ServiceToolError) Unwrap() error {
	return self.cause
}

// A refusal of code for reason, a constant; empty for none.
func serviceToolRefusal(code ServiceErrorCode, reason string) *ServiceToolError {
	return &ServiceToolError{Code: code, Reason: reason, cause: &ServiceError{Code: code, Message: reason}}
}

// What the model is told for code; empty for a code this build does not know.
func ServiceErrorText(code ServiceErrorCode) string {
	return serviceErrorTexts[code]
}

// The codes whose refusals' messages are the reason §25.11 tells the model, each a constant of this package's.
func serviceCodeGivesReason(code ServiceErrorCode) bool {
	switch code {
	case ServiceCodeHostRefused, ServiceCodeRefused, ServiceCodeInvalidPath, ServiceCodeUnsupportedContent, ServiceCodeTooLarge:
		return true
	}
	return false
}

// err as a model reads it, for the connection labeled label, "" for none: itself where it is a *ServiceToolError; a
// refusal's code with its constant reason; a connection this device may not use no_connection, one it holds no entry of
// connect_on_device; a disclosure's disclosure_required; a deadline timeout; anything else unreachable. The cause is
// kept and never printed.
func serviceToolErrorOf(err error, label string) *ServiceToolError {
	if err == nil {
		return nil
	}
	var refusal *ServiceToolError
	if errors.As(err, &refusal) {
		return refusal
	}
	var service *ServiceError
	switch {
	case deviceLimitRefuses(err):
		limitErr, _ := deviceLimitErrorOf(err)
		return &ServiceToolError{Code: ServiceCodeRateLimited, Reason: limitErr.Error(), RetryAfter: limitErr.RetryAfter, Label: label, cause: err}
	case errors.As(err, &service):
		told := &ServiceToolError{Code: service.Code, Tools: service.Tools, Label: label, cause: err}
		if serviceCodeGivesReason(service.Code) {
			told.Reason = service.Message
		}
		return told
	case errors.Is(err, ErrConnectionNotFound), errors.Is(err, ErrConnectionRefused):
		return &ServiceToolError{Code: ServiceCodeNoConnection, Label: label, cause: err}
	case errors.Is(err, ErrDeviceSealNoEntry):
		// the platform's token stands and none of it is sealed to this device yet, which answers as Use on this device
		// does (§25.6)
		return &ServiceToolError{Code: ServiceCodeConnectOnDevice, Label: label, cause: err}
	case errors.Is(err, ErrConnectionService):
		return &ServiceToolError{Code: ServiceCodeRefused, Reason: "the connection's service is no longer one this device may use", Label: label, cause: err}
	case errors.Is(err, ErrDisclosureRequired):
		return &ServiceToolError{Code: ServiceCodeDisclosureRequired, Label: label, cause: err}
	case errors.Is(err, context.DeadlineExceeded):
		return &ServiceToolError{Code: ServiceCodeTimeout, Label: label, cause: err}
	}
	return &ServiceToolError{Code: ServiceCodeUnreachable, Label: label, cause: err}
}
