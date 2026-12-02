//go:build !ios_extension && !sidecar_http

// Connected services' refusals (DESIGN-COMPUTE §25.11): each a code from §25.11's table, which a tool turns into the
// constant text the model is told (CONN-M13-08), and a message for logs and the person's screens that echoes no token,
// path, query, host the agent wrote or response body. The egress (oauth_egress.go) answers unreachable, timeout,
// address_refused and host_refused; the definitions (oauth_rules.go, oauth_path.go) refused, use_tool and
// invalid_path; the later tasks the rest, on the same type.

package sidecar

import (
	"errors"
	"fmt"
)

// §25.11's codes: identifiers.
type ServiceErrorCode string

const (
	ServiceCodeNoConnection       ServiceErrorCode = "no_connection"
	ServiceCodeFeatureMissing     ServiceErrorCode = "feature_missing"
	ServiceCodeConnectionRejected ServiceErrorCode = "connection_rejected"
	ServiceCodeServiceSuspended   ServiceErrorCode = "service_suspended"
	ServiceCodeConnectOnDevice    ServiceErrorCode = "connect_on_device"
	ServiceCodeAccountMismatch    ServiceErrorCode = "account_mismatch"
	ServiceCodeScopeRefused       ServiceErrorCode = "scope_refused"
	ServiceCodeHostRefused        ServiceErrorCode = "host_refused"
	ServiceCodeRefused            ServiceErrorCode = "refused"
	ServiceCodeUseTool            ServiceErrorCode = "use_tool"
	ServiceCodeApprovalPending    ServiceErrorCode = "approval_pending"
	ServiceCodeDeclined           ServiceErrorCode = "declined"
	ServiceCodeDisclosureRequired ServiceErrorCode = "disclosure_required"
	ServiceCodeServiceModel       ServiceErrorCode = "service_model"
	ServiceCodeRedirected         ServiceErrorCode = "redirected"
	ServiceCodeSecretInRequest    ServiceErrorCode = "secret_in_request"
	ServiceCodeInvalidPath        ServiceErrorCode = "invalid_path"
	ServiceCodeUnsupportedContent ServiceErrorCode = "unsupported_content"
	ServiceCodeTooLarge           ServiceErrorCode = "too_large"
	ServiceCodeRateLimited        ServiceErrorCode = "rate_limited"
	ServiceCodeTimeout            ServiceErrorCode = "timeout"
	ServiceCodeUnreachable        ServiceErrorCode = "unreachable"
	ServiceCodeAddressRefused     ServiceErrorCode = "address_refused"
)

// A connected service's call, or a step of one, that did not run: its code and what may be said of it.
type ServiceError struct {
	Code ServiceErrorCode
	// For logs and the person's screens: never a token, a path, a query, an agent's host or a body.
	Message string
	// The typed tools to use instead, for use_tool.
	Tools []string
	// The refusal beneath, where one is.
	cause error
}

// See error.
func (self *ServiceError) Error() string {
	text := "connected service: " + string(self.Code)
	if self.Message != "" {
		text += ": " + self.Message
	}
	return text
}

// A *ServiceError target matches one of its code.
func (self *ServiceError) Is(target error) bool {
	other, ok := target.(*ServiceError)
	return ok && other.Code == self.Code
}

// The refusal beneath, where one is.
func (self *ServiceError) Unwrap() error {
	return self.cause
}

// A refusal of code saying message, wrapping cause where one is.
func serviceRefusal(code ServiceErrorCode, cause error, format string, args ...any) *ServiceError {
	return &ServiceError{Code: code, Message: fmt.Sprintf(format, args...), cause: cause}
}

// The code of err where it is or wraps a *ServiceToolError, what a model is told, or a *ServiceError, else empty.
func ServiceErrorCodeOf(err error) ServiceErrorCode {
	var told *ServiceToolError
	if errors.As(err, &told) {
		return told.Code
	}
	var refusal *ServiceError
	if errors.As(err, &refusal) {
		return refusal.Code
	}
	return ""
}
