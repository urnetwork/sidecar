//go:build !ios_extension && !sidecar_http

// The calendar's refusals (DESIGN-COMPUTE §23.11's Errors; IC-18, I-7, I-13; MAILCAL-M13-03): each a code from §23.11's
// table with the constant text the model is told, which echoes no address, user name, token or response body (DESIGN
// §16.6's secrets row). A CalendarError's text is that code and that text alone, whatever caused it: the cause is kept
// for errors.Is and errors.As and never printed, since a transport's own error may carry a URL whose path or query is an
// ICS link's secret. A rate_limited refusal also says when to retry, the provider's Retry-After or the device's own
// window, in whole seconds.
//
// The transport (calendar_http.go) answers address_refused, unreachable, timeout, rate_limited and too_large, the
// egress's refusals mapped by calendarErrorOf; the clients (calendar_caldav.go, calendar_ics.go) the provider's answers,
// a 401 link_rejected, a 403 naming DAV:need-privileges read_only_link, a 404 not_found, a 410 deleted, a 412 conflict;
// the tools (MAILCAL-M13-05) and the calendar component (MAILCAL-M13-07) the rest, on the same type. A google or
// microsoft link's connection (calendar_oauth_link.go) adds §25's connect_on_device and account_mismatch, as its own
// tools answer them where it is not yet usable on this device (§25.13's On each device row).

package sidecar

import (
	"context"
	"errors"
	"strconv"
	"time"
)

// §23.11's codes: identifiers.
type CalendarErrorCode string

const (
	CalendarCodeNoLink             CalendarErrorCode = "no_link"
	CalendarCodeReadOnlyLink       CalendarErrorCode = "read_only_link"
	CalendarCodeLinkRejected       CalendarErrorCode = "link_rejected"
	CalendarCodeNotOrganizer       CalendarErrorCode = "not_organizer"
	CalendarCodeScopeRequired      CalendarErrorCode = "scope_required"
	CalendarCodeInvalidSource      CalendarErrorCode = "invalid_source"
	CalendarCodeApprovalPending    CalendarErrorCode = "approval_pending"
	CalendarCodeDeclined           CalendarErrorCode = "declined"
	CalendarCodeNotFound           CalendarErrorCode = "not_found"
	CalendarCodeConflict           CalendarErrorCode = "conflict"
	CalendarCodeDeleted            CalendarErrorCode = "deleted"
	CalendarCodeDestinationChanged CalendarErrorCode = "destination_changed"
	CalendarCodeUncertain          CalendarErrorCode = "uncertain"
	CalendarCodeReconcileRequired  CalendarErrorCode = "reconcile_required"
	CalendarCodeAddressRefused     CalendarErrorCode = "address_refused"
	CalendarCodePrivateName        CalendarErrorCode = "private_name"
	CalendarCodeUnreachable        CalendarErrorCode = "unreachable"
	CalendarCodeTimeout            CalendarErrorCode = "timeout"
	CalendarCodeRateLimited        CalendarErrorCode = "rate_limited"
	CalendarCodeTooLarge           CalendarErrorCode = "too_large"
	CalendarCodeInvalidEvent       CalendarErrorCode = "invalid_event"
	// A link the person has, whose secret is not sealed to this device: a device admitted minutes ago waits for another of
	// the member's to seal it one, and ur.io's page never holds the secret of a link that no connection carries (QD-2038).
	CalendarCodeLinkNotHere CalendarErrorCode = "link_not_here"
	// A google or microsoft link's connection answers as its own tools do on a device where it is not yet usable
	// (§25.13's On each device row, §25.7): §25's codes, beside §23.11's.
	CalendarCodeConnectOnDevice CalendarErrorCode = "connect_on_device"
	CalendarCodeAccountMismatch CalendarErrorCode = "account_mismatch"
)

// What the model is told for each code (§23.11's last column): constant texts, built into the release.
var calendarErrorTexts = map[CalendarErrorCode]string{
	CalendarCodeNoLink:             "no calendar is linked: ask the person to add one in the app's calendar settings or with ur calendar link set; the events are offered to them as proposals",
	CalendarCodeReadOnlyLink:       "the linked calendar only reads: ask the person to add a link that writes in the app's calendar settings or with ur calendar link set; the events are offered to them as proposals",
	CalendarCodeLinkRejected:       "the calendar's provider refused the link: the person must set the link again",
	CalendarCodeNotOrganizer:       "only the event's organizer can change it",
	CalendarCodeScopeRequired:      "the event recurs: name the occurrence, or series: true where the person means the whole series",
	CalendarCodeInvalidSource:      "the source is no message this run read: cite a message you read, or none",
	CalendarCodeApprovalPending:    "the write waits for the person's approval",
	CalendarCodeDeclined:           "the person declined this event: do not ask again for it",
	CalendarCodeNotFound:           "no such event: list the calendar again",
	CalendarCodeConflict:           "the event changed since it was read, so nothing was written: list the calendar again",
	CalendarCodeDeleted:            "the event was already removed: list the calendar again",
	CalendarCodeDestinationChanged: "the calendar link changed since the approval, so nothing was written: call again, which asks again",
	CalendarCodeUncertain:          "the provider cannot tell whether the write applied: the person must check the event's card first",
	CalendarCodeReconcileRequired:  "an earlier write to this event is uncertain: the person must check the event's card first",
	CalendarCodeAddressRefused:     "the calendar's address is one URnetwork's network does not reach",
	CalendarCodePrivateName:        "the calendar's address is a private name of the person's own network, which this device has no way to now",
	CalendarCodeUnreachable:        "the calendar's provider did not answer",
	CalendarCodeTimeout:            "the calendar's provider did not answer in time",
	CalendarCodeRateLimited:        "too many calendar calls: wait and try again",
	CalendarCodeTooLarge:           "the calendar's answer was past what a call reads: narrow the window",
	CalendarCodeInvalidEvent:       "the provider refused the event, or a field is past what the approval card shows whole: shorten it",
	CalendarCodeLinkNotHere:        "the calendar is linked, but this device cannot open its link, so there is no link to add: a device that was only just added gets it from another of the person's devices within minutes of being online, and a browser reads a calendar only through a connection, never one linked with an app password or a secret address",
	// §25's text for both (25.7): the person makes the connection usable here, which no agent can do
	CalendarCodeConnectOnDevice: "the calendar's connection is not usable on this device yet: the person must make it usable here once (Use on this device in the app, or ur connect <label> --here)",
	CalendarCodeAccountMismatch: "the calendar's connection signed in on this device as another account: the person must make it usable here once with its own account (Use on this device in the app, or ur connect <label> --here)",
}

// A calendar call, or a step of one, that did not run: its code, and for rate_limited when to retry.
type CalendarError struct {
	Code CalendarErrorCode
	// For rate_limited: how long the provider or the device asks a caller to wait; zero for no time named.
	RetryAfter time.Duration
	// The refusal beneath, never printed.
	cause error
}

// The code and its constant text, and for rate_limited when to retry: never the cause.
func (self *CalendarError) Error() string {
	text := "calendar: " + string(self.Code)
	if model, ok := calendarErrorTexts[self.Code]; ok {
		text += ": " + model
	}
	if self.Code == CalendarCodeRateLimited && 0 < self.RetryAfter {
		text += " (retry in " + strconv.FormatInt(int64((self.RetryAfter+time.Second-1)/time.Second), 10) + " s)"
	}
	return text
}

// A *CalendarError target matches one of its code.
func (self *CalendarError) Is(target error) bool {
	other, ok := target.(*CalendarError)
	return ok && other.Code == self.Code
}

// The refusal beneath, where one is.
func (self *CalendarError) Unwrap() error {
	return self.cause
}

// A refusal of code, wrapping cause where one is.
func calendarRefusal(code CalendarErrorCode, cause error) *CalendarError {
	return &CalendarError{Code: code, cause: cause}
}

// What the model is told for code; empty for a code this build does not know.
func CalendarErrorText(code CalendarErrorCode) string {
	return calendarErrorTexts[code]
}

// The code of err where it is or wraps a *CalendarError, or a *ServiceError the egress answered; empty otherwise.
func CalendarErrorCodeOf(err error) CalendarErrorCode {
	var refusal *CalendarError
	if errors.As(err, &refusal) {
		return refusal.Code
	}
	if code := calendarServiceCode(ServiceErrorCodeOf(err)); code != "" {
		return code
	}
	return ""
}

// The calendar's code for one of the egress's (§25.11's codes the egress answers, oauth_egress.go), or of a connection
// not usable on this device (oauth_client.go, for a google or microsoft link); empty for one it does not answer.
func calendarServiceCode(code ServiceErrorCode) CalendarErrorCode {
	switch code {
	case ServiceCodeAddressRefused, ServiceCodeHostRefused:
		return CalendarCodeAddressRefused
	case ServiceCodeUnreachable, ServiceCodeRefused:
		return CalendarCodeUnreachable
	case ServiceCodeTimeout:
		return CalendarCodeTimeout
	case ServiceCodeTooLarge:
		return CalendarCodeTooLarge
	case ServiceCodeRateLimited:
		return CalendarCodeRateLimited
	case ServiceCodeConnectOnDevice:
		return CalendarCodeConnectOnDevice
	case ServiceCodeAccountMismatch:
		return CalendarCodeAccountMismatch
	}
	return ""
}

// err as another call that waited for the same read is told it: a device limit's refusal with a time of its own to try
// again.
func calendarErrorAgain(err error) error {
	limitErr, limited := deviceLimitErrorOf(err)
	if !limited || limitErr.Err != nil {
		return err
	}
	return calendarErrorOf(limitErr.again())
}

// err as a *CalendarError: itself where it is one, a limit of the device's rate_limited, the egress's refusal mapped, a
// context's end a timeout, and anything else unreachable, its cause kept and never printed.
func calendarErrorOf(err error) *CalendarError {
	if err == nil {
		return nil
	}
	var refusal *CalendarError
	if errors.As(err, &refusal) {
		return refusal
	}
	if deviceLimitRefuses(err) {
		limitErr, _ := deviceLimitErrorOf(err)
		return &CalendarError{Code: CalendarCodeRateLimited, RetryAfter: limitErr.RetryAfter, cause: err}
	}
	if code := calendarServiceCode(ServiceErrorCodeOf(err)); code != "" {
		return calendarRefusal(code, err)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return calendarRefusal(CalendarCodeTimeout, err)
	}
	return calendarRefusal(CalendarCodeUnreachable, err)
}
