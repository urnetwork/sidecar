//go:build !ios_extension && !sidecar_http

// Send's answer as the apps and ur read it (AN-38, AN-40): the result under its JSON names, or the refusal. A refusal
// carries its code and its English line, refusal and detail, which apps that read them keep, and the same again as
// fields, refused, so that no surface reads English: when the next message may go, what the scan found and where, the
// file, the disclosure to read, and, for a refusal by one of State's gates, that gate's reason, State's own code. With
// the release's switch off the message is refused release_off, State's reason, where the call answered
// ErrSupportUnavailable before; the detail keeps that error's words. A message that a held lock kept out of the outbox is
// refused support_busy, so an app says that it wasn't sent and why. The daemon's support.send and support.report and
// the sdk's Support().Send answer this one shape (cli/cmd_support_conversation.go, sdk/sidecar_support_conversation.go).
// A refusal names no matched bytes and no text of the message (support_form.go). Safe for concurrent use.

package sidecar

import (
	"errors"
	"time"
)

// The refusal of a message while the release's switch is off (§28.21): State's release_off, as a refusal's code.
const SupportRefusalReleaseOff SupportRefusal = "release_off"

// The refusal of a message for ErrSupportBusy, whose words are its detail: the same message may go a moment later.
const SupportRefusalBusy SupportRefusal = "support_busy"

// A refusal's fields (AN-40). Each optional field is present only where the refusal sets it.
type SupportRefusalView struct {
	Code SupportRefusal `json:"code"`
	// rate_limited: how long until the next message may go, in milliseconds, rounded up.
	RetryAfterMillis *int64 `json:"retry_after_ms,omitempty"`
	// secret_in_message and secret_warned: the pattern's class and the byte where the match starts, in the text or in
	// file_index's file.
	SecretClass  string `json:"secret_class,omitempty"`
	SecretOffset *int64 `json:"secret_offset,omitempty"`
	// The file a secret or file_refused names, from 0; absent for the text and for a refusal of the files together.
	FileIndex *int64 `json:"file_index,omitempty"`
	// disclosure_required: the disclosure the person reads and acknowledges.
	DisclosureId string `json:"disclosure_id,omitempty"`
	// A refusal by one of State's gates: that gate's reason, release_off, paused, or for the person's message
	// support_off. An agent's support_off may be its own restriction or the person's key, which State does not read.
	Reason SupportStateReason `json:"reason,omitempty"`
}

// Send's answer: the result, or the refusal three ways.
type SupportSendAnswer struct {
	Result *SupportSendResult `json:"result,omitempty"`
	// The refusal's code, and its line in English, as apps read them before refused.
	Refusal string `json:"refusal,omitempty"`
	Detail  string `json:"detail,omitempty"`
	// The refusal's fields.
	Refused *SupportRefusalView `json:"refused,omitempty"`
}

// The answer to a Send or a Report of surface's: the result; its refusal; support_busy in place of ErrSupportBusy; or with
// the release's switch off, release_off in place of ErrSupportUnavailable. Any other error is the call's own, answered as
// it is.
func (self *SupportClient) SendAnswer(surface SupportSurface, result *SupportSendResult, err error) (*SupportSendAnswer, error) {
	var refusal *SupportRefusalError
	detail := ""
	switch {
	case err == nil:
		return &SupportSendAnswer{Result: result}, nil
	case errors.As(err, &refusal):
		detail = refusal.Error()
	case errors.Is(err, ErrSupportBusy):
		refusal = supportRefused(SupportRefusalBusy)
		detail = ErrSupportBusy.Error()
	case errors.Is(err, ErrSupportUnavailable) && !self.settings.ServiceEnabled:
		refusal = supportRefused(SupportRefusalReleaseOff)
		detail = ErrSupportUnavailable.Error()
	default:
		return nil, err
	}
	view := supportRefusalViewOf(refusal)
	switch {
	case refusal.Refusal == SupportRefusalReleaseOff:
		view.Reason = SupportStateReleaseOff
	case refusal.Refusal == SupportRefusalPaused:
		view.Reason = SupportStatePaused
	case refusal.Refusal == SupportRefusalSupportOff && surface == SupportSurfacePerson:
		// the person's support_off is the network's egress alone, as State reads it (SupportNetworkSettings.sendRefusal)
		view.Reason = SupportStateOff
	}
	return &SupportSendAnswer{Refusal: string(refusal.Refusal), Detail: detail, Refused: view}, nil
}

// refusal's fields, each where the refusal sets it.
func supportRefusalViewOf(refusal *SupportRefusalError) *SupportRefusalView {
	view := &SupportRefusalView{Code: refusal.Refusal, DisclosureId: refusal.DisclosureId}
	switch refusal.Refusal {
	case SupportRefusalRateLimited:
		retryAfterMillis := int64((max(refusal.RetryAfter, 0) + time.Millisecond - 1) / time.Millisecond)
		view.RetryAfterMillis = &retryAfterMillis
	case SupportRefusalSecretInMessage, SupportRefusalSecretWarned:
		view.SecretClass = refusal.SecretClass
		secretOffset := int64(refusal.SecretOffset)
		view.SecretOffset = &secretOffset
	}
	switch refusal.Refusal {
	case SupportRefusalSecretInMessage, SupportRefusalSecretWarned, SupportRefusalFileRefused:
		if 0 <= refusal.FileIndex {
			fileIndex := int64(refusal.FileIndex)
			view.FileIndex = &fileIndex
		}
	}
	return view
}
