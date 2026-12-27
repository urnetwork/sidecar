//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"net/http"
)

// Records a member page admission's outcome in the support log; nothing for the caller's own cancellation.
func (self *Sidecar) logMemberPageAdmission(err error, canceled bool) {
	supportLog := SupportLogOrNone(self.settings.SupportLog)
	var apiErr *SidecarApiError
	switch {
	case err == nil:
		supportLog.Event(SupportLogCodeConfigMemberPageAdmissionConfirmed)
	case errors.Is(err, ErrSidecarActPending):
		supportLog.Event(SupportLogCodeConfigMemberPageAdmissionPostPending)
	case canceled && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)):
		return
	case errors.Is(err, ErrBrowserAdmissionConfirmation), errors.Is(err, ErrSidecarSignsOutChanged), errors.Is(err, ErrSidecarApprovalAuthority),
		errors.Is(err, ErrSidecarApprovalUnknown), errors.Is(err, ErrSidecarApprovalNotEligible),
		errors.Is(err, ErrSidecarActNoAuthority), errors.Is(err, ErrSidecarActRefused),
		errors.Is(err, ErrSidecarActPresence), errors.Is(err, ErrSidecarApiArgs),
		errors.As(err, &apiErr) && apiErr != nil && (apiErr.Status == http.StatusUnauthorized ||
			apiErr.Status == http.StatusForbidden || apiErr.Status == http.StatusNotFound):
		supportLog.Event(SupportLogCodeConfigMemberPageAdmissionRefused)
	default:
		supportLog.Event(SupportLogCodeConfigMemberPageAdmissionFailed)
	}
}

// Records a page decision's outcome in the support log; nothing for the caller's own cancellation.
func (self *Sidecar) logPageApprovalDecision(err error, canceled bool) {
	supportLog := SupportLogOrNone(self.settings.SupportLog)
	switch {
	case err == nil:
		supportLog.Event(SupportLogCodeAppPageApprovalDecided)
	case errors.Is(err, ErrSidecarActPending):
		supportLog.Event(SupportLogCodeAppPageApprovalPostPending)
	case canceled && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)):
		return
	case errors.Is(err, ErrSidecarApprovalUnknown), errors.Is(err, ErrSidecarApprovalDecision),
		errors.Is(err, ErrSidecarApprovalNotEligible), errors.Is(err, ErrSidecarApprovalAuthority),
		errors.Is(err, ErrSidecarActNoAuthority), errors.Is(err, ErrSidecarActRefused), errors.Is(err, ErrSidecarActPresence),
		errors.Is(err, ErrBrowserAdmissionConfirmation), errors.Is(err, ErrSidecarSignsOutChanged), errors.Is(err, ErrApprovalSelected),
		errors.Is(err, ErrApprovalOwnRequest), errors.Is(err, ErrApprovalUnshown), errors.Is(err, ErrApprovalNotShown), errors.Is(err, ErrApprovalRetired),
		errors.Is(err, ErrApprovalDetailSealed), errors.Is(err, ErrApprovalListenName), errors.Is(err, ErrRecordApprovalUnknown):
		supportLog.Event(SupportLogCodeAppPageApprovalRefused)
	default:
		supportLog.Event(SupportLogCodeAppPageApprovalFailed)
	}
}
