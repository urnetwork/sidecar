//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"net/http"
)

func init() {
	dnsRecordWriteSupport = logDnsRecordWrite
}

// Logs the outcome of the logical DNS write once, after any token retry and reply validation.
func logDnsRecordWrite(log SupportLogWriter, err error) {
	if err == nil {
		log.Event(SupportLogCodeDnsRecordsConfirmed)
		return
	}
	var apiError *DnsApiError
	if errors.As(err, &apiError) && apiError != nil && apiError.Status/100 == 4 {
		reason := SupportLogDnsWriteReasonRequest
		switch apiError.Status {
		case http.StatusUnauthorized, http.StatusForbidden:
			reason = SupportLogDnsWriteReasonAuthorization
		case http.StatusConflict, http.StatusPreconditionFailed:
			reason = SupportLogDnsWriteReasonConflict
		case http.StatusPaymentRequired, http.StatusTooManyRequests:
			reason = SupportLogDnsWriteReasonQuota
		}
		log.Event(SupportLogCodeDnsRecordsRefused, SupportLogFieldDnsWriteReason(reason))
		return
	}
	reason := SupportLogDnsWriteReasonUnavailable
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		reason = SupportLogDnsWriteReasonCanceled
	case errors.Is(err, ErrDnsClientReply):
		reason = SupportLogDnsWriteReasonInvalidReply
	}
	log.Event(SupportLogCodeDnsRecordsUnconfirmed, SupportLogFieldDnsWriteReason(reason))
}
