//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

// Installs the DNS write diagnostics on every leg that builds the support log, so the page Worker's leg has none.
func init() {
	dnsRecordWriteSupport = logDnsRecordWrite
}

// Logs the outcome of the logical DNS write once, after any token retry and reply validation.
func logDnsRecordWrite(log SupportLogWriter, status int, answer []byte, err error) {
	if err == nil {
		if status == http.StatusOK && dnsRecordReplyHasVersion(answer) {
			log.Event(SupportLogCodeDnsRecordsConfirmed)
		} else {
			log.Event(SupportLogCodeDnsRecordsUnconfirmed, SupportLogFieldDnsWriteReason(SupportLogDnsWriteReasonInvalidReply))
		}
		return
	}
	var apiError *DnsApiError
	if status/100 == 4 && errors.As(err, &apiError) && apiError != nil {
		reason := SupportLogDnsWriteReasonRequest
		switch status {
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

// The caller already decoded the response. A diagnostic additionally needs one exact, non-null version key.
func dnsRecordReplyHasVersion(answer []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(answer))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return false
	}
	var version *uint64
	var ignored json.RawMessage
	for decoder.More() {
		member, err := decoder.Token()
		name, objectKey := member.(string)
		if err != nil || !objectKey {
			return false
		}
		if !strings.EqualFold(name, "version") {
			if err := decoder.Decode(&ignored); err != nil {
				return false
			}
			continue
		}
		if name != "version" || version != nil {
			return false
		}
		if err := decoder.Decode(&version); err != nil || version == nil {
			return false
		}
	}
	return version != nil
}
