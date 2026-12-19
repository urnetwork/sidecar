// Keep each policy's totals and one temporary scheduling bit for eligible
// failures. Report addresses and free text never enter decoded fields.
// The existing nesting and aggregate expansion limits apply before parsing.
package smtpedgeservice

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// RFC 8460 §4.3's policy types.
var smtpTlsRptPolicyTypes = map[string]bool{"sts": true, "tlsa": true, "no-policy-found": true}

// Decode only a reason and a positive session count, one entry at a time.
// An absent or malformed detail cannot turn a summary into a trigger.
type smtpTlsFailureSignal bool

// Ignore unknown fields, including the sending and receiving addresses.
// A report with unusable details can still supply its ordinary counters.
func (self *smtpTlsFailureSignal) UnmarshalJSON(data []byte) error {
	*self = false
	decoder := json.NewDecoder(bytes.NewReader(data))
	if start, err := decoder.Token(); err != nil || start != json.Delim('[') {
		return nil
	}
	for decoder.More() {
		var detail struct {
			Result string `json:"result-type"`
			Failed uint64 `json:"failed-session-count"`
		}
		if err := decoder.Decode(&detail); err != nil {
			// A type mismatch consumes this detail. A later one may be valid.
			if _, mismatch := err.(*json.UnmarshalTypeError); mismatch {
				continue
			}
			return nil
		}
		if detail.Failed == 0 {
			continue
		}
		switch detail.Result {
		case "tlsa-invalid", "dnssec-invalid", "sts-policy-fetch-error", "sts-webpki-invalid", "validation-failure":
			*self = true
			return nil
		}
	}
	return nil
}

// The fields of a TLS-RPT report this parser keeps; the rest are skipped by the decoder.
type smtpTlsRptReport struct {
	ReportId  string `json:"report-id"`
	DateRange struct {
		Start string `json:"start-datetime"`
		End   string `json:"end-datetime"`
	} `json:"date-range"`
	Policies []struct {
		Policy struct {
			PolicyType   string `json:"policy-type"`
			PolicyDomain string `json:"policy-domain"`
		} `json:"policy"`
		Summary struct {
			SuccessCount uint64 `json:"total-successful-session-count"`
			FailureCount uint64 `json:"total-failure-session-count"`
		} `json:"summary"`
		Check smtpTlsFailureSignal `json:"failure-details"`
	} `json:"policies"`
}

// The deepest nesting of objects and arrays in data, read outside strings.
func smtpJsonDepth(data []byte) int {
	depth := 0
	deepest := 0
	inString := false
	escaped := false
	for _, c := range data {
		switch {
		case escaped:
			escaped = false
		case inString && c == '\\':
			escaped = true
		case c == '"':
			inString = !inString
		case inString:
		case c == '{' || c == '[':
			depth += 1
			deepest = max(deepest, depth)
		case c == '}' || c == ']':
			depth -= 1
		}
	}
	return deepest
}

// The policies of a TLS-RPT report, refusing what §14.8's bounds refuse.
func parseSmtpTlsRptJson(data []byte, settings *SmtpEdgeSettings) (*SmtpAggregateRows, error) {
	if settings.ReportNestingDepth < smtpJsonDepth(data) {
		return nil, fmt.Errorf("%w: JSON nesting past the bound", ErrSmtpReportRefused)
	}
	var report smtpTlsRptReport
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("%w: JSON that does not parse as TLS-RPT", ErrSmtpReportRefused)
	}
	reportId := strings.TrimSpace(report.ReportId)
	if reportId == "" || settings.ReportAggregateValueMaxByteCount < len(reportId) {
		return nil, fmt.Errorf("%w: a report with no usable report-id", ErrSmtpReportRefused)
	}
	rows := &SmtpAggregateRows{Kind: SmtpAggregateKindTlsRpt, ReportId: reportId}
	if begin, err := time.Parse(time.RFC3339, report.DateRange.Start); err == nil {
		rows.Begin = begin.UTC()
	}
	if end, err := time.Parse(time.RFC3339, report.DateRange.End); err == nil {
		rows.End = end.UTC()
	}
	for _, policy := range report.Policies {
		policyType := strings.ToLower(strings.TrimSpace(policy.Policy.PolicyType))
		domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(policy.Policy.PolicyDomain)), ".")
		if !smtpTlsRptPolicyTypes[policyType] || !settings.ldhName(domain) {
			rows.DroppedRowCount += 1
			continue
		}
		rows.Rows = append(rows.Rows, &SmtpAggregateRow{
			Domain:       domain,
			PolicyType:   policyType,
			SuccessCount: policy.Summary.SuccessCount,
			FailureCount: policy.Summary.FailureCount,
			checkMailDns: policy.Summary.FailureCount > 0 && bool(policy.Check),
		})
	}
	return rows, nil
}
