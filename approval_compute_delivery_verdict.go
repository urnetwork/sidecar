//go:build !ios_extension

// The closed reviewer response is also read on an approver's device.
package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode/utf8"
)

// Bounds used by the reviewer and by a device reading the verdict.
type DeliveryReviewSettings struct {
	// The largest closed verdict read from a delivery reviewer, in bytes.
	ReviewVerdictByteCount int
	// The most bytes of the files a run changed that a review reads, and the largest file one side of its diff
	// holds. A run that changed more is not reviewed in part.
	ReviewFileByteCount int64
	// The changed files one read of an enclave's checkout names on its command line.
	ReviewReadFileCount int
	// The number of yes-or-no criteria the reviewer can return (§49.7).
	ReviewCriteriaCount int
	// The number of evidenced reasons a verdict can return (§49.7).
	ReviewReasonCount int
	// The maximum length of one criterion, in Unicode code points.
	ReviewCriterionRuneCount int
	// The maximum length of a finding, in Unicode code points.
	ReviewFindingRuneCount int
	// How long an unattended failed delivery may await the person's decision.
	DeliveryReviewTimeout time.Duration
}

// The shared limits of DESIGN-COMPUTE §49.7 and §49.8.
func DefaultDeliveryReviewSettings() *DeliveryReviewSettings {
	return &DeliveryReviewSettings{
		ReviewVerdictByteCount:   128 * 1024,
		ReviewFileByteCount:      8 * 1024 * 1024,
		ReviewReadFileCount:      1000,
		ReviewCriteriaCount:      12,
		ReviewReasonCount:        10,
		ReviewCriterionRuneCount: 200,
		ReviewFindingRuneCount:   500,
		DeliveryReviewTimeout:    7 * 24 * time.Hour,
	}
}

// Refusals returned without the provider's text, which may contain private data.
var (
	ErrHarnessReviewInvalid     = errors.New("the reviewer did not return a valid verdict")
	ErrHarnessReviewUnavailable = errors.New("the delivery reviewer is unavailable")
	ErrHarnessReviewBlocked     = errors.New("the result did not pass independent review")
)

// The person's choice, also used by a program's signed setup. The absence of
// a choice inherits the default. An explicit off choice overrides that default.
type HarnessReviewer struct {
	Model string `json:"model"`
	On    bool   `json:"on"`
}

// What a person reads on T70 and T71. A reason is untrusted model output and
// must never be interpreted as an action, a target or an instruction.
type HarnessReviewReason struct {
	Criterion string `json:"criterion"`
	Finding   string `json:"finding"`
	Evidence  string `json:"evidence"`
}

// The entire closed §49.7 shape. Empty arrays are encoded as arrays.
type HarnessReviewVerdict struct {
	Pass     bool                  `json:"pass"`
	Severity string                `json:"severity"`
	Reasons  []HarnessReviewReason `json:"reasons"`
	Criteria []string              `json:"criteria"`
}

// A completed check on a particular model and the actual charge in nano-USD,
// including any malformed call the check had to repeat.
type HarnessReview struct {
	Verdict HarnessReviewVerdict `json:"verdict"`
	Model   string               `json:"model"`
	Cost    uint64               `json:"cost"`
}

// Round-trip through the exact wire type. Reject duplicate keys, extra fields
// at every level, case aliases, missing pass, null, and trailing JSON.
func ParseHarnessReviewVerdict(raw []byte, settings *DeliveryReviewSettings) (*HarnessReviewVerdict, error) {
	if settings == nil || len(raw) == 0 || len(raw) > settings.ReviewVerdictByteCount {
		return nil, ErrHarnessReviewInvalid
	}
	canonical, err := CanonicalJson(raw)
	if err != nil {
		return nil, ErrHarnessReviewInvalid
	}
	verdict := &HarnessReviewVerdict{}
	if json.Unmarshal(canonical, verdict) != nil || len(verdict.Criteria) == 0 ||
		len(verdict.Criteria) > settings.ReviewCriteriaCount || verdict.Reasons == nil ||
		len(verdict.Reasons) > settings.ReviewReasonCount {
		return nil, ErrHarnessReviewInvalid
	}
	encoded, err := json.Marshal(verdict)
	if err != nil {
		return nil, ErrHarnessReviewInvalid
	}
	normalized, err := CanonicalJson(encoded)
	if err != nil || !bytes.Equal(normalized, canonical) {
		return nil, ErrHarnessReviewInvalid
	}
	switch verdict.Severity {
	case "none", "minor":
		if !verdict.Pass {
			return nil, ErrHarnessReviewInvalid
		}
	case "major", "blocker":
		if verdict.Pass || len(verdict.Reasons) == 0 {
			return nil, ErrHarnessReviewInvalid
		}
	default:
		return nil, ErrHarnessReviewInvalid
	}
	criterionValid := func(s string) bool {
		return strings.TrimSpace(s) != "" && utf8.RuneCountInString(s) <= settings.ReviewCriterionRuneCount
	}
	for _, criterion := range verdict.Criteria {
		if !criterionValid(criterion) {
			return nil, ErrHarnessReviewInvalid
		}
	}
	for _, reason := range verdict.Reasons {
		if !criterionValid(reason.Criterion) || strings.TrimSpace(reason.Finding) == "" ||
			utf8.RuneCountInString(reason.Finding) > settings.ReviewFindingRuneCount ||
			strings.TrimSpace(reason.Evidence) == "" {
			return nil, ErrHarnessReviewInvalid
		}
	}
	return verdict, nil
}
