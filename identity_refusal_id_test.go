package sidecar

import (
	"fmt"
	"strings"
	"testing"
)

// Each refusal's id is found by its error and by its text, whatever wraps it, and no refusal's text holds another's.
func TestAnAdmissionRefusalIsNamedByItsErrorAndItsText(t *testing.T) {
	for i, refusal := range sidecarAdmissionRefusalIds {
		wrapped := fmt.Errorf("%w: %w", ErrSidecarApprovalNotEligible, refusal.err)
		if id := SidecarAdmissionRefusalId(wrapped); id != refusal.id {
			t.Errorf("%v is %q", wrapped, id)
		}
		if id := SidecarAdmissionRefusalIdOfText("approvals.decide: " + wrapped.Error()); id != refusal.id {
			t.Errorf("the text of %v is %q", wrapped, id)
		}
		for j, other := range sidecarAdmissionRefusalIds {
			if i != j && strings.Contains(refusal.err.Error(), other.err.Error()) {
				t.Errorf("%q holds %q", refusal.err, other.err)
			}
		}
	}
	if id := SidecarAdmissionRefusalId(ErrSidecarApprovalNotEligible) + SidecarAdmissionRefusalIdOfText(ErrSidecarApprovalNotEligible.Error()); id != "" {
		t.Errorf("no refusal of an admission is %q", id)
	}
}
