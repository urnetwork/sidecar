//go:build sidecar_testhooks

// Seams for the tests outside this package. An approver of an earlier release, for the end-to-end tests: the production
// parse, given the CanonicalAction versions that release knows (record_hash.go's parseStoredApprovalRequest). And what a
// fixture's gate answers from its record: a use's outcome with the use's key, as the gate's own (record_gate.go).

package sidecar

import (
	"slices"
)

// ParseStoredApprovalRequest as a build that knows the versions known answers for parses it.
func ParseStoredApprovalRequestForTest(stored []byte, known func(version uint32) bool) (*StoredApprovalRequest, error) {
	return parseStoredApprovalRequest(stored, known)
}

// The recorded outcome of the use of effectKey, done with effectRef or in another state, as the gate answers a retry of
// the same action: its component may ask by the key whether what the use made still stands.
func RecordedOutcomeForTest(state ApprovalOutcomeState, effectRef []byte, effectKey []byte) *SidecarOutcome {
	return &SidecarOutcome{State: state, EffectRef: slices.Clone(effectRef), effectKey: slices.Clone(effectKey)}
}
