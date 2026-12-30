//go:build sidecar_testhooks && !sidecar_http && !ios_extension

package sidecar

// outcome as the gate answers the use of effectKey with, which a gate of a test's own has no other way to say.
func OutcomeOfUseForTest(outcome *SidecarOutcome, effectKey []byte) *SidecarOutcome {
	answered := *outcome
	answered.effectKey = effectKey
	return &answered
}
