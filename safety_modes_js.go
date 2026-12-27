//go:build js && !ios_extension && !sidecar_http

package sidecar

// A browser reads the member's approvals setting and can set it to ask. It turns nothing automatic on: that is an app's
// or ur's, whatever the page asks for. The member's config store refuses it any other write that would, an
// acknowledgment of approvals:auto too (safetyApprovalTurnedOn).
const safetyApprovalTurnsAutoOn = false

// Only a daemon decides for an enclave.
func (self safetyApprovalScope) enclaveModePlace(store *MemberHarnessConfig, actor *approvalEnclaveActor) *memberHarnessConfigPlace {
	return nil
}

// No check decides in a browser, so every taint-driven approval there goes to the person, not_acknowledged.
func (self *SafetyComponent) newModes() SafetyModeSource {
	return nil
}

// See newModes.
func (self *SafetyComponent) newMarks() SafetyMarkSource {
	return nil
}
