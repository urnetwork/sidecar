//go:build js && !ios_extension && !sidecar_http

package sidecar

// The js leg reads no member's approvals key (safety_modes.go is not built there), so every taint-driven approval
// there goes to the person, not_acknowledged.
func (self *SafetyComponent) newModes() SafetyModeSource {
	return nil
}
