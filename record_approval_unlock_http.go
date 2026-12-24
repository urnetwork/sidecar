//go:build sidecar_http && !ios_extension

package sidecar

// This leg installs no gate and signs no unlock, so its Sidecar has no states to judge one with.
func (self *Sidecar) approvalUnlockStates() (ApprovalStates, error) {
	return nil, ErrApprovalNoState
}
