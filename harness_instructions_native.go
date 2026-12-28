//go:build !ios_extension && !sidecar_http && !js

// What only an app or ur has of the standing instructions' access: the daemon beside the replica, and a read through
// whichever of the two owns the member's vault here.

package sidecar

import "context"

// An app and ur have the person confirm a save themselves, before it reaches the core.
const harnessSavesInBrowser = false

// Takes the owner this Sidecar reads its member vault through now, as the approvals settings do
// (safetyApprovalSettingsHere; DESIGN-COMPUTE §33.7's every run, in both modes): its native replica where it runs one
// (an app's), else the daemon's standing follower and its attached EVS component. A daemon opens no replica.
func (self *Sidecar) harnessInstructionsOwner() (*harnessInstructionsOwner, error) {
	if self.MemberReplica() != nil {
		scope, err := self.safetyApprovalScope()
		if err != nil {
			return nil, err
		}
		return &harnessInstructionsOwner{scope: scope, check: self.checkSafetyApprovalScope}, nil
	}
	scope, err := self.daemonSafetyApprovalScope()
	if err != nil {
		return nil, err
	}
	return &harnessInstructionsOwner{scope: scope, observe: self.observeDaemonApprovalEvs, check: self.checkDaemonSafetyApprovalScope}, nil
}

// Pins a native read to the device's verified owner and committed enrollment.
func (self *Sidecar) harnessInstructionsReadBinding(ctx context.Context) (*harnessInstructionsReadBinding, error) {
	owner, err := self.harnessInstructionsOwner()
	if err != nil {
		return nil, err
	}
	scope := owner.scope
	readCtx, cancel := self.harnessInstructionsOwnerContext(ctx, owner)
	return &harnessInstructionsReadBinding{
		ctx: readCtx, cancel: cancel, sidecarId: scope.identity.SidecarId, state: scope.state, evs: scope.evs,
		check: func(checkRights func() error) error {
			return self.withHarnessInstructionsBinding(readCtx, owner, checkRights)
		},
	}, nil
}
