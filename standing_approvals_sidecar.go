//go:build !ios_extension && !sidecar_http

// The list of what a person approved that lasts, over this Sidecar's own record, components and grants
// (standing_approvals_list.go). A component that this device doesn't run or can't open leaves its kinds unread, and the
// reading names them.

package sidecar

import (
	"context"
	"errors"
)

// This Sidecar's list. An error where it has no identity or no record yet.
func (self *Sidecar) StandingApprovals() (*StandingApprovals, error) {
	identity := self.Identity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	approver, err := self.ApprovalApprover()
	if err != nil {
		return nil, err
	}
	approvals := &StandingApprovals{
		settings: DefaultStandingApprovalsSettings(),
		clock:    self.settings.ClockOrReal(),
		facts: func(ctx context.Context) ([]*standingApprovalFact, error) {
			record, err := self.Record()
			if err != nil {
				return nil, err
			}
			// nil while the policy can't be read: a template that was answered is unread then
			states := SpendState(nil)
			if current, err := self.approvalUnlockStates(); err == nil {
				states = current
			}
			return record.Approvals().standingFacts(ctx, states)
		},
		cancel: func(ctx context.Context, approvalId Id) error {
			return self.cancelStandingApproval(ctx, approver, approvalId)
		},
		standing: func() (Id, error) {
			_, _, own, err := approver.standing()
			if err != nil {
				return Id{}, err
			}
			return own.MemberId, nil
		},
		names: self.deviceNames,
	}
	add := func(source *standingApprovalSource) { approvals.sources = append(approvals.sources, source) }
	if shares, err := self.ProgramShares(); err != nil {
		add(standingApprovalUnread([]StandingApprovalKind{StandingApprovalProgramShare}, err))
	} else {
		add(standingShares(shares))
	}
	if schedules, err := self.ProgramSchedules(); err != nil {
		add(standingApprovalUnread([]StandingApprovalKind{StandingApprovalProgramSchedule}, err))
	} else {
		add(standingSchedules(schedules))
	}
	if setup, err := self.GitHostSetup(); err != nil {
		add(standingApprovalUnread([]StandingApprovalKind{StandingApprovalRepository}, err))
	} else {
		add(standingRepositories(setup))
	}
	if assistants, err := self.Assistants(); err != nil {
		add(standingApprovalUnread([]StandingApprovalKind{StandingApprovalAssistant}, err))
	} else {
		add(assistants.standing(identity.SidecarId, self.clock))
	}
	add(&standingApprovalSource{kinds: []StandingApprovalKind{StandingApprovalTemplate, StandingApprovalMailSession}, read: approvals.templates})
	// nil on a device that finishes nothing itself, which may still end what another one does
	harness, _ := self.Harness()
	add(standingFinishes(identity.SidecarId, harness))
	engine := func() (*AclEngine, error) {
		if follower := self.ConfigFollower(); follower != nil {
			if engine, _ := follower.StandingPolicy(); engine != nil {
				return engine, nil
			}
		}
		return nil, ErrStandingApprovalUnread
	}
	add(approvals.grants(identity.SidecarId, engine, func(ctx context.Context, grantId []byte, check SidecarPresenceCheck) error {
		engine, err := engine()
		if err != nil {
			return err
		}
		// another network's way in ends with its share, on both sides (bridge_share_end.go)
		if shares, err := self.NetworkShares(); err == nil {
			if shareId, given := shares.shareOfGrant(ctx, grantId); given {
				_, err := shares.EndShare(ctx, &BridgeFileOrigin{Act: SidecarActConfirmed, Check: check}, shareId)
				return err
			}
		}
		return NewAclGrantFiler(self, engine).Revoke(ctx, grantId, SidecarActConfirmed, check)
	}))
	self.addStandingStarts(approvals, identity.SidecarId, approver)
	return approvals, nil
}

// Files the cancel of an approval beside its request, and has this device's own ledger take it at once where the request
// was this device's: from then on no use of it is spent here, before the next poll of the log too.
func (self *Sidecar) cancelStandingApproval(ctx context.Context, approver *ApprovalApprover, approvalId Id) error {
	if err := approver.Cancel(ctx, approvalId, SidecarActConfirmed); err != nil {
		return err
	}
	gate, err := self.ApprovalGate()
	if err != nil {
		// nothing is spent here
		return nil
	}
	if err := gate.inbox.pollCancel(ctx, approvalId, self.settings.ClockOrReal().Now()); err != nil && !errors.Is(err, ErrApprovalUnknown) {
		self.log.Warningf("[approval]the cancel of approval %s waits for the next poll: %s", approvalId, err)
	}
	return nil
}

// Tells the person's other devices, by its cancel, that what approvalId allowed ended on this one. It ended whether or not
// the cancel can be filed.
func (self *Sidecar) tellStandingEnd(ctx context.Context, approvalId Id) {
	approver, err := self.ApprovalApprover()
	if err == nil {
		err = self.cancelStandingApproval(ctx, approver, approvalId)
	}
	if err != nil {
		self.log.Warningf("[approval]what approval %s allowed ended here, and its cancel is not filed: %s", approvalId, err)
	}
}
