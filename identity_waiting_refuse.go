//go:build !ios_extension

// Refusing a device that waits to be let in (DESIGN-UI.md's D-UI-69): a person who doesn't know it takes it off the
// network's list. This device checks first that it belongs to no device the verified log names, and api checks the same
// before it ends the device's client. Nothing is signed and nobody is banned: the same person can sign in on the device
// again and ask once more. A device that the log names is taken out by a signed removal alone.

package sidecar

import (
	"context"
	"errors"
	"slices"
)

// Why a waiting device was not refused (SidecarRefuseError.Code), as api's codes and the daemon's replies have it.
const (
	// The log names the device, or one that would lose its client with it: it was let in, or taken out, already.
	SidecarRefuseSettled = "settled"
	// It waits no more: refused elsewhere, or it is none of the network's.
	SidecarRefuseGone = "gone"
	// It is not this person's to refuse: an Owner, Admin or IT admin does.
	SidecarRefuseForbidden = "forbidden"
)

// A waiting device that was not refused. Nothing changed.
type SidecarRefuseError struct {
	// a SidecarRefuse* value
	Code string
}

// What became of the waiting device, or who may refuse it, by the code.
func (self *SidecarRefuseError) Error() string {
	switch self.Code {
	case SidecarRefuseSettled:
		return "the device was let in or taken out already"
	case SidecarRefuseGone:
		return "the device waits no more"
	}
	return "the device is another admin's to refuse"
}

// Takes a waiting device off the network's list (the file header), as a person confirmed on this device. Whose devices
// their person may refuse is api's to say: their own, those they invited, and an Owner, Admin or IT admin any. A
// *SidecarRefuseError where it was not refused; else Devices' errors and api's.
func (self *Sidecar) RefuseWaitingDevice(ctx context.Context, sidecarId Id, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed || SidecarProgramCalls(ctx) {
		return ErrSidecarActMode
	}
	identity, err := self.devicesReady()
	if err != nil {
		return err
	}
	if sidecarId == (Id{}) || sidecarId == identity.SidecarId {
		return ErrSidecarApprovalUnknown
	}
	authority := self.authority()
	if authority == nil {
		return ErrSidecarActNoAuthority
	}
	// one that only reads decides nothing for its person, and neither does one that waits itself
	if _, ok := self.approvalCapableAdmission(authority); !ok {
		return ErrSidecarApprovalAuthority
	}
	if admission := authority.Admission(sidecarId); admission != nil && admission.Row != nil {
		return &SidecarRefuseError{Code: SidecarRefuseSettled}
	}
	// this person let it in here, and the statement may still be on its way
	record, err := self.readAlarmRecord()
	if err != nil {
		return err
	}
	if slices.ContainsFunc(record.Items, func(item *sidecarApprovalRecord) bool {
		return item.admits(sidecarId) && item.Decided && item.Decision == SidecarDecisionApprove
	}) {
		return &SidecarRefuseError{Code: SidecarRefuseSettled}
	}
	if err := self.sidecarApi.RefuseWaiting(ctx, sidecarId); err != nil {
		var refusal *SidecarApiError
		if errors.As(err, &refusal) && slices.Contains([]string{SidecarRefuseSettled, SidecarRefuseGone, SidecarRefuseForbidden}, refusal.Code) {
			err = &SidecarRefuseError{Code: refusal.Code}
			if refusal.Code == SidecarRefuseGone {
				self.dropRefused(sidecarId)
			}
		}
		return err
	}
	self.dropRefused(sidecarId)
	return nil
}

// Whether the item lets sidecarId in by this person's own word, and is no proposal that other admins signed.
func (self *sidecarApprovalRecord) admits(sidecarId Id) bool {
	return self.Kind == SidecarApprovalAdmission && self.SidecarId != nil && *self.SidecarId == sidecarId && self.ProposalId == ""
}

// Closes what is open here of a device that waits no more. It is dropped and not marked as decided, so the same device
// can ask again. A store that fails here leaves an item that leads nowhere, which is no reason to say that the device
// still waits.
func (self *Sidecar) dropRefused(sidecarId Id) {
	_ = self.editAlarmRecord(func(record *sidecarAlarmRecord) bool {
		count := len(record.Items)
		record.Items = slices.DeleteFunc(record.Items, func(item *sidecarApprovalRecord) bool {
			return item.admits(sidecarId) && !item.Decided
		})
		return len(record.Items) != count
	})
}
