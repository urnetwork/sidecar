//go:build !ios_extension

// The stable names of what keeps an invited person or a device out (identity_first_device.go,
// identity_member_invite.go), for the surfaces that carry them: a daemon's reply, `ur` and the sdk's snapshots. An app
// shows its own words for each and what to do about it.

package sidecar

import (
	"errors"
	"strings"
)

// SidecarAdmissionRefusalId's values.
const (
	// No verified proof of an invite: the device's person was invited from another device, or nobody invited them.
	SidecarRefusalProof = "proof"
	// Nothing of the member's is left that could confirm the device: remove the person and invite them again.
	SidecarRefusalNoDevice = "no_device"
	// The state does not say yet whether one of the member's devices still confirms.
	SidecarRefusalNotKnown = "not_known"
	// The device came by an invite and is not its member's first.
	SidecarRefusalLater = "later"
	// This device holds no such invite.
	SidecarRefusalInviteUnknown = "invite_unknown"
	SidecarRefusalInviteEnded   = "invite_ended"
	SidecarRefusalInviteUsed    = "invite_used"
	// The person was removed since.
	SidecarRefusalRemoved = "removed"
	// The person holds an admin role before their first device.
	SidecarRefusalAdminRole = "admin_role"
	// What was shown is not what would be signed now.
	SidecarRefusalChanged = "changed"
)

var sidecarAdmissionRefusalIds = []struct {
	err error
	id  string
}{
	{err: ErrSidecarFirstDeviceProof, id: SidecarRefusalProof},
	{err: ErrMemberInviteJoinRefused, id: SidecarRefusalProof},
	{err: ErrSidecarMemberNoConsent, id: SidecarRefusalNoDevice},
	{err: ErrSidecarMemberConsentUnknown, id: SidecarRefusalNotKnown},
	{err: ErrSidecarInvitedLater, id: SidecarRefusalLater},
	{err: ErrSidecarMemberInviteUnknown, id: SidecarRefusalInviteUnknown},
	{err: ErrSidecarMemberInviteEnded, id: SidecarRefusalInviteEnded},
	{err: ErrSidecarMemberInviteUsed, id: SidecarRefusalInviteUsed},
	{err: ErrSidecarMemberRemoved, id: SidecarRefusalRemoved},
	{err: ErrSidecarMemberInviteRole, id: SidecarRefusalAdminRole},
	{err: ErrSidecarApprovalChanged, id: SidecarRefusalChanged},
}

// The id of what err says of an invited person or a device; "" for an error that says none of it.
func SidecarAdmissionRefusalId(err error) string {
	for _, refusal := range sidecarAdmissionRefusalIds {
		if errors.Is(err, refusal.err) {
			return refusal.id
		}
	}
	return ""
}

// SidecarAdmissionRefusalId of a daemon's error, which carries the core's as text alone.
func SidecarAdmissionRefusalIdOfText(message string) string {
	for _, refusal := range sidecarAdmissionRefusalIds {
		if strings.Contains(message, refusal.err.Error()) {
			return refusal.id
		}
	}
	return ""
}
