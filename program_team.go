//go:build !ios_extension && !sidecar_http

// A Team's programs.share (DESIGN-COMPUTE §29.12; D-PROG-9; QD-1521; PROG-M13-14): who may see a member's shared
// program, set by the network's Owners and Admins in the compute block and read alike by every reader.
//
//	modes     anyone, the default: a share page's signed-in routes, the graph and the file, take the accounts audience,
//	          any URnetwork account; team: they take members, the network's members alone, whatever audience the share
//	          asked; off: kind 28 is refused on the device with programs_share_off, and every active share stops
//	default   a network whose block names no programs key, a network with no block and one whose compute_policy feature
//	          is off read anyone, so the key changes nothing where nobody sets it; a personal network reads the key
//	          like any other, its owner's devices being its writers, and every value it can set only narrows
//	readers   the device reads its parsed block (ComputePolicyView.ProgramsShare); a gate holding the signed rows alone,
//	          the sockets service (PROG-M13-17) and DNS (PROG-M13-18), reads AclComputeRows.programs_share through
//	          ProgramsShareOfRows; both go through ProgramsShareModeOf, which reads a value it does not name as off
//	when      off holds from the head that sets it, never earlier and never later: Authorize reads the view at the
//	          device's verified pin with the ACL installed at that pin, an unread policy refusing kind 28 rather than
//	          reading anyone (ErrComputePolicyUnread), and a share's server asks ProgramShareAudience at each request
//	rollout   field 8 joins compute_policy before that feature first ships (prog-m13-14-field8-rollout): a full reader
//	          built before it refuses the programs key and stops at that base, and a rows-only reader built before it
//	          keeps the field unread and has no share path to widen; any compute rows field added after the feature's
//	          first release takes a feature of its own (§16.6)
//
// The share itself, its review and effect (PROG-M13-15), the page's server and its listener's withdrawal (PROG-M13-16),
// the sockets service's refusal (PROG-M13-17) and DNS's wildcard (PROG-M13-18) are their tasks', each reading here.
//
// Device legs only, as ComputePolicyView is: the forwarding role and the page Worker share no program, and Authorize
// refuses kind 28 on their legs (sidecarGatePolicyKinds). Pure functions and reads of the device's view: safe for
// concurrent use.

package sidecar

import (
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
)

// The code a refusal under off carries (§29.12): an identifier, as the share sheet and `ur program share` show it.
const ProgramsShareOffCode = "programs_share_off"

var (
	// The network's programs.share is off: kind 28 is refused and no share is served (§29.12).
	ErrProgramsShareOff = errors.New(ProgramsShareOffCode + ": the network's policy turns program sharing off")
	// A share names an audience that is neither ProgramShareAudienceAnyone nor ProgramShareAudienceTeam.
	ErrProgramShareAudienceUnknown = errors.New("programs: a share's audience is neither anyone nor team")
)

// mode as every reader reads it: unspecified and anyone read anyone, team and off as they are, and any other value,
// one a later release names, off, so a reader never shares wider than a policy it cannot read.
func ProgramsShareModeOf(mode protocol.ProgramsShareMode) protocol.ProgramsShareMode {
	switch mode {
	case protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_UNSPECIFIED, protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE:
		return protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE
	case protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_TEAM:
		return protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_TEAM
	}
	return protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_OFF
}

// programs.share as a gate holding the signed rows reads it from a verified state's compute rows: nil rows, a network
// with no block or with compute_policy off, read anyone. The caller reads rows at the same pin it serves under; a state
// it could not read is its own refusal, never nil rows here.
func ProgramsShareOfRows(rows *protocol.AclComputeRows) protocol.ProgramsShareMode {
	return ProgramsShareModeOf(rows.GetProgramsShare())
}

// What a policy that takes programs.share from before to after does to the programs already shared, for the person who
// saves it: "" where it changes nothing. A share keeps the audience its person approved, so one for any URnetwork account
// that team or off held back is open to any account again once the setting is anyone.
func ProgramsShareChange(before protocol.ProgramsShareMode, after protocol.ProgramsShareMode) string {
	before, after = ProgramsShareModeOf(before), ProgramsShareModeOf(after)
	if before == after {
		return ""
	}
	wasOff := before == protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_OFF
	switch after {
	case protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE:
		if wasOff {
			return "links to shared programs work again: those shared with any URnetwork account for every signed-in account, the others for this network's members"
		}
		return "links shared with any URnetwork account work again for every signed-in account"
	case protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_TEAM:
		if wasOff {
			return "links to shared programs work again, for this network's members alone"
		}
		return "only this network's members can open the agents and the file of a shared program, those shared with any URnetwork account too"
	}
	return "nobody can share a program, and no link to a shared program works"
}

// The audience a share's signed-in routes take under mode (§29.12, DESIGN §13.7): under anyone, accounts for a share
// that asked anyone and members for one that asked the team; under team, members whatever the share asked; under off,
// ErrProgramsShareOff, since no share is served. shareAudience is the share's own, ProgramShareAudienceAnyone or
// ProgramShareAudienceTeam; any other is refused.
func ProgramShareAudience(mode protocol.ProgramsShareMode, shareAudience uint32) (protocol.AclAudience, error) {
	if shareAudience != ProgramShareAudienceAnyone && shareAudience != ProgramShareAudienceTeam {
		return protocol.AclAudience_ACL_AUDIENCE_UNSPECIFIED, ErrProgramShareAudienceUnknown
	}
	switch ProgramsShareModeOf(mode) {
	case protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE:
		if shareAudience == ProgramShareAudienceAnyone {
			return protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, nil
		}
		return protocol.AclAudience_ACL_AUDIENCE_MEMBERS, nil
	case protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_TEAM:
		return protocol.AclAudience_ACL_AUDIENCE_MEMBERS, nil
	}
	return protocol.AclAudience_ACL_AUDIENCE_UNSPECIFIED, ErrProgramsShareOff
}

// programs.share at this device's verified, installed pin: ErrComputePolicyUnread until the device has compiled its
// head, never anyone in its place.
func (self *Sidecar) ProgramsShare() (protocol.ProgramsShareMode, error) {
	view, err := self.ComputePolicy()
	if err != nil {
		return protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_UNSPECIFIED, err
	}
	return view.ProgramsShare(), nil
}

// The audience a share of this member's, which asked shareAudience, is served under now: ProgramShareAudience at this
// device's pin, ErrComputePolicyUnread while the device has read no head and ErrProgramsShareOff under off, so the
// share's server answers each request, and stops, at the head that sets off (PROG-M13-16's).
func (self *Sidecar) ProgramShareAudience(shareAudience uint32) (protocol.AclAudience, error) {
	mode, err := self.ProgramsShare()
	if err != nil {
		return protocol.AclAudience_ACL_AUDIENCE_UNSPECIFIED, err
	}
	return ProgramShareAudience(mode, shareAudience)
}

// Kind 28's policy before any gate sees it (sidecarGatePolicies): refused under off and while the policy is unread.
func (self *Sidecar) programShareActionAllowed() error {
	mode, err := self.ProgramsShare()
	switch {
	case err != nil:
		return fmt.Errorf("kind %d: %w", SidecarActionProgramShare, err)
	case mode == protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_OFF:
		return fmt.Errorf("kind %d: %w", SidecarActionProgramShare, ErrProgramsShareOff)
	}
	return nil
}

// Kind 28 reads the network's programs.share on this device before its gate (§29.12).
func init() {
	registerSidecarGatePolicy(SidecarActionProgramShare, (*Sidecar).programShareActionAllowed)
}
