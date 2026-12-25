// What a person may manage in a network, as bits: their built-in role's rights (§7.5) together with those that the
// network's own roles give them by a RoleRights in the log (auth.proto's RoleRightsRow). It lives here so that the
// keyless device role judges by the same table as every other reader.
//
// Nothing else gives a right: no policy, group, tag, directory, invite or scope, and none is access to anything.

package bridge

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
)

// Rights as RoleRights and its row carry them. A bit outside MemberRightsKnown is refused wherever it is read.
type MemberRights uint32

const (
	// see the network's devices, use and audit list; every other right needs it beside it
	MemberRightRead MemberRights = 1
	// change the access policy and what is saved with it, and sign the network's config
	MemberRightPolicy MemberRights = 2
	// let people's devices in, and remove devices
	MemberRightDevices MemberRights = 4
	// invite a person as a member, and remove one who manages nothing
	MemberRightPeople MemberRights = 8
	// make, list and end the network's auth keys, API keys and OAuth clients
	MemberRightKeys MemberRights = 16
	// see and change the plan, seats and payment
	MemberRightBilling MemberRights = 32

	MemberRightsKnown = MemberRightRead | MemberRightPolicy | MemberRightDevices | MemberRightPeople | MemberRightKeys | MemberRightBilling
	// the rights whose holder's removal, suspension and role take an admin's signatures
	MemberRightsManaging = MemberRightPolicy | MemberRightDevices | MemberRightPeople
)

var (
	ErrMemberRightUnknown = errors.New("not a right")
	// A right without read, or rights with nobody to hold them.
	ErrMemberRightsMalformed = errors.New("member rights malformed")
)

// The rights' names, in bit order: what the daemon, `ur` and the apps carry.
var memberRightNames = []struct {
	right MemberRights
	name  string
}{
	{right: MemberRightRead, name: "read"},
	{right: MemberRightPolicy, name: "policy"},
	{right: MemberRightDevices, name: "devices"},
	{right: MemberRightPeople, name: "people"},
	{right: MemberRightKeys, name: "keys"},
	{right: MemberRightBilling, name: "billing"},
}

// Whether every bit of right is held; false for no right.
func (self MemberRights) Has(right MemberRights) bool {
	return right != 0 && self&right == right
}

// The names of the rights held, in bit order, never nil. An unknown bit has none.
func (self MemberRights) Names() []string {
	names := []string{}
	for _, entry := range memberRightNames {
		if self.Has(entry.right) {
			names = append(names, entry.name)
		}
	}
	return names
}

// The right named name.
func ParseMemberRight(name string) (MemberRights, error) {
	for _, entry := range memberRightNames {
		if entry.name == name {
			return entry.right, nil
		}
	}
	return 0, ErrMemberRightUnknown
}

// The rights a statement or a row carries as bits: every bit known, and read beside any other.
func ParseMemberRights(bits uint32) (MemberRights, error) {
	rights := MemberRights(bits)
	switch {
	case rights&^MemberRightsKnown != 0:
		return 0, fmt.Errorf("%w: bits %d", ErrMemberRightUnknown, bits)
	case rights != 0 && !rights.Has(MemberRightRead):
		return 0, fmt.Errorf("%w: a right without read", ErrMemberRightsMalformed)
	}
	return rights, nil
}

// What a built-in role may manage (§7.5's roles).
func BuiltInRights(role MemberRole) MemberRights {
	switch role {
	case MemberRole_MEMBER_ROLE_OWNER:
		return MemberRightsKnown
	case MemberRole_MEMBER_ROLE_ADMIN:
		return MemberRightsKnown &^ MemberRightBilling
	case MemberRole_MEMBER_ROLE_NETWORK_ADMIN:
		return MemberRightRead | MemberRightPolicy
	case MemberRole_MEMBER_ROLE_IT_ADMIN:
		return MemberRightRead | MemberRightDevices
	case MemberRole_MEMBER_ROLE_BILLING_ADMIN:
		return MemberRightRead | MemberRightBilling
	case MemberRole_MEMBER_ROLE_AUDITOR:
		return MemberRightRead
	}
	return 0
}

// Whether the row names the member. member_ids are ascending, which every reader of a row checks (CheckRoleRights).
func (self *RoleRightsRow) Holds(memberId []byte) bool {
	_, found := slices.BinarySearchFunc(self.GetMemberIds(), memberId, bytes.Compare)
	return found
}

// What rows give a member, together.
func GivenRights(rows []*RoleRightsRow, memberId []byte) MemberRights {
	rights := MemberRights(0)
	for _, row := range rows {
		if row.GetRights() != 0 && row.Holds(memberId) {
			rights |= MemberRights(row.GetRights())
		}
	}
	return rights
}

// The form of a role's rights, in a statement as in a row: a role id of 16 bytes that are not all zero, known rights
// with read among them, member ids of 16 bytes in ascending order, none twice, and rights and people both or neither.
func CheckRoleRights(roleId []byte, rightsBits uint32, memberIds [][]byte) (MemberRights, error) {
	const idSize = 16
	if len(roleId) != idSize || !slices.ContainsFunc(roleId, func(b byte) bool { return b != 0 }) {
		return 0, fmt.Errorf("%w: a role id of %d bytes", ErrMemberRightsMalformed, len(roleId))
	}
	rights, err := ParseMemberRights(rightsBits)
	if err != nil {
		return 0, err
	}
	if (rights == 0) != (len(memberIds) == 0) {
		return 0, fmt.Errorf("%w: rights %d for %d people", ErrMemberRightsMalformed, rightsBits, len(memberIds))
	}
	for i, memberId := range memberIds {
		switch {
		case len(memberId) != idSize:
			return 0, fmt.Errorf("%w: a member id of %d bytes", ErrMemberRightsMalformed, len(memberId))
		case 0 < i && bytes.Compare(memberIds[i-1], memberId) >= 0:
			return 0, fmt.Errorf("%w: member ids out of order", ErrMemberRightsMalformed)
		}
	}
	return rights, nil
}
