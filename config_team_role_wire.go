//go:build !ios_extension && !sidecar_http

// A Team's own roles as the app and `ur admin roles` ask and see them, in JSON: the params and replies of the daemon's
// admin.roles methods, and the sdk's, so a role reads alike on either (config_team_role_admin.go does the work). Emails
// and names go no further than the person's own devices.

package sidecar

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A change to a role as asked. A plan answers the digest a save takes back with the same change.
type TeamRoleRequest struct {
	// The daemon's network, where it hosts several.
	Network string `json:"network,omitempty"`
	Name    string `json:"name,omitempty"`
	New     bool   `json:"new,omitempty"`
	Remove  bool   `json:"remove,omitempty"`
	Group   string `json:"group,omitempty"`
	Range   string `json:"range,omitempty"`

	AddPeople    []string            `json:"add_people,omitempty"`
	RemovePeople []string            `json:"remove_people,omitempty"`
	AddReach     []*AclTeamRoleReach `json:"add_reach,omitempty"`
	RemoveReach  []*AclTeamRoleReach `json:"remove_reach,omitempty"`
	// The built-in role whose management rights its people are given, in its word; "none" for no more than network
	// access, and empty for what the role says now.
	ManagementRole string `json:"management_role,omitempty"`

	// The members the emails of the team's rules name, by the member directory: a plan without them answers which it needs.
	Members map[string]Id `json:"members,omitempty"`
	Digest  string        `json:"digest,omitempty"`
}

// The change the request asks for.
func (self *TeamRoleRequest) Change() (*TeamRoleChange, error) {
	change := &TeamRoleChange{
		Name: self.Name, New: self.New, Remove: self.Remove, Group: self.Group, Range: self.Range,
		AddPeople: self.AddPeople, RemovePeople: self.RemovePeople, AddReach: self.AddReach, RemoveReach: self.RemoveReach,
	}
	for _, reach := range append(append([]*AclTeamRoleReach{}, self.AddReach...), self.RemoveReach...) {
		if reach == nil {
			return nil, fmt.Errorf("%w: an access that is none", ErrTeamRoleChange)
		}
	}
	switch self.ManagementRole {
	case "":
	case "none":
		change.ManagementRole = new(bridge.MemberRole)
	default:
		role, ok := ParseMemberRole(self.ManagementRole)
		if !ok {
			return nil, ErrMemberRoleUnknown
		}
		change.ManagementRole = &role
	}
	return change, nil
}

// The digest a save takes back.
func (self *TeamRoleRequest) PlanDigest() ([32]byte, error) {
	digest, err := hex.DecodeString(self.Digest)
	if err != nil || len(digest) != 32 {
		return [32]byte{}, fmt.Errorf("%w: a change is looked at before it is saved", ErrAclSaveUnconfirmed)
	}
	return [32]byte(digest), nil
}

// One person of a role.
type TeamRolePersonAnswer struct {
	Email    string `json:"email"`
	MemberId *Id    `json:"member_id,omitempty"`
	// Their built-in role's word.
	Role string `json:"role,omitempty"`
	// The role gives its people management rights this person's built-in role has not, which they hold once that role is
	// theirs by its own signed change (admin.members.role).
	ManagementDue bool `json:"management_due,omitempty"`
}

// One device whose first role it is.
type TeamRoleDeviceAnswer struct {
	SidecarId Id     `json:"sidecar_id"`
	Address   string `json:"address,omitempty"`
	InRange   bool   `json:"in_range,omitempty"`
}

// A role.
type TeamRoleAnswer struct {
	RoleId Id     `json:"role_id"`
	Name   string `json:"name"`
	// The policy's group:<group> and tag:<tag>.
	Group string `json:"group"`
	Tag   string `json:"tag"`
	// The IPv4 range its devices stand in, how many addresses it has, and how many are held or were in the last 30 days.
	Range          string                  `json:"range"`
	HostCount      int                     `json:"host_count"`
	HeldCount      int                     `json:"held_count"`
	ManagementRole string                  `json:"management_role,omitempty"`
	People         []*TeamRolePersonAnswer `json:"people"`
	Reach          []*AclTeamRoleReach     `json:"reach"`
	// The team's rules give it more, which only the rules' own text says.
	Further bool                    `json:"further,omitempty"`
	Devices []*TeamRoleDeviceAnswer `json:"devices,omitempty"`
}

// The Team's own roles, in their order.
type TeamRolesAnswer struct {
	Roles []*TeamRoleAnswer `json:"roles"`
	// Whether a device's address moves with its first role; nil from a daemon from before moves.
	AddressMoves *TeamAddressMovesAnswer `json:"address_moves,omitempty"`
}

// The words of TeamAddressMovesAnswer.State.
const (
	// A device whose first role changes takes an address of the new one's range.
	TeamAddressMovesOn = "on"
	// Every device can take a move: the next change of a role on an Owner's or Admin's device turns moves on, and a
	// plan's own save does.
	TeamAddressMovesReady = "ready"
	// Devices keep the address they hold: the ones listed update first, or, with none listed, an Owner's or Admin's
	// device with a current answer from the server says who does.
	TeamAddressMovesWaiting = "waiting"
)

// Whether addresses move with their devices' first roles, as it is answered.
type TeamAddressMovesAnswer struct {
	State string `json:"state"`
	// While waiting, the devices that must update first, and whether more must.
	Devices     []Id `json:"devices,omitempty"`
	DevicesMore bool `json:"devices_more,omitempty"`
}

// The answer, nil for none.
func (self *TeamAddressMoves) Answer() *TeamAddressMovesAnswer {
	switch {
	case self == nil:
		return nil
	case self.On:
		return &TeamAddressMovesAnswer{State: TeamAddressMovesOn}
	case self.Ready:
		return &TeamAddressMovesAnswer{State: TeamAddressMovesReady}
	}
	return &TeamAddressMovesAnswer{State: TeamAddressMovesWaiting, Devices: self.LackingSidecarIds, DevicesMore: self.LackingMore}
}

// What a change does. NeedMembers alone asks for Members.
type TeamRolePlanAnswer struct {
	NeedMembers []string `json:"need_members,omitempty"`
	Digest      string   `json:"digest,omitempty"`
	// This device can show the change and not save it.
	PreviewOnly bool            `json:"preview_only,omitempty"`
	Previous    *TeamRoleAnswer `json:"previous,omitempty"`
	Role        *TeamRoleAnswer `json:"role,omitempty"`
	// What the save of the team's rules does, as every save of them is shown before it is signed (§8.8's Saving): the
	// members its emails now name, proposed by the server, and the readers it changes among it.
	Rules *AclSavePreviewAnswer `json:"rules,omitempty"`
	// The team's own tests of its rules that would fail, which stop the save.
	FailedTestCount int `json:"failed_test_count,omitempty"`
	// Whether a device's address moves with its first role: "ready" where this change turns that on for the team, for
	// good, a role taken away as much as one made or changed, which the person is told before they confirm. Nil where
	// addresses do not move and the change takes the team's last role away, and from a daemon from before moves.
	AddressMoves *TeamAddressMovesAnswer `json:"address_moves,omitempty"`
}

// What a save answers: the entry that puts it in force.
type TeamRoleSaveAnswer struct {
	EntryVersion uint64 `json:"entry_version"`
}

// A built-in role's word, "" for none.
func teamRoleBuiltInWord(role bridge.MemberRole) string {
	if role == bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED {
		return ""
	}
	return strings.ToLower(strings.TrimPrefix(role.String(), "MEMBER_ROLE_"))
}

// Whether a member who holds the built-in role held has the management rights of wanted already, by §7.5's table: an
// Owner has all, an Admin every one but billing, and each but a Member reads as an Auditor does. Such a person is not
// told to take wanted, which would replace the role they hold.
func teamRoleManages(held bridge.MemberRole, wanted bridge.MemberRole) bool {
	switch {
	case held == wanted, held == bridge.MemberRole_MEMBER_ROLE_OWNER, wanted == bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED:
		return true
	case wanted == bridge.MemberRole_MEMBER_ROLE_AUDITOR:
		return held != bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED && held != bridge.MemberRole_MEMBER_ROLE_MEMBER
	case held == bridge.MemberRole_MEMBER_ROLE_ADMIN:
		return wanted == bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN || wanted == bridge.MemberRole_MEMBER_ROLE_IT_ADMIN
	}
	return false
}

// The view as it is answered, nil for none.
func (self *TeamRoleView) Answer() *TeamRoleAnswer {
	if self == nil {
		return nil
	}
	role := self.Role
	answer := &TeamRoleAnswer{
		RoleId: role.RoleId, Name: role.Name, Group: role.Group, Tag: role.Tag, Range: self.Prefix.String(), HostCount: self.HostCount, HeldCount: self.HeldCount,
		ManagementRole: teamRoleBuiltInWord(role.ManagementRole), People: []*TeamRolePersonAnswer{}, Reach: []*AclTeamRoleReach{}, Further: self.Further,
	}
	for _, person := range self.People {
		row := &TeamRolePersonAnswer{Email: person.Email, Role: teamRoleBuiltInWord(person.Role)}
		if person.MemberId != (Id{}) {
			memberId := person.MemberId
			row.MemberId = &memberId
			row.ManagementDue = !teamRoleManages(person.Role, role.ManagementRole)
		}
		answer.People = append(answer.People, row)
	}
	for _, reach := range self.Reach {
		answer.Reach = append(answer.Reach, reach.normal())
	}
	for _, device := range self.Devices {
		row := &TeamRoleDeviceAnswer{SidecarId: device.SidecarId, InRange: device.InRange}
		if device.Address.IsValid() {
			row.Address = device.Address.String()
		}
		answer.Devices = append(answer.Devices, row)
	}
	return answer
}

// Views as they are answered, but for whether the addresses of their devices move, which TeamAddressMoves says.
func TeamRolesAnswerOf(views []*TeamRoleView) *TeamRolesAnswer {
	answer := &TeamRolesAnswer{Roles: []*TeamRoleAnswer{}}
	for _, view := range views {
		answer.Roles = append(answer.Roles, view.Answer())
	}
	return answer
}

// A plan, or what it still needs, as it is answered; err is PlanTeamRole's.
func TeamRolePlanAnswerOf(plan *TeamRolePlan, err error) (*TeamRolePlanAnswer, error) {
	var lookup *AclMemberLookupRequired
	if errors.As(err, &lookup) {
		return &TeamRolePlanAnswer{NeedMembers: lookup.Emails}, nil
	}
	if err != nil {
		return nil, err
	}
	return &TeamRolePlanAnswer{
		Digest: hex.EncodeToString(plan.Digest[:]), PreviewOnly: plan.Save.PreviewOnly, Previous: plan.Previous.Answer(), Role: plan.Role.Answer(),
		Rules: plan.Save.Preview.Answer(), FailedTestCount: len(plan.Save.Tests.Failures), AddressMoves: plan.Moves.Answer(),
	}, nil
}
