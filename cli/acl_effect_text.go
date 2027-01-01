// What a change of the access policy does, in lines a person reads before they agree to it: whom it lets in, whom it
// shuts out, and what to think of twice (sidecar's AclPolicyEffect and AclPolicyWarning; DESIGN-UI TM7), for ur acl push
// and every change ur acl makes by edits. Names, addresses and rules are other people's text, so each line is cleaned of
// what a terminal would act on.

package cli

import (
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

// How many people and devices one line names.
const urAclNamesMaxCount = 6

// Who the ids of a Team's answers are.
type urTeamNames struct {
	emails  map[sidecar.Id]string
	devices map[sidecar.Id]*sidecar.TeamAccessDevice
	// the same devices, in team.access' order
	deviceList []*sidecar.TeamAccessDevice
	// each person's built-in role, by its name
	builtIn map[sidecar.Id]string
	// the team's own roles' names, by their ids
	own map[sidecar.Id]string
}

// The names that team.access gives, and those of the people a plan names for the first time.
func newUrTeamNames(access *sidecar.TeamAccess, people []*sidecar.AclPolicyEditPerson) *urTeamNames {
	names := &urTeamNames{emails: map[sidecar.Id]string{}, devices: map[sidecar.Id]*sidecar.TeamAccessDevice{}, builtIn: map[sidecar.Id]string{}, own: map[sidecar.Id]string{}}
	if access != nil {
		for _, role := range access.Roles {
			if role.RoleId != nil {
				names.own[*role.RoleId] = role.Name
			}
			for _, person := range role.People {
				if person.MemberId == nil {
					continue
				}
				if person.Email != "" {
					names.emails[*person.MemberId] = person.Email
				}
				if role.Kind == sidecar.TeamAccessRoleBuiltIn {
					names.builtIn[*person.MemberId] = role.Name
				}
			}
		}
		for _, device := range access.Devices {
			names.devices[device.SidecarId] = device
			names.deviceList = append(names.deviceList, device)
		}
	}
	for _, person := range people {
		if person != nil {
			names.emails[person.MemberId] = person.Email
		}
	}
	return names
}

// One of the team's own roles by its name, and by its id where the rules have it no more.
func (self *urTeamNames) ownRole(roleId sidecar.Id) string {
	if name := self.own[roleId]; name != "" {
		return name
	}
	return roleId.String()
}

func (self *urTeamNames) member(memberId sidecar.Id) string {
	if email := self.emails[memberId]; email != "" {
		return email
	}
	return "member " + memberId.String()
}

func (self *urTeamNames) device(sidecarId sidecar.Id) string {
	device := self.devices[sidecarId]
	if device == nil {
		return "device " + sidecarId.String()
	}
	name := device.Name
	if name == "" {
		name = sidecarId.String()
	}
	switch {
	case device.MemberId != nil:
		return fmt.Sprintf("device %s of %s", name, self.member(*device.MemberId))
	case len(device.Tags) != 0:
		return fmt.Sprintf("device %s (%s)", name, strings.Join(device.Tags, ", "))
	}
	return "device " + name
}

// People and devices in one text, the first of them and how many more there are.
func (self *urTeamNames) list(members []sidecar.Id, devices []sidecar.Id) string {
	texts := []string{}
	for _, memberId := range members {
		texts = append(texts, self.member(memberId))
	}
	for _, sidecarId := range devices {
		texts = append(texts, self.device(sidecarId))
	}
	slices.Sort(texts)
	if more := len(texts) - urAclNamesMaxCount; 0 < more {
		texts = append(texts[:urAclNamesMaxCount], fmt.Sprintf("and %d more", more))
	}
	return strings.Join(texts, ", ")
}

// What one effect is about: "reach device db (tag:db) on ports 5432".
func (self *urTeamNames) effect(effect *sidecar.AclPolicyEffect) string {
	to := self.list(effect.ToMembers, effect.ToDevices)
	actions := strings.Join(effect.Actions, ", ")
	what := ""
	switch effect.Kind {
	case sidecar.AclPolicyEffectReach:
		what = "reach " + to
	case sidecar.AclPolicyEffectRoute:
		what = "reach other networks through " + to
	case sidecar.AclPolicyEffectOwn:
		what = "reach their own devices"
	case sidecar.AclPolicyEffectOwnRoute:
		what = "reach other networks through their own devices"
	case sidecar.AclPolicyEffectResource:
		what = actions + " on " + effect.To
	case sidecar.AclPolicyEffectAsk:
		what = "ask for " + actions + " on " + effect.To
	case sidecar.AclPolicyEffectTag:
		what = "let devices in as " + effect.To
	case sidecar.AclPolicyEffectApprove:
		what = "approve requests for " + actions + " on " + effect.To
	case sidecar.AclPolicyEffectApproveOwn:
		what = "approve their own requests for " + actions + " on " + effect.To + ", with nobody else's yes"
	default:
		// a newer daemon's
		what = strings.Join(strings.Fields(strings.Join([]string{effect.Kind, actions, effect.To, to}, " ")), " ")
	}
	if len(effect.Ports) != 0 {
		what += " on ports " + strings.Join(effect.Ports, ", ")
	}
	return what
}

// Who gains and who loses what, count being how many effects there are in all.
func (self *urTeamNames) effectLines(effects []*sidecar.AclPolicyEffect, count int) []string {
	if len(effects) == 0 {
		return []string{"Nobody gains or loses access to devices, files or services now."}
	}
	lines := []string{}
	for _, gains := range []bool{true, false} {
		heading := "Lets in:"
		if !gains {
			heading = "Shuts out:"
		}
		for _, effect := range effects {
			if effect == nil || effect.Gains != gains {
				continue
			}
			if heading != "" {
				lines, heading = append(lines, heading), ""
			}
			mark := "+"
			if !gains {
				mark = "-"
			}
			lines = append(lines, sidecar.ApprovalPrintable(fmt.Sprintf("  %s %s: %s", mark, self.list(effect.Members, effect.Devices), self.effect(effect))))
		}
	}
	if len(effects) < count {
		lines = append(lines, fmt.Sprintf("  and %d more changes that aren't listed", count-len(effects)))
	}
	return lines
}

// What to think of twice, one line each.
func (self *urTeamNames) warningLine(warning *sidecar.AclPolicyWarning) string {
	who := self.list(warning.Members, warning.Devices)
	texts := strings.Join(warning.Texts, ", ")
	line := ""
	switch warning.Id {
	case sidecar.AclPolicyWarnYou:
		line = "You lose access that you have now."
	case sidecar.AclPolicyWarnAdmins:
		line = "No Owner, Admin or Network admin reaches these any more: " + who
	case sidecar.AclPolicyWarnNobody:
		line = "No rule is left, so nobody reaches anything."
	case sidecar.AclPolicyWarnOwn:
		line = "These people no longer reach their own devices: " + who
	case sidecar.AclPolicyWarnOutside:
		line = "Somebody outside this network gets access: " + texts
	case sidecar.AclPolicyWarnEveryone:
		line = "Everybody in this network reaches every device."
	case sidecar.AclPolicyWarnApprover:
		line = "People can ask, and nobody is there to approve: " + texts
	case sidecar.AclPolicyWarnFollows:
		line = who + ": the role follows " + texts + " at the sign-in provider. Whoever has left that group loses the role again within minutes."
	default:
		// a newer daemon's
		line = strings.TrimSpace(warning.Id + " " + who + " " + texts)
	}
	return sidecar.ApprovalPrintable(line)
}

// Prints who gains and loses what, and the warnings.
func (self *urCli) printAclEffects(names *urTeamNames, effects []*sidecar.AclPolicyEffect, count int, warnings []*sidecar.AclPolicyWarning) {
	for _, line := range names.effectLines(effects, count) {
		self.printf("%s\n", line)
	}
	for _, warning := range warnings {
		if warning != nil {
			self.printf("Warning: %s\n", names.warningLine(warning))
		}
	}
}

// A yes of its own for each warning that takes one: false at the first no.
func (self *urCli) confirmAclWarnings(names *urTeamNames, warnings []*sidecar.AclPolicyWarning) (bool, error) {
	for _, warning := range warnings {
		if warning == nil || !warning.Hard {
			continue
		}
		if confirmed, err := confirmOnTty(self, names.warningLine(warning)+" Go on?"); err != nil || !confirmed {
			return false, err
		}
	}
	return true, nil
}
