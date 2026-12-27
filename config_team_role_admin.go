//go:build !ios_extension && !sidecar_http

// A Team's own roles as the app's Roles screens and `ur admin roles` make, change, list and take them away (§7.5, §8.5,
// §17.4; DESIGN-UI.md's TM5 and TM6; owner decisions 909, 911): one act writes one config head, the role's record in the
// head's ServiceSettings (team_roles.go) and its group, tag and rules in the policy document (acl_team_role_edit.go), so
// no reader ever holds one without the other.
//
//	who      an Owner's or Admin's untagged, standing device (configServiceSettingsSigner), the rule every reader holds
//	         the record to; a Network admin, who may edit the document, makes no role
//	what     TeamRoleChange: a new role, or changes to one the team has: people and access by what is added and taken
//	         out, so two admins' changes to one role add up, its range and the built-in role whose management rights its
//	         people are given
//	plan     PlanTeamRole shows what the change does, over the newest head: the role as it will be, and the policy save's
//	         own preview, tests and limits (PlanAclSave)
//	save     SaveTeamRole, for a person's confirmation alone, plans again and saves only what the person was shown, by
//	         the plan's digest. Of two admins' saves over one head one lands and the other is refused as stale; planned
//	         again it stands on the first one's head, its default range drawn past the first one's
//	range    where none is named, a new role takes a /24 where nobody stands, with room to grow (chooseTeamRoleRange); a
//	         length alone, /23, chooses one of that size, or for a role that stands, the range of that size around its
//	         own. A changed range must hold every device that stands in the old one: a device moves with its role,
//	         never with the range
//	moves    a device whose first role changes takes an address of the new one's range, by a statement of its own
//	         (bridge_address_move.go), once the network turned address_moves on (§7.9's Authorization features). A save
//	         turns it on beside the role, in the same head, where api lists no device of the team that lacks it, and its
//	         plan says so for the person to confirm; while one lacks it, devices keep their addresses, and the list and
//	         the plan name those to update (TeamAddressMoves)
//	rights   the record says which built-in role's management rights the role's people are given; each person holds them
//	         once that built-in role is theirs by its own signed change (ChangeMemberRole), never by the group, so an
//	         identity provider that adds a person to the group gives them no management right (§7.6). TeamRoles says whose
//	         built-in role has not those rights yet
//
// A role adds nothing at the server, which sees one more config head. Nothing here creates, derives or unwraps a key: the
// identity key signs through the writer's Sign.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The network is no Team, or a Team whose starting rules are not saved yet.
	ErrTeamRoleNoTeam = errors.New("a network's own roles are a Team's, beside its access rules")
	// The change asks for nothing, or for two things at once.
	ErrTeamRoleChange = errors.New("the change to the role")
)

// The prefix of a role id's hash, so no other id of the head's is one.
const teamRoleIdDomain = "urnetwork-sidecar-v1/team-role\x00"

// One change to a Team's own roles, as a person asks it.
type TeamRoleChange struct {
	Name string
	// Makes the role, which the team must not have; otherwise it must.
	New bool
	// Takes the role away, and nothing else is asked.
	Remove bool
	// A new role's group where it is not group:<name>: an identity provider's <name>@<domain>, whose people its group
	// changes name (§7.6).
	Group string
	// The range: "" keeps it, or chooses a /24 for a new role; "/<length>" chooses one of that size; or a prefix of the
	// network's block.
	Range string
	// Emails.
	AddPeople    []string
	RemovePeople []string
	AddReach     []*AclTeamRoleReach
	RemoveReach  []*AclTeamRoleReach
	// The built-in role whose management rights its people are given; nil keeps it, MEMBER_ROLE_UNSPECIFIED takes them
	// out of the role.
	ManagementRole *bridge.MemberRole
}

// One person of a role.
type TeamRolePerson struct {
	Email string
	// Zero for an email the head resolves to no member.
	MemberId Id
	// The built-in role they hold, by the verified log.
	Role bridge.MemberRole
}

// One device whose first role a role is.
type TeamRoleDevice struct {
	SidecarId Id
	// Its overlay address, invalid while it has none, and whether the address stands in the role's range: a device that
	// had one before the role was its first keeps it until it moves.
	Address netip.Addr
	InRange bool
}

// A Team's own role as a person sees it.
type TeamRoleView struct {
	Role   *TeamRole
	Prefix netip.Prefix
	People []*TeamRolePerson
	Reach  []*AclTeamRoleReach
	// The document holds grants of the role's own that say more than Reach can.
	Further bool
	// The devices whose first role it is, in id order; none in a plan, whose head no base holds yet.
	Devices []*TeamRoleDevice
	// How many addresses of the range are held or tombstones of the last 30 days, and how many it has.
	HeldCount int
	HostCount int
}

// Whether the addresses of a Team's devices move with their first role (the file's moves row).
type TeamAddressMoves struct {
	// On for the network, for good.
	On bool
	// Off, and a change of a role made on this device now turns them on: it is an Owner's or Admin's, the services
	// implement moves, and api lists no device that lacks them.
	Ready bool
	// Off, the devices whose last stated features lack moves, as api lists them to an Owner's or Admin's device, to be
	// updated first, and whether more do; none elsewhere and while no answer of api's is current.
	LackingSidecarIds []Id
	LackingMore       bool
}

// Whether addresses move at state, by the core answer core, nil while none is current, for the device sidecarId of a
// release implementing implemented.
func teamAddressMovesAt(state *ConfigState, core *SidecarSyncCore, sidecarId Id, implemented AuthFeature) *TeamAddressMoves {
	status := authFeatureStatusAt(state, core, sidecarId, implemented, AuthFeatureAddressMoves)
	if status.On {
		return &TeamAddressMoves{On: true}
	}
	return &TeamAddressMoves{
		Ready:             status.MayTurnOn && status.PausingKnown && !status.PausingMore && len(status.PausingSidecarIds) == 0,
		LackingSidecarIds: status.PausingSidecarIds, LackingMore: status.PausingMore,
	}
}

// Whether the addresses of the team's devices move with their first role now: ErrSidecarActNoAuthority before a verified
// state.
func (self *Sidecar) TeamAddressMoves() (*TeamAddressMoves, error) {
	state, err := self.configState()
	if err != nil {
		return nil, ErrSidecarActNoAuthority
	}
	return teamAddressMovesAt(state, self.authFeatureCore(), self.authFeatureSidecarId(), AuthFeaturesImplemented()), nil
}

// What a change does, for the person to confirm.
type TeamRolePlan struct {
	// The role as it stands, nil for a new one, and as it will be, nil for one taken away.
	Previous *TeamRoleView
	Role     *TeamRoleView
	Save     *AclSavePlan
	// Whether addresses move with their devices' first roles: Ready where this save turns that on, whether it changes a
	// role or takes one away. Nil where they do not move and the change leaves no role to move to: such a save turns
	// nothing on, and there is nothing to say of moves.
	Moves *TeamAddressMoves
	// What SaveTeamRole takes back: the head, the policy save's preview and the roles.
	Digest [sha256.Size]byte
}

// The network as this device's bridge reads it at the newest verified state: the block, the ledger, and the head.
func (self *Sidecar) teamRoleBridgeView(ctx context.Context, client *ConfigClient) (*bridgeFileView, error) {
	filer, err := NewBridgeFiler(&BridgeFilerArgs{Sidecar: self, Config: client, Heads: client.args.Heads})
	if err != nil {
		return nil, err
	}
	view, err := filer.view(ctx)
	if err != nil {
		return nil, err
	}
	if view.block == nil {
		return nil, fmt.Errorf("%w: the network has no block yet", ErrBridgeFileNoState)
	}
	return view, nil
}

// How many addresses of ranged are held or tombstones at the ledger's time.
func teamRoleHeldCount(ledger *BridgeLedger, ranged TeamRoleRange) int {
	count := 0
	for hostBits := ranged.HostBits; hostBits <= ranged.last(); hostBits += 1 {
		if ledger.HostBitsTaken(hostBits) {
			count += 1
		}
	}
	return count
}

// The role over head's document: its people, by head's resolve rows and state's members, and what it reaches.
func teamRoleViewOf(role *TeamRole, head *ConfigHead, state *ConfigState, view *bridgeFileView) (*TeamRoleView, error) {
	source, err := head.ReadFile(ConfigHeadPolicyPath)
	if err != nil {
		return nil, err
	}
	resolve := &protocol.ConfigResolution{}
	if err := aclSaveDecode(head, ConfigHeadResolvePath, resolve); err != nil {
		return nil, err
	}
	document := &AclTeamRole{}
	if source != nil {
		if document, err = AclTeamRoleOf(source, role); err != nil {
			return nil, err
		}
	}
	answer := &TeamRoleView{
		Role: role, Prefix: role.Range.Prefix(view.block.GetIpv4Prefix()), People: []*TeamRolePerson{}, Reach: document.Reach, Further: document.Further,
		Devices: []*TeamRoleDevice{}, HeldCount: teamRoleHeldCount(view.ledger, role.Range), HostCount: role.Range.HostCount(),
	}
	for _, text := range document.People {
		selector, err := parseAclSelector(text, aclPositionGroupMember)
		if err != nil {
			return nil, err
		}
		person := &TeamRolePerson{Email: selector.Name}
		for _, row := range resolve.GetMembers() {
			if row.GetEmail() != selector.Name {
				continue
			}
			if memberId, err := IdFromBytes(row.GetMemberId()); err == nil && state.Member(memberId) != nil {
				person.MemberId, person.Role = memberId, state.Member(memberId).GetRole()
			}
		}
		answer.People = append(answer.People, person)
	}
	return answer, nil
}

// The Team's own roles at the newest verified state, in their order, each with its people, access, devices and range;
// none for a network with none. A read, which any device that holds the config's key makes.
func (self *Sidecar) TeamRoles(ctx context.Context) ([]*TeamRoleView, error) {
	authority, ok := self.authority().(*ConfigAuthority)
	if !ok {
		return nil, ErrAgentPlanNoState
	}
	state := authority.client.State()
	if state == nil {
		return nil, ErrAgentPlanNoState
	}
	if settings, known := state.HeadSettings(); known && len(settings.GetTeamRoles()) == 0 {
		return []*TeamRoleView{}, nil
	}
	view, err := self.teamRoleBridgeView(ctx, authority.client)
	if err != nil {
		return nil, err
	}
	return teamRoleViews(view, self.clock.Now())
}

// The roles of view's head at now, in their order, with the devices whose first role each is.
func teamRoleViews(view *bridgeFileView, now time.Time) ([]*TeamRoleView, error) {
	roles, err := teamRoleAtomsOf(view.head)
	if err != nil {
		return nil, err
	}
	answers := []*TeamRoleView{}
	byRole := map[Id]*TeamRoleView{}
	for _, atoms := range roles {
		answer, err := teamRoleViewOf(atoms.role, view.head, view.state, view)
		if err != nil {
			return nil, err
		}
		answers = append(answers, answer)
		byRole[atoms.role.RoleId] = answer
	}
	if len(answers) == 0 {
		return answers, nil
	}
	acl, err := view.state.Acl()
	if err != nil {
		return nil, err
	}
	for _, sidecarId := range view.state.SidecarIds() {
		if row := view.state.SidecarRow(sidecarId); row == nil || row.GetRevokedAt() != 0 {
			continue
		}
		role := teamFirstRole(roles, acl, sidecarId, now)
		if role == nil {
			continue
		}
		device := &TeamRoleDevice{SidecarId: sidecarId, Address: view.addressOf(sidecarId)}
		if held := view.ledger.Address(sidecarId); held != nil {
			device.InRange = role.Range.Contains(held.HostBits)
		}
		answer := byRole[role.RoleId]
		answer.Devices = append(answer.Devices, device)
	}
	return answers, nil
}

// The range asked gives role beside others: see TeamRoleChange.Range.
func teamRoleRangeAsked(asked string, role *TeamRole, others []*TeamRole, view *bridgeFileView) (TeamRoleRange, error) {
	settings := DefaultTeamRoleSettings()
	held := func(ranged TeamRoleRange) int { return teamRoleHeldCount(view.ledger, ranged) }
	stands := role.Range != (TeamRoleRange{})
	length, lengthAlone := strings.CutPrefix(asked, "/")
	switch {
	case asked == "" && stands:
		return role.Range, nil
	case asked == "":
		return chooseTeamRoleRange(settings.RangeDefaultLength, others, held)
	case lengthAlone:
		bits, err := strconv.ParseUint(length, 10, 8)
		if err != nil {
			return TeamRoleRange{}, fmt.Errorf("%w: a size is /%d to /%d", ErrTeamRoleRange, settings.RangeMaxLength, settings.RangeMinLength)
		}
		if !stands {
			return chooseTeamRoleRange(uint32(bits), others, held)
		}
		if 32 < bits {
			return TeamRoleRange{}, TeamRoleRange{Length: uint32(bits)}.check(settings)
		}
		around := TeamRoleRange{HostBits: role.Range.HostBits & bridgePrefixMask(uint32(bits)), Length: uint32(bits)}
		return around, around.checkBeside(others, settings)
	}
	prefix, err := netip.ParsePrefix(asked)
	if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() {
		return TeamRoleRange{}, fmt.Errorf("%w: %s is no IPv4 range", ErrTeamRoleRange, asked)
	}
	ipv4, _ := bridgeIpv4Of(prefix.Addr())
	block, _ := bridgePrefixOf(view.block.GetIpv4Prefix())
	if !block.containsAddress(ipv4) || prefix.Bits() < int(block.length) {
		return TeamRoleRange{}, fmt.Errorf("%w: %s is outside the network's block %s", ErrTeamRoleRange, asked, block)
	}
	ranged := TeamRoleRange{HostBits: ipv4 & 0xffff, Length: uint32(prefix.Bits())}
	return ranged, ranged.checkBeside(others, settings)
}

// The role as change leaves it: previous changed, or a new role, with an id drawn from the head it is planned on, so
// planning again gives the same role. others are the team's other roles.
func (self *TeamRoleChange) apply(previous *TeamRole, others []*TeamRole, tip *ConfigHeadTip, view *bridgeFileView) (*TeamRole, error) {
	role := &TeamRole{Name: self.Name, Group: self.Name, Tag: self.Name}
	if previous != nil {
		copied := *previous
		role = &copied
	} else {
		if self.Group != "" {
			role.Group = self.Group
		}
		encoded := binary.BigEndian.AppendUint64([]byte(teamRoleIdDomain), tip.Version)
		encoded = append(append(encoded, tip.Chain[:]...), self.Name...)
		digest := sha256.Sum256(encoded)
		copy(role.RoleId[:], digest[:])
	}
	if self.ManagementRole != nil {
		role.ManagementRole = *self.ManagementRole
	}
	ranged, err := teamRoleRangeAsked(self.Range, role, others, view)
	if err != nil {
		return nil, err
	}
	if previous != nil && ranged != previous.Range {
		left := 0
		for _, held := range view.ledger.Addresses() {
			if previous.Range.Contains(held.HostBits) && !ranged.Contains(held.HostBits) {
				left += 1
			}
		}
		if 0 < left {
			return nil, fmt.Errorf("%w: %d devices stand in %s and a device keeps its address, so the range only grows around them",
				ErrTeamRoleRange, left, previous.Range.Prefix(view.block.GetIpv4Prefix()))
		}
	}
	role.Range = ranged
	return role, role.checkBeside(others, DefaultTeamRoleSettings())
}

// Whether the change asks one thing: a role's end alone, or for a role that stands, something.
func (self *TeamRoleChange) check() error {
	asked := self.Range != "" || 0 < len(self.AddPeople)+len(self.RemovePeople)+len(self.AddReach)+len(self.RemoveReach) || self.ManagementRole != nil
	switch {
	case self.Remove && (asked || self.New || self.Group != ""):
		return fmt.Errorf("%w: a role is taken away and nothing else", ErrTeamRoleChange)
	case !self.Remove && !self.New && !asked:
		return fmt.Errorf("%w: it changes nothing", ErrTeamRoleChange)
	case !self.New && self.Group != "":
		return fmt.Errorf("%w: a role's group is chosen when it is made", ErrTeamRoleChange)
	}
	return nil
}

// The document with the role as change leaves it, its people and access those document holds with the change's added
// and taken out.
func (self *TeamRoleChange) edit(source []byte, role *TeamRole) ([]byte, error) {
	if self.Remove {
		return RemoveAclTeamRole(source, role)
	}
	if self.New {
		// a group or tag the team's rules hold already is another thing's, which a new role would take over
		names, err := aclTeamRoleNames(source)
		if err != nil {
			return nil, err
		}
		if names.groups[role.Group] || names.tags[role.Tag] {
			return nil, fmt.Errorf("%w: the team's rules hold group:%s or tag:%s already", ErrTeamRoleName, role.Group, role.Tag)
		}
	}
	held, err := AclTeamRoleOf(source, role)
	if err != nil {
		return nil, err
	}
	people := []string{}
	for _, text := range slices.Concat(held.People, self.AddPeople) {
		selector, err := parseAclSelector(text, aclPositionGroupMember)
		if err != nil {
			return nil, fmt.Errorf("%w: a person is named by email", ErrTeamRoleChange)
		}
		people = append(people, selector.Name)
	}
	for _, text := range self.RemovePeople {
		selector, err := parseAclSelector(text, aclPositionGroupMember)
		if err != nil || !slices.Contains(people, selector.Name) {
			return nil, fmt.Errorf("%w: %s is not in the role", ErrTeamRoleChange, text)
		}
		people = slices.DeleteFunc(people, func(email string) bool { return email == selector.Name })
	}
	reach := slices.Clone(held.Reach)
	for _, one := range self.RemoveReach {
		index := slices.IndexFunc(reach, one.equal)
		if index < 0 {
			return nil, fmt.Errorf("%w: the role has no such access to take away", ErrTeamRoleChange)
		}
		reach = slices.Delete(reach, index, index+1)
	}
	for _, one := range self.AddReach {
		if !slices.ContainsFunc(reach, one.equal) {
			reach = append(reach, one.normal())
		}
	}
	return SetAclTeamRole(source, role, people, reach)
}

// The roles' part of a save: the settings the head holds, and with the change made. Readers left out each row that broke
// a rule against the rows before it, and one the change would bring to life goes with it: nobody asked for that role,
// and the document may hold nothing of it.
func teamRoleSettings(head *ConfigHead, change *TeamRoleChange, role *TeamRole) (*protocol.ServiceSettings, bool, error) {
	current, _, err := head.ServiceSettings()
	if err != nil {
		return nil, false, err
	}
	settings := &protocol.ServiceSettings{}
	if current != nil {
		settings = proto.Clone(current).(*protocol.ServiceSettings)
	}
	roles, stands := teamRoleRowsOf(settings)
	index := slices.IndexFunc(roles, func(other *TeamRole) bool { return other.RoleId == role.RoleId })
	row := role.wire()
	if 0 <= index {
		// what a later build says of the role stays, whatever this one changes of it
		row.ProtoReflect().SetUnknown(slices.Clone(stands[index].ProtoReflect().GetUnknown()))
	}
	switch {
	case change.Remove:
		settings.TeamRoles = slices.DeleteFunc(settings.TeamRoles, func(other *protocol.TeamRole) bool { return other == stands[index] })
	case index < 0:
		settings.TeamRoles = append(settings.TeamRoles, row)
	case proto.Equal(stands[index], row):
		return settings, false, nil
	default:
		settings.TeamRoles[slices.Index(settings.TeamRoles, stands[index])] = row
	}
	stands = append(stands, row)
	for {
		_, rows := teamRoleRowsOf(settings)
		index = slices.IndexFunc(rows, func(other *protocol.TeamRole) bool { return !slices.Contains(stands, other) })
		if index < 0 {
			break
		}
		settings.TeamRoles = slices.DeleteFunc(settings.TeamRoles, func(other *protocol.TeamRole) bool { return other == rows[index] })
	}
	return settings, true, CheckServiceSettings(settings)
}

// Plans change over the newest head: see the file header. subjects propose the emails' members, as a policy save's do
// (AclMemberLookupRequired where the document names emails and none are given). Reading only; any origin may ask.
func (self *Sidecar) PlanTeamRole(ctx context.Context, change *TeamRoleChange, subjects *AclWriterSubjects) (*TeamRolePlan, error) {
	_, plan, err := self.teamRolePlanAtRef(ctx, change, subjects, true)
	return plan, err
}

// The plan, and the writer that saves it.
func (self *Sidecar) teamRolePlanAtRef(ctx context.Context, change *TeamRoleChange, subjects *AclWriterSubjects, allowPreviewOnly bool) (*ConfigWriter, *TeamRolePlan, error) {
	if change == nil {
		return nil, nil, fmt.Errorf("%w: none asked", ErrTeamRoleChange)
	}
	if err := change.check(); err != nil {
		return nil, nil, err
	}
	writer, state, tip, err := self.aclSaveContext(ctx, allowPreviewOnly)
	if err != nil {
		return nil, nil, err
	}
	head := tip.Head
	if !head.HasFile(ConfigHeadPolicyPath) || !state.TeamSettings().Team {
		return nil, nil, ErrTeamRoleNoTeam
	}
	authority, ok := self.authority().(*ConfigAuthority)
	if !ok {
		return nil, nil, ErrAgentPlanNoState
	}
	view, err := self.teamRoleBridgeView(ctx, authority.client)
	if err != nil {
		return nil, nil, err
	}
	moves := teamAddressMovesAt(state, self.authFeatureCore(), view.self, AuthFeaturesImplemented())
	plan, err := planTeamRole(change, state, tip, view, moves, func(source []byte) (*AclSavePlan, error) {
		return self.aclWriterPlan(ctx, source, subjects, state, head)
	})
	if err != nil {
		return nil, nil, err
	}
	plan.Save.PreviewOnly = writer == nil
	return writer, plan, nil
}

// Plans change over the head tip names, whose policy document it holds, at state, with the addresses view knows, for
// view's device, which is refused unless it may sign the record, turning address moves on where moves finds them ready
// and a role is left to move to; planSave plans the edited document's save over that head.
func planTeamRole(change *TeamRoleChange, state *ConfigState, tip *ConfigHeadTip, view *bridgeFileView, moves *TeamAddressMoves, planSave func(source []byte) (*AclSavePlan, error)) (*TeamRolePlan, error) {
	if err := configServiceSettingsSigner(state, view.self); err != nil {
		return nil, err
	}
	head := tip.Head
	source, err := head.ReadFile(ConfigHeadPolicyPath)
	if err != nil {
		return nil, err
	}
	current, _, err := head.ServiceSettings()
	if err != nil {
		return nil, err
	}
	roles := TeamRolesOf(current)
	previous := teamRoleNamed(roles, change.Name)
	if change.New && previous != nil {
		return nil, fmt.Errorf("%w: the team has a role %s", ErrTeamRoleName, change.Name)
	}
	if !change.New && previous == nil {
		return nil, fmt.Errorf("%w: %s", ErrTeamRoleUnknown, change.Name)
	}
	role := previous
	if !change.Remove {
		others := slices.DeleteFunc(slices.Clone(roles), func(role *TeamRole) bool { return role == previous })
		if role, err = change.apply(previous, others, tip, view); err != nil {
			return nil, err
		}
	}
	edited, err := change.edit(source, role)
	if err != nil {
		return nil, err
	}
	settings, changed, err := teamRoleSettings(head, change, role)
	if err != nil {
		return nil, err
	}
	switch {
	case moves.On:
	case len(settings.GetTeamRoles()) == 0:
		// the last role goes, so the save turns nothing on and its plan says nothing of moves: a person confirms nothing
		// the change does not do
		moves = nil
	case moves.Ready:
		// the bit and the role land in one head, so no base holds the role's new devices with moves off
		settings.AuthFeatures, changed = settings.AuthFeatures|uint32(AuthFeatureAddressMoves), true
	}
	save, err := planSave(edited)
	if err != nil {
		return nil, err
	}
	if changed {
		save.settings = settings
	}
	save.ref = tip
	plan := &TeamRolePlan{Save: save, Moves: moves}
	if previous != nil {
		if plan.Previous, err = teamRoleViewOf(previous, head, state, view); err != nil {
			return nil, err
		}
	}
	if !change.Remove {
		if plan.Role, err = teamRoleViewOf(role, save.Head, state, view); err != nil {
			return nil, err
		}
	}
	settingsBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(settings)
	if err != nil {
		return nil, err
	}
	encoded := binary.BigEndian.AppendUint64([]byte("urnetwork-sidecar-v1/team-role-save\x00"), tip.Version)
	encoded = append(append(encoded, tip.Chain[:]...), save.Digest[:]...)
	plan.Digest = sha256.Sum256(append(encoded, settingsBytes...))
	return plan, nil
}

// Makes the change as the person confirmed its plan: never from MCP, a hook or an unconfirmed call, and only while the
// plan made now is the one with digest. Answers the pin of the base that puts it in force.
func (self *Sidecar) SaveTeamRole(ctx context.Context, change *TeamRoleChange, digest [sha256.Size]byte, origin SidecarActOrigin, subjects *AclWriterSubjects) (*bridge.AuthPin, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	return self.saveOverNewEntries(ctx, func() (*bridge.AuthPin, error) {
		writer, plan, err := self.teamRolePlanAtRef(ctx, change, subjects, false)
		if err != nil {
			return nil, err
		}
		if plan.Digest != digest {
			return nil, fmt.Errorf("%w: the team's rules, roles or addresses changed. Look at the change again", ErrAclSaveUnconfirmed)
		}
		return AclSave(ctx, writer, plan.Save)
	})
}
