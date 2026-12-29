//go:build !ios_extension && !sidecar_http

// What the network's signed access policy gives whom, read whole from one verified state and the head its base names
// (DESIGN-UI TM5 Roles, TM6 A role, TM7 Access rules; DESIGN §7.5, §8.4 to §8.8, §17.4):
//
//	roles      the seven built-in roles of §7.5, then each group: and tag: the policy names. There is no role record yet
//	           (§7.5), so a group and a tag are what a team's own role compiles to, and none carries a range
//	holders    a built-in role's members as the signed rows hold them; a group's people as the policy lists them, each
//	           with whether they are a member and whether the rows in force hold them in the group; and the standing
//	           devices of either. A tag's standing devices, with the selectors that may apply it. No answer of a server
//	           is read: who holds a role is the config's word alone
//	reach      the grants whose src holds a made-up holder of the role alone, judged by AclState's own indexes over the
//	           rows in force: a rule for every member counts for each role, and one that names a person for none
//	rules      the document's grants and requests in its order, or the implicit document's where the network holds none,
//	           each with the id the rules table gives it. The grants a person's approval activated are no rules of the
//	           document and are not listed
//	addresses  the block, how much of its lower half is taken, and each device's address, from the bridge's ledger; none
//	           where the head holds no block or this device cannot open the ledger
//	proposals  every statement waiting for signatures (team_access_proposals.go)
//
// Reading only: nothing is planned, signed or sent. A base whose head this device does not hold is ErrTeamAccessNotHeld
// and never an empty policy, so an app says that it can't tell and not that nothing is allowed. Names, emails, notes
// and selectors are other people's text: the answer goes to the person's own app and is never logged (I-13).

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// No verified state with a base, or its base's head is not on this device or does not read.
	ErrTeamAccessNotHeld = errors.New("team access: this device holds no verified access policy")
	// The network turned on a feature this release lacks, so its newest rules are unread here.
	ErrTeamAccessUpgrade = errors.New("team access: this release does not read the network's newest access policy")
	// The log forked, so no state of it is answered for.
	ErrTeamAccessForked = errors.New("team access: the network's log forked")
)

// What a role is made of.
const (
	TeamAccessRoleBuiltIn = "built_in"
	TeamAccessRoleGroup   = "group"
	TeamAccessRoleTag     = "tag"
	// one of the network's own (acl_policy_roles.go)
	TeamAccessRoleOwn = "own"
)

// Which list of the document a rule is in.
const (
	TeamAccessRuleGrant   = "grant"
	TeamAccessRuleRequest = "request"
)

// Why an admitted device may not be used now; empty for one that stands.
const (
	TeamAccessDeviceSuspended = "suspended"
	TeamAccessDeviceParked    = "parked"
	TeamAccessDeviceExpired   = "expired"
)

// One read, all of one state.
type TeamAccess struct {
	// The state's position in the log and its newest entry's time, ms since the epoch: what the answer is as of.
	N      uint64 `json:"n"`
	TimeMs int64  `json:"time_ms"`
	// The head the policy is read from.
	ConfigVersion uint64 `json:"config_version"`
	// False where the network holds no document and the implicit one is in force.
	HasDocument bool                  `json:"has_document"`
	Roles       []*TeamAccessRole     `json:"roles"`
	Rules       []*TeamAccessRule     `json:"rules"`
	Devices     []*TeamAccessDevice   `json:"devices"`
	Addresses   *TeamAccessAddresses  `json:"addresses,omitempty"`
	Proposals   []*TeamAccessProposal `json:"proposals"`
	// §7.9's threshold: how many of the Owners and Admins, Admins, a k of n statement takes.
	SignaturesNeeded int `json:"signatures_needed"`
	Admins           int `json:"admins"`
	// Where the switch for people's own Bot sessions stands (acl_attach_switch.go).
	OwnSessions string `json:"own_sessions"`
	// Where the switch for approving with a computer's own unlock stands (acl_unlock_switch.go), and how many requests rules
	// say otherwise, by a list of proofs of their own.
	ComputerUnlock      AclUnlockState `json:"computer_unlock"`
	ComputerUnlockRules int            `json:"computer_unlock_rules,omitempty"`
	// Whether the network's own roles are turned on (the team_roles feature), and what each lets its people manage, by
	// role id, those without rights left out (config_rights.go).
	OwnRolesOn bool                    `json:"own_roles_on"`
	OwnRoles   []*AclOwnRole           `json:"own_roles,omitempty"`
	RoleRights []*TeamAccessRoleRights `json:"role_rights"`
	// Whether a device's address moves with its role; nil where no role has a range (acl_save_address_moves.go).
	AddressMoves *TeamAddressMovesAnswer `json:"address_moves,omitempty"`
	// The rights this device's person may sign for, an Admin's billing among the ones they can't alone; empty for one who
	// is no Owner or Admin. And those nobody is left to complete a change of.
	MayGiveRights     []string `json:"may_give_rights"`
	RightsNotSignable []string `json:"rights_not_signable,omitempty"`
	// Whether the network has exactly one Owner. If they lose their devices and have no recovery key, nobody can name
	// another (config_owner.go), so a page advises a second.
	OneOwner bool `json:"one_owner,omitempty"`
	// The document's tests, and its other blocks that no page draws, by key (acl_policy_edit_read.go).
	Tests []*TeamAccessTest `json:"tests,omitempty"`
	Kept  []string          `json:"kept,omitempty"`
	Saved *TeamAccessSaved  `json:"saved,omitempty"`
	// The rules this device took as it found them where it started again at a saved state, oldest first, for a person who
	// may change the rules; empty for anybody else (config_rules_taken.go).
	RulesTaken []*ConfigRulesTaken `json:"rules_taken,omitempty"`
}

// What one of the network's own roles lets its people manage.
type TeamAccessRoleRights struct {
	RoleId    Id       `json:"role_id"`
	Rights    []string `json:"rights"`
	MemberIds []Id     `json:"member_ids"`
	// The entry that gave them.
	At uint64 `json:"at"`
}

// One role.
type TeamAccessRole struct {
	// What a question names it by, the policy's own selector but for a built-in one and an own one: built_in:owner,
	// group:design, tag:db, role:<its id>.
	Key  string `json:"key"`
	Kind string `json:"kind"`
	// A built-in role's name in §7.5's table, or the group's or tag's own.
	Name string `json:"name"`
	// Whether a directory keeps the group: SCIM's group:<name>@<domain> (§7.6).
	Directory bool `json:"directory,omitempty"`
	// An own role's id, and the keys of its group and its tag, empty for none: People are its group's, DeviceIds theirs
	// and its tag's, Reach both's.
	RoleId *Id    `json:"role_id,omitempty"`
	Group  string `json:"group,omitempty"`
	Tag    string `json:"tag,omitempty"`
	// The provider's group that an own role or a built-in one follows, empty for none, and whether the log says so too, so
	// that whoever leaves the group loses the role (config_role_follow.go).
	DirectoryGroup string `json:"directory_group,omitempty"`
	Follows        bool   `json:"follows,omitempty"`
	// The part of the block that its devices take their addresses from, <c>.<d>/<n> after the block's first two numbers,
	// empty for none. An own role's or a built-in one's.
	Range  string              `json:"range,omitempty"`
	People []*TeamAccessPerson `json:"people"`
	// Its people's standing devices, or the standing devices that carry the tag, in id order.
	DeviceIds []Id `json:"device_ids"`
	// The selectors a tag's tagOwners entry names, which may apply it.
	Owners []string `json:"owners,omitempty"`
	// a tag's id, 32 lowercase hex characters, as an auth key names it, and whether this device's member owns the tag by
	// the rules in force (AclState.CanApplyTag)
	TagId    string `json:"tag_id,omitempty"`
	MayApply bool   `json:"may_apply,omitempty"`
	// The indexes in TeamAccess.Rules of the grants in force that take a holder of this role alone, ascending.
	Reach []int `json:"reach"`
}

// One person who holds a role.
type TeamAccessPerson struct {
	// Nil for an email the head resolves to no member.
	MemberId *Id `json:"member_id,omitempty"`
	// As the policy writes it; empty for a member no rule or group names by email.
	Email string `json:"email,omitempty"`
	// Whether the signed config holds them as a member.
	Member bool `json:"member"`
	// Whether the rows in force hold them in the role: false for one a group lists who joined after the newest base.
	InForce bool `json:"in_force"`
	// Every address the policy names this member by, where it is more than one.
	Addresses []string `json:"addresses,omitempty"`
	// What they may manage, their built-in role's rights and those the network's own roles give them, and the latter
	// alone (config_rights.go).
	Rights      []string `json:"rights,omitempty"`
	GivenRights []string `json:"given_rights,omitempty"`
}

// One rule of the document.
type TeamAccessRule struct {
	RuleId Id     `json:"rule_id"`
	Kind   string `json:"kind"`
	// Its place in its own list of the document, from 0.
	Index int `json:"index"`
	// The id and note its writer gave it.
	DocumentId string `json:"document_id,omitempty"`
	Note       string `json:"note,omitempty"`
	// Selectors, resources, actions and ports as §8.4 writes them; Ports empty for every port.
	Src   []string `json:"src"`
	Dst   []string `json:"dst"`
	Allow []string `json:"allow"`
	Ports []string `json:"ports,omitempty"`
	Via   []string `json:"via,omitempty"`
	// ms since the epoch, 0 for none, and whether it has passed.
	ExpiresMs int64 `json:"expires_ms,omitempty"`
	Expired   bool  `json:"expired,omitempty"`
	// A request rule's: who decides, how many of them, and the longest a grant under it lasts.
	Approver    []string `json:"approver,omitempty"`
	Approvers   int      `json:"approvers,omitempty"`
	MaxExpiryMs int64    `json:"max_expiry_ms,omitempty"`
	// Its exact source, by which an edit names it, the comment beside it, and its keys that no page draws; empty where
	// the network holds no document.
	Text    string   `json:"text,omitempty"`
	Comment string   `json:"comment,omitempty"`
	Kept    []string `json:"kept,omitempty"`
}

// One admitted device that is not revoked and whose member, where it names one, is still a member.
type TeamAccessDevice struct {
	SidecarId Id `json:"sidecar_id"`
	// Its member; nil for a tagged one, whose live sponsor SponsorId is.
	MemberId  *Id `json:"member_id,omitempty"`
	SponsorId *Id `json:"sponsor_id,omitempty"`
	// Its name in the config, empty for none.
	Name string `json:"name,omitempty"`
	// The keys of the tag roles it carries.
	Tags      []string `json:"tags,omitempty"`
	Ephemeral bool     `json:"ephemeral,omitempty"`
	// Its address in the block, empty for none or one this device cannot read.
	Address string `json:"address,omitempty"`
	State   string `json:"state,omitempty"`
	// The key of the role whose range its address is drawn from, empty for none, and whether the address lies outside it,
	// as one drawn before the range was set does. It says nothing about who has the device.
	RangeRole    string `json:"range_role,omitempty"`
	OutsideRange bool   `json:"outside_range,omitempty"`
	// Whose device let it in, nil for one a recovery key or an auth key did; and whether its person agreed to it: a device
	// that others let in under somebody's name isn't theirs until one of their own confirms it.
	LetInBy *Id  `json:"let_in_by,omitempty"`
	Agreed  bool `json:"agreed,omitempty"`
	// What let it in, by which name of an auth key; nil where the log can't tell.
	LetIn *DeviceLetIn `json:"let_in,omitempty"`
}

// The network's IPv4 block (§17.4).
type TeamAccessAddresses struct {
	Block string `json:"block"`
	// The block's first /24, which no device takes.
	Services string `json:"services"`
	// How many device addresses the block's lower half holds, and how many are held or kept from reuse.
	HostCount int `json:"host_count"`
	Taken     int `json:"taken"`
}

// What a view opens.
type TeamAccessSource struct {
	// A verified state, and the head its base names.
	State *ConfigState
	Head  *ConfigHead
	// The config repo's keys this device holds, for the bridge's ledger and sealed grants; nil opens none.
	RepoKeyAt func(generation uint64) *EvsRepoKey
	// This device, whose standing on each waiting statement the read answers; zero for none.
	SidecarId Id
	Now       time.Time
}

// One source opened: the policy with its tables, and the rows in force with a made-up holder of each role added. Never
// changed once opened, so safe for concurrent use.
type TeamAccessView struct {
	source   *TeamAccessSource
	compiler *aclCompiler
	// the rows in force
	acl *AclState
	// the document's grants, then its requests
	rules []*TeamAccessRule
	roles []*TeamAccessRole
	// by role key, over probed
	holders map[string]AclSubject
	probed  *AclState
	nowMs   int64
}

// Opens source, or ErrTeamAccessNotHeld.
func NewTeamAccessView(source *TeamAccessSource) (*TeamAccessView, error) {
	if source == nil || source.State == nil || source.State.Base() == nil || source.Head == nil {
		return nil, ErrTeamAccessNotHeld
	}
	acl, err := source.State.Acl()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTeamAccessNotHeld, err)
	}
	input, err := NewAclCompileInput(source.Head, ConfigCompileRowsOf(source.State))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTeamAccessNotHeld, err)
	}
	// its document, tables and local policy; what is in force is the state's rows, never this compile's
	compiler, err := newAclCompiler(input)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTeamAccessNotHeld, err)
	}
	self := &TeamAccessView{source: source, compiler: compiler, acl: acl, holders: map[string]AclSubject{}, nowMs: source.Now.UnixMilli()}
	if err := self.openRules(); err != nil {
		return nil, err
	}
	self.openRoles()
	if err := self.probe(); err != nil {
		return nil, err
	}
	self.openOwnRoles()
	return self, nil
}

// The document's rules in its order.
func (self *TeamAccessView) openRules() error {
	policy := self.compiler.policy
	keys, err := AclPolicyRuleKeys(policy)
	if err != nil {
		return err
	}
	ruleIds := make([]Id, 0, len(keys))
	for i, key := range keys {
		ruleId, err := self.compiler.ruleId(key, uint32(i))
		if err != nil {
			return err
		}
		ruleIds = append(ruleIds, ruleId)
	}
	for i := range policy.Grants {
		grant := &policy.Grants[i]
		rule := &TeamAccessRule{
			RuleId: ruleIds[i], Kind: TeamAccessRuleGrant, Index: i, DocumentId: grant.Id, Note: grant.Note,
			Src: teamAccessTexts(grant.Src, AclSelector.String), Dst: teamAccessTexts(grant.Dst, AclResource.String),
			Allow: teamAccessTexts(grant.Allow, aclActionName), Ports: teamAccessTexts(grant.Ip, aclPortRangeCanonical),
			Via: teamAccessTexts(grant.Via, AclSelector.String),
		}
		if !grant.Expires.IsZero() {
			rule.ExpiresMs = grant.Expires.UnixMilli()
			rule.Expired = rule.ExpiresMs <= self.nowMs
		}
		self.rules = append(self.rules, rule)
	}
	for i := range policy.Requests {
		request := &policy.Requests[i]
		self.rules = append(self.rules, &TeamAccessRule{
			RuleId: ruleIds[len(policy.Grants)+i], Kind: TeamAccessRuleRequest, Index: i, DocumentId: request.Id, Note: request.Note,
			Src: teamAccessTexts(request.Src, AclSelector.String), Dst: teamAccessTexts(request.Dst, AclResource.String),
			Allow: teamAccessTexts(request.Allow, aclActionName), Approver: teamAccessTexts(request.Approver, AclSelector.String),
			Approvers: int(request.Approvers), MaxExpiryMs: request.MaxExpiry.Milliseconds(),
		})
	}
	return nil
}

// The text of each value, in order, nil for none.
func teamAccessTexts[T any](values []T, text func(T) string) []string {
	var texts []string
	for _, value := range values {
		texts = append(texts, text(value))
	}
	return texts
}

// The grants of the document that compile to a rule, as indexes in rules, ascending: more than one for identical ones,
// none for a rule that is not the document's.
func (self *TeamAccessView) grantsOf(ruleId []byte) []int {
	indexes := []int{}
	for i, rule := range self.rules {
		if rule.Kind == TeamAccessRuleGrant && bytes.Equal(rule.RuleId.Bytes(), ruleId) {
			indexes = append(indexes, i)
		}
	}
	return indexes
}

// The roles and who holds each: §7.5's in its table's order, then the document's groups, then its tags, by name.
func (self *TeamAccessView) openRoles() {
	memberDevices, tagDevices := self.standingDevices()
	self.openBuiltInRoles(memberDevices)
	self.openGroups(memberDevices)
	self.openTags(tagDevices)
}

// The standing devices by member, and by tag's atom, in id order.
func (self *TeamAccessView) standingDevices() (map[Id][]Id, map[Id][]Id) {
	state := self.source.State
	memberDevices := map[Id][]Id{}
	tagDevices := map[Id][]Id{}
	for _, sidecarId := range state.SidecarIds() {
		row, standing := state.standingSidecar(sidecarId, self.nowMs)
		if !standing || state.Suspended(sidecarId) {
			continue
		}
		if memberId, untagged := configRowMember(row); untagged {
			memberDevices[memberId] = append(memberDevices[memberId], sidecarId)
			continue
		}
		for _, tagBytes := range row.GetTagIds() {
			if tagId, err := IdFromBytes(tagBytes); err == nil {
				tagDevices[tagId] = append(tagDevices[tagId], sidecarId)
			}
		}
	}
	return memberDevices, tagDevices
}

// §7.5's roles with the members the signed rows give each.
func (self *TeamAccessView) openBuiltInRoles(memberDevices map[Id][]Id) {
	state := self.source.State
	emails := map[Id]string{}
	for email, memberId := range self.compiler.memberIds {
		if held, found := emails[memberId]; !found || email < held {
			emails[memberId] = email
		}
	}
	for _, builtIn := range teamAccessBuiltInRoles {
		role := &TeamAccessRole{Key: TeamAccessRoleBuiltIn + ":" + builtIn.name, Kind: TeamAccessRoleBuiltIn, Name: builtIn.name}
		for _, memberId := range state.MemberIds() {
			if state.Member(memberId).GetRole() == builtIn.role {
				person := &TeamAccessPerson{MemberId: &memberId, Email: emails[memberId], Member: true, InForce: true,
					Rights: state.Rights(memberId).Names(), GivenRights: state.GivenRights(memberId).Names()}
				if addresses := self.memberAddresses(memberId); 1 < len(addresses) {
					person.Addresses = addresses
				}
				role.People = append(role.People, person)
			}
		}
		self.addRole(role, memberDevices)
	}
}

// Takes a role of people, its devices theirs who are in force.
func (self *TeamAccessView) addRole(role *TeamAccessRole, memberDevices map[Id][]Id) {
	role.People = append([]*TeamAccessPerson{}, role.People...)
	role.DeviceIds = append([]Id{}, role.DeviceIds...)
	for _, person := range role.People {
		if person.InForce {
			role.DeviceIds = append(role.DeviceIds, memberDevices[*person.MemberId]...)
		}
	}
	slices.SortFunc(role.DeviceIds, Id.Cmp)
	self.roles = append(self.roles, role)
}

// The document's groups with the people its groups block lists, and those a directory keeps that no entry defines,
// whose people the config does not hold.
func (self *TeamAccessView) openGroups(memberDevices map[Id][]Id) {
	state := self.source.State
	atomMembers := map[Id][][]byte{}
	for _, atom := range self.acl.Rows().GetAtoms() {
		if atomId, err := IdFromBytes(atom.GetAtom()); err == nil {
			atomMembers[atomId] = atom.GetMemberIds()
		}
	}
	people := map[string][]*TeamAccessPerson{}
	for name := range self.compiler.groupIds {
		people[name] = nil
	}
	for i := range self.compiler.policy.Groups {
		entry := &self.compiler.policy.Groups[i]
		name := entry.Group.Name
		held := people[name]
		for _, user := range entry.Members {
			if slices.ContainsFunc(held, func(person *TeamAccessPerson) bool { return person.Email == user.Name }) {
				continue
			}
			person := &TeamAccessPerson{Email: user.Name}
			if memberId, found := self.compiler.memberIds[user.Name]; found {
				person.MemberId = &memberId
				person.Member = state.Member(memberId) != nil
				person.InForce = person.Member && slices.ContainsFunc(atomMembers[self.compiler.groupIds[name]], func(memberBytes []byte) bool {
					return bytes.Equal(memberBytes, memberId.Bytes())
				})
			}
			held = append(held, person)
		}
		people[name] = held
	}
	for _, name := range teamAccessSortedNames(people) {
		slices.SortFunc(people[name], func(a *TeamAccessPerson, b *TeamAccessPerson) int { return cmp.Compare(a.Email, b.Email) })
		self.addRole(&TeamAccessRole{Key: AclSelector{Kind: AclSelectorGroup, Name: name}.String(), Kind: TeamAccessRoleGroup, Name: name,
			Directory: strings.Contains(name, "@"), People: people[name]}, memberDevices)
	}
}

// The tags the head's table holds, with the devices that carry each and who may apply it.
func (self *TeamAccessView) openTags(tagDevices map[Id][]Id) {
	for _, name := range teamAccessSortedNames(self.compiler.tagIds) {
		role := &TeamAccessRole{Key: AclSelector{Kind: AclSelectorTag, Name: name}.String(), Kind: TeamAccessRoleTag, Name: name,
			DeviceIds: tagDevices[self.compiler.tagIds[name]], TagId: hex.EncodeToString(self.compiler.tagIds[name].Bytes()),
			MayApply: self.acl.CanApplyTag(self.source.SidecarId, self.compiler.tagIds[name])}
		for i := range self.compiler.policy.TagOwners {
			if entry := &self.compiler.policy.TagOwners[i]; entry.Tag.Name == name {
				role.Owners = append(role.Owners, teamAccessTexts(entry.Owners, AclSelector.String)...)
			}
		}
		self.addRole(role, nil)
	}
}

// The network's own roles after the built-in ones, in the document's order, each its group's and its tag's together, and
// the ranges. A question about one asks for its group's holder, or for its tag's where it has no group.
func (self *TeamAccessView) openOwnRoles() {
	byKey := map[string]*TeamAccessRole{}
	for _, role := range self.roles {
		byKey[role.Key] = role
	}
	own := []*TeamAccessRole{}
	for _, entry := range self.compiler.policy.Roles {
		if entry.BuiltIn != "" {
			if role := byKey[TeamAccessRoleBuiltIn+":"+entry.BuiltIn]; role != nil {
				role.Range, role.DirectoryGroup = entry.Range, entry.Directory
				role.Follows = self.source.State.RoleFollowsGroup(ConfigFollowRole{BuiltIn: aclRoleBuiltIns[entry.BuiltIn]}, entry.Directory)
			}
			continue
		}
		roleId := entry.Id
		role := &TeamAccessRole{Key: teamAccessOwnRoleKey(roleId), Kind: TeamAccessRoleOwn, Name: entry.Name, RoleId: &roleId, Group: entry.Group, Tag: entry.Tag,
			DirectoryGroup: entry.Directory, Follows: self.source.State.RoleFollowsGroup(ConfigFollowRole{RoleId: roleId}, entry.Directory),
			Range: entry.Range, People: []*TeamAccessPerson{}, DeviceIds: []Id{}, Reach: []int{}}
		for _, key := range []string{entry.Group, entry.Tag} {
			part := byKey[key]
			if part == nil {
				continue
			}
			role.People = append(role.People, part.People...)
			role.DeviceIds = append(role.DeviceIds, part.DeviceIds...)
			role.Reach = append(role.Reach, part.Reach...)
			if _, found := self.holders[role.Key]; !found {
				self.holders[role.Key] = self.holders[key]
			}
		}
		slices.SortFunc(role.DeviceIds, Id.Cmp)
		slices.Sort(role.Reach)
		role.DeviceIds, role.Reach = slices.Compact(role.DeviceIds), slices.Compact(role.Reach)
		own = append(own, role)
	}
	self.roles = slices.Insert(self.roles, len(teamAccessBuiltInRoles), own...)
}

// The provider's group that the policy says a role follows, "" for none.
func (self *TeamAccessView) followedGroup(role ConfigFollowRole) string {
	for _, held := range self.roles {
		if role.BuiltIn != bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED && held.Kind == TeamAccessRoleBuiltIn && held.Name == teamAccessRoleName(role.BuiltIn) ||
			role.BuiltIn == bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED && held.RoleId != nil && *held.RoleId == role.RoleId {
			return held.DirectoryGroup
		}
	}
	return ""
}

// The key under which a role's own access is listed.
func teamAccessOwnRoleKey(roleId Id) string {
	return teamAccessOwnRolePrefix + roleId.String()
}

// A role's key by its entry in the policy: an own one's, or a built-in one's.
func (self *AclOwnRole) key() string {
	if self.BuiltIn != "" {
		return TeamAccessRoleBuiltIn + ":" + self.BuiltIn
	}
	return teamAccessOwnRoleKey(self.Id)
}

const teamAccessOwnRolePrefix = "role:"

// A tag role's key by its atom, empty for a tag the head's table does not hold.
func (self *TeamAccessView) tagKey(tagBytes []byte) string {
	for name, tagId := range self.compiler.tagIds {
		if bytes.Equal(tagId.Bytes(), tagBytes) {
			return AclSelector{Kind: AclSelectorTag, Name: name}.String()
		}
	}
	return ""
}

// A table's names in order.
func teamAccessSortedNames[T any](table map[string]T) []string {
	names := make([]string, 0, len(table))
	for name := range table {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// Adds a made-up holder of each role to a copy of the rows in force and reads which grants take it: a new device of a
// new member who holds the built-in role, or who is a plain member in the group, or a new device under the tag with no
// sponsor. None holds anything else, so no rule for a person, a device or another role counts.
func (self *TeamAccessView) probe() error {
	probes := newAclTestProbeView(self.source.State)
	rows := proto.Clone(self.acl.Rows()).(*protocol.AclRows)
	for i, role := range self.roles {
		label := "team access " + role.Key
		switch role.Kind {
		case TeamAccessRoleBuiltIn:
			self.holders[role.Key] = probes.memberDevice(label, probes.member(label, teamAccessBuiltInRoles[i].role), false)
		case TeamAccessRoleGroup:
			memberId := probes.member(label, bridge.MemberRole_MEMBER_ROLE_MEMBER)
			groupId := self.compiler.groupIds[role.Name]
			// a group no rule in force names has no atom, and its people no reach by it
			for _, atom := range rows.GetAtoms() {
				if bytes.Equal(atom.GetAtom(), groupId.Bytes()) {
					atom.MemberIds = append(atom.MemberIds, memberId.Bytes())
					aclSortAtom(atom)
				}
			}
			self.holders[role.Key] = probes.memberDevice(label, memberId, false)
		case TeamAccessRoleTag:
			self.holders[role.Key] = probes.tagged(label, []Id{self.compiler.tagIds[role.Name]}, Id{})
		}
	}
	probed, err := NewAclState(rows, probes)
	if err != nil {
		return err
	}
	self.probed = probed
	for _, role := range self.roles {
		holder := probed.sidecarState(self.holders[role.Key].Id)
		if holder == nil {
			return fmt.Errorf("team access: no holder stands for a %s role", role.Kind)
		}
		role.Reach = []int{}
		for i := range probed.rules {
			if rule := &probed.rules[i]; rule.activeAt(self.nowMs) && holder.srcRules.has(rule.index) {
				role.Reach = append(role.Reach, self.grantsOf(rule.row.GetRuleId())...)
			}
		}
		slices.Sort(role.Reach)
	}
	return nil
}

// The whole read.
func (self *TeamAccessView) Access() *TeamAccess {
	state := self.source.State
	plan := self.addressPlan()
	access := &TeamAccess{
		N: state.Pin().GetVersion(), TimeMs: state.TimeMs(), ConfigVersion: state.Base().GetConfigVersion(),
		HasDocument: self.acl.HasDocument(), Saved: teamAccessSaved(state), Roles: self.roles, Rules: self.rules, Devices: self.devices(plan), Proposals: self.proposals(),
	}
	access.SignaturesNeeded, access.Admins = state.Threshold()
	self.rights(access)
	document := self.compiler.policy
	if !access.HasDocument {
		document = nil
	}
	access.OwnSessions = aclAttachState(document, state.AuthFeatureOn(AuthFeatureEnclaves))
	access.ComputerUnlock, access.ComputerUnlockRules = document.unlockStands()
	if plan != nil {
		block := plan.block.netip()
		access.Addresses = &TeamAccessAddresses{Block: block.String(), Services: netip.PrefixFrom(block.Addr(), 24).String(),
			HostCount: bridgeLowerHostCount, Taken: plan.ledger.LowerTakenCount()}
	}
	return access
}

// The rights the network's own roles give, and who may give them.
func (self *TeamAccessView) rights(access *TeamAccess) {
	state := self.source.State
	access.OwnRolesOn = state.AuthFeatureOn(AuthFeatureTeamRoles)
	access.RoleRights, access.MayGiveRights = []*TeamAccessRoleRights{}, []string{}
	for _, role := range self.compiler.policy.Roles {
		if role.BuiltIn == "" {
			access.OwnRoles = append(access.OwnRoles, role)
		}
	}
	for _, row := range state.RoleRights() {
		if row.GetRights() == 0 {
			continue
		}
		role := &TeamAccessRoleRights{RoleId: configIdOrZero(row.GetRoleId()), Rights: MemberRights(row.GetRights()).Names(), At: row.GetAt()}
		for _, memberBytes := range row.GetMemberIds() {
			role.MemberIds = append(role.MemberIds, configIdOrZero(memberBytes))
		}
		access.RoleRights = append(access.RoleRights, role)
	}
	owners := 0
	for _, member := range state.members {
		if member.GetRole() == bridge.MemberRole_MEMBER_ROLE_OWNER {
			owners += 1
		}
	}
	access.OneOwner = owners == 1
	timeMs := max(state.TimeMs(), self.nowMs)
	memberId, untagged := configRowMember(state.SidecarRow(self.source.SidecarId))
	if role := state.Member(memberId).GetRole(); untagged && configAdminSignerRole(role) {
		// an Admin may begin a change of billing, which an Owner completes
		access.MayGiveRights = MemberRightsKnown.Names()
	}
	if !state.ownerLeft(nil, timeMs) {
		access.RightsNotSignable = MemberRightBilling.Names()
	}
}

// The block with its addresses, nil where the head holds none or this device cannot open the ledger.
func (self *TeamAccessView) addressPlan() *BridgeAddressPlan {
	block, err := readBridgeBlockInForce(self.source.Head, self.source.State)
	if err != nil || block == nil {
		return nil
	}
	rows, err := NewBridgeLedgerHeadRows(self.source.Head, nil)
	if err != nil {
		return nil
	}
	ledger, err := OpenBridgeLedger(rows, &BridgeLedgerReader{State: self.source.State, RepoKeyAt: self.source.RepoKeyAt})
	if err != nil {
		return nil
	}
	plan, err := NewBridgeAddressPlan(block, ledger)
	if err != nil {
		return nil
	}
	return plan
}

// The devices the state holds and has not revoked, in id order.
func (self *TeamAccessView) devices(plan *BridgeAddressPlan) []*TeamAccessDevice {
	state := self.source.State
	names := map[Id]string{}
	// a name is for people, so a table that does not read leaves the devices without one
	if table, err := self.source.Head.Names(); err == nil {
		if resolved, err := ConfigNames(table, state.Rows().GetSidecars(), state.TeamScopeLabels()); err == nil {
			names = resolved
		}
	}
	devices, letIn := []*TeamAccessDevice{}, state.deviceLetIns(self.source.Head, self.nowMs)
	for _, sidecarId := range state.SidecarIds() {
		row := state.sidecars[sidecarId]
		if row.GetRevokedAt() != 0 {
			continue
		}
		device := &TeamAccessDevice{SidecarId: sidecarId, Name: names[sidecarId], Ephemeral: row.GetEphemeral(), LetIn: letIn(row)}
		if memberId, untagged := configRowMember(row); untagged {
			if state.Member(memberId) == nil {
				continue
			}
			device.MemberId = &memberId
			device.LetInBy, device.Agreed = configIdOrNil(row.GetSponsor()), self.acl.ConsentedFor(sidecarId, memberId)
		}
		for _, tagBytes := range row.GetTagIds() {
			if key := self.tagKey(tagBytes); key != "" {
				device.Tags = append(device.Tags, key)
			}
		}
		slices.Sort(device.Tags)
		if sponsorId, found := state.Sponsor(sidecarId); found {
			device.SponsorId = &sponsorId
		}
		switch {
		case row.GetNotAfter() != 0 && row.GetNotAfter() <= self.nowMs:
			device.State = TeamAccessDeviceExpired
		case state.Parked(sidecarId):
			device.State = TeamAccessDeviceParked
		case state.Suspended(sidecarId):
			device.State = TeamAccessDeviceSuspended
		}
		if plan != nil {
			if address, found := plan.Address(sidecarId); found {
				device.Address = bridgeAddressOf(address).String()
				if role := aclRoleOfDevice(state, self.compiler.local.Roles, sidecarId); role != nil {
					device.RangeRole, device.OutsideRange = role.key(), !role.hosts.has(address&0xffff)
				}
			}
		}
		devices = append(devices, device)
	}
	return devices
}

// This network's newest verified state and its base's head as this device holds them, opened with no network. Each read
// opens them anew, so no answer is older than the state it names.
func (self *Sidecar) teamAccessView() (*TeamAccessView, error) {
	authority, ok := self.authority().(*ConfigAuthority)
	if !ok || authority.client == nil {
		return nil, ErrTeamAccessNotHeld
	}
	if stop := authority.client.Fork(); stop != nil {
		switch {
		case !stop.Held():
			return nil, ErrTeamAccessForked
		case stop.Rederiving:
			// the log is being read again after an update, which ends by itself
			return nil, ErrTeamAccessNotHeld
		}
		return nil, ErrTeamAccessUpgrade
	}
	state, head, held := self.computeConfigHead()
	if !held {
		return nil, ErrTeamAccessNotHeld
	}
	source := &TeamAccessSource{State: state, Head: head, RepoKeyAt: self.aclRepoKeyAt(), Now: self.clock.Now()}
	if identity := self.Identity(); identity != nil {
		source.SidecarId = identity.SidecarId
	}
	return NewTeamAccessView(source)
}

// Who holds which role, what each reaches, the rules, the addresses and what waits for signatures, at this device's
// newest verified state (the file's comment). It reads what the device holds, so it answers offline, as of that state's
// time.
func (self *Sidecar) TeamAccess() (*TeamAccess, error) {
	view, err := self.teamAccessView()
	if err != nil {
		return nil, err
	}
	access := view.Access()
	if self.seesRulesTaken(view.source.State) {
		access.RulesTaken = self.authority().(*ConfigAuthority).client.RulesTaken()
	}
	document, err := view.source.Head.ReadFile(ConfigHeadPolicyPath)
	if err != nil {
		return nil, err
	}
	if err := access.openSource(document); err != nil {
		return nil, err
	}
	if len(aclRoleRangesOf(view.compiler.local.Roles)) != 0 {
		access.AddressMoves = teamAddressMovesAt(view.source.State, self.authFeatureCore(), self.authFeatureSidecarId(), AuthFeaturesImplemented()).Answer()
	}
	return access, nil
}

// Whether this device's person may change the access rules, which is who hears that a start took them as it found them.
func (self *Sidecar) seesRulesTaken(state *ConfigState) bool {
	identity := self.Identity()
	if identity == nil {
		return false
	}
	memberId, untagged := configRowMember(state.SidecarRow(identity.SidecarId))
	return untagged && state.Rights(memberId).Has(MemberRightPolicy)
}

// Forgets the rules taken up to that config version, which the person has looked at. ErrAclPolicyRole for a person who may
// not change the rules, and ErrSidecarActMode for any origin but their own confirmation.
func (self *Sidecar) SeeRulesTaken(ctx context.Context, version uint64, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActMode
	}
	authority, ok := self.authority().(*ConfigAuthority)
	if !ok || authority.client == nil || authority.client.State() == nil {
		return ErrTeamAccessNotHeld
	}
	if !self.seesRulesTaken(authority.client.State()) {
		return ErrAclPolicyRole
	}
	return authority.client.SeeRulesTaken(ctx, version)
}

// TeamAccess with the keys that each waiting removal or role change may take along and the paid seat it lacks
// (config_member_cosign.go), for the person who decides whether to sign it. It looks only where such a change waits, a
// moment in all.
func (self *Sidecar) ReadTeamAccess(ctx context.Context) (*TeamAccess, error) {
	access, err := self.TeamAccess()
	if err != nil || !slices.ContainsFunc(access.Proposals, func(proposal *TeamAccessProposal) bool { return proposal.takesKeys() || proposal.takesSeat() }) {
		return access, err
	}
	proposals, err := self.ReadMemberProposals(ctx)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		// without the state that this lacks nothing can be signed either, and the rest of the answer still stands
		return access, nil
	}
	access.nameLostKeys(proposals)
	access.nameLackingSeats(proposals)
	return access, nil
}

// Gives each waiting change what was read that it may take along.
func (self *TeamAccess) nameLostKeys(proposals []*MemberProposal) {
	for _, read := range proposals {
		for _, proposal := range self.Proposals {
			if proposal.ProposalId == hex.EncodeToString(read.ProposalId) && len(read.Inboxes) != 0 {
				proposal.Inboxes = InboxKeysAnswersOf(read.Inboxes)
			}
		}
	}
}

// Gives each waiting change what was read that refuses it for want of a paid seat.
func (self *TeamAccess) nameLackingSeats(proposals []*MemberProposal) {
	for _, read := range proposals {
		for _, proposal := range self.Proposals {
			if proposal.ProposalId == hex.EncodeToString(read.ProposalId) {
				proposal.Seats = TeamSeatsAnswerOf(read.Seats)
			}
		}
	}
}
