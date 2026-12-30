//go:build !ios_extension && !sidecar_http

// What a policy that is about to be saved gives and takes, compared with the rules in force (DESIGN-UI TM7; owner
// decision 1286): the people and devices that gain or lose something, and what the person should think of twice.
//
//	who       each device that may be used now, by its own atoms, over both policies' compiled rows, so what is said is
//	          what every gate would answer. All of a person's devices read as the person
//	what      the devices they reach, and by which ports; the devices they reach other networks through; their own
//	          devices; and everything else a rule names, as it writes it: a socket, a repo, a mail address, a model
//	asks      what they may ask for, by the requests rules
//	grouped   devices that the same rules name are one class on each side, so the work is over classes and not over pairs
//	          of devices. People who gain or lose the same are one effect
//	limits    a rule that a wider one of the same kind covers changes nothing. A person's own devices, which rules for
//	          people's own devices and rules that name them both open, change only by what neither kind opened before or
//	          neither opens after. What an approval activated counts as it stands in the rows, by the ports that its
//	          sealed detail names (acl_grant_route.go). Where the detail doesn't open here, they aren't known: the grant
//	          hides nothing that a rule gives beside it, and its end is told
//
// The warnings rest on the same comparison. None forbids a save: who may change the rules is their role's, which no rule
// gives or takes (§7.5), so a person who locks themselves out of every device can still change the rules back.
//
// Reading only, and safe for concurrent use.

package sidecar

import (
	"cmp"
	"encoding/binary"
	"encoding/hex"
	"math/bits"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What an effect is about (AclPolicyEffect.Kind).
const (
	// ToMembers' and ToDevices' devices, by Ports
	AclPolicyEffectReach = "reach"
	// other networks, through those devices
	AclPolicyEffectRoute = "route"
	// each their own devices, by Ports
	AclPolicyEffectOwn = "own"
	// each through their own devices to other networks
	AclPolicyEffectOwnRoute = "own_route"
	// what To names, by Actions
	AclPolicyEffectResource = "resource"
	// asking for what To names, by Actions
	AclPolicyEffectAsk = "ask"
	// owning the tag that To names: letting devices in as it, and delegating for them
	AclPolicyEffectTag = "tag"
	// approving what others ask for: what To names, by Actions
	AclPolicyEffectApprove = "approve"
	// approving what they ask for themselves: what To names, by Actions. Nobody else has to say yes. A tagged device's
	// sponsor says it
	AclPolicyEffectApproveOwn = "approve_own"
)

// What the person should think of twice (AclPolicyWarning.Id).
const (
	// the person who saves loses something they have
	AclPolicyWarnYou = "you_lose"
	// no Owner, Admin or Network admin reaches the devices any more that one of them did
	AclPolicyWarnAdmins = "admins_lose"
	// no rule is left that is in force
	AclPolicyWarnNobody = "no_rules"
	// people reach their own devices no more
	AclPolicyWarnOwn = "own_devices"
	// somebody outside the network gets something
	AclPolicyWarnOutside = "outside"
	// everybody in the network gets to every device
	AclPolicyWarnEveryone = "everyone"
	// a rule lets people ask, and nobody can approve
	AclPolicyWarnApprover = "nobody_approves"
	// people get a role that follows a group at the sign-in provider, which Texts names: whoever of them has left the group
	// loses the role again
	AclPolicyWarnFollows = "follows_group"
)

// The warnings that a person answers with a yes of its own before the save.
var aclPolicyWarnsHard = []string{AclPolicyWarnYou, AclPolicyWarnAdmins, AclPolicyWarnNobody}

// Something of a save that the person should think of twice.
type AclPolicyWarning struct {
	// an AclPolicyWarn* value
	Id string `json:"id"`
	// asks for a yes of its own
	Hard bool `json:"hard,omitempty"`
	// whom or what it is about
	Members []Id     `json:"members,omitempty"`
	Devices []Id     `json:"devices,omitempty"`
	Texts   []string `json:"texts,omitempty"`
}

// The most effects an answer holds. A page says how many there are in all.
const aclPolicyEffectMaxCount = 200

// One policy as the comparison reads it: its rows' state, and its document with the ports that no row carries.
type aclPolicyEffectSide struct {
	acl    *AclState
	local  *AclLocalPolicy
	policy *AclPolicy
	// by rule index: its number among both sides' rules, and what it names beside devices
	numbers []int
	keys    [][]aclPolicyEffectKey
	// by number: what an approval activated
	grants map[int]*aclPolicyEffectGrant
	asks   []aclPolicyEffectAsk
	// what devices may ask for, by their atoms
	asked map[string]aclPolicyEffectAsked
	// the owners of each tag
	tags []aclPolicyEffectPower
}

// What an approval activated opens between devices.
type aclPolicyEffectGrant struct {
	// a dial's ports, each at its device, or every port where its action sealed no detail
	dials    aclGrantDialPorts
	allPorts bool
	// a route's ranges and ports, nil for one that reaches nothing
	route *AclLocalRule
	// the sealed detail doesn't open here, or not as a route
	unread      bool
	routeUnread bool
}

// Reads what rule, which an approval activated, opens.
func newAclPolicyEffectGrant(rule *aclRule, details AclGrantDetails) *aclPolicyEffectGrant {
	detail, unread := aclOpenGrantDetail(rule.row.GetRuleId(), rule.portsLimited, details)
	if detail == nil {
		return &aclPolicyEffectGrant{allPorts: unread == aclGrantRouteUnreadUnsealed, unread: unread != aclGrantRouteUnreadUnsealed}
	}
	grant := &aclPolicyEffectGrant{dials: aclGrantDialPortsOf(detail)}
	if rule.allows(protocol.AclAction_ACL_ACTION_ROUTE) {
		grant.route, _ = aclGrantRouteOfDetail(detail)
		grant.routeUnread = grant.route == nil
	}
	return grant
}

// What rule, which an approval activated, names beside devices to dial or to route through, as a document writes it. A
// socket that isn't public has the token path of its name, as the approval has it. An approval for mail opens no address
// on a device (AclEngine.AllowAlias), so it's none of these. labels are the repos that have one.
func (self *aclPolicyEffectGrant) keys(rule *aclRule, labels []string, labelRepoIds map[string]Id) []aclPolicyEffectKey {
	resources, ports := []AclResource{}, []AclPortRange(nil)
	for _, sidecarId := range rule.sidecarTargets {
		resources = append(resources, AclResource{Kind: AclResourceSubject, Subject: AclSelector{Kind: AclSelectorSidecar, Id: sidecarId}})
	}
	for _, clientId := range rule.clientTargets {
		resources = append(resources, AclResource{Kind: AclResourceSubject, Subject: AclSelector{Kind: AclSelectorClient, Id: clientId}})
	}
	for _, repoId := range rule.repoTargets {
		resource := AclResource{Kind: AclResourceRepo, RepoId: repoId}
		if at := slices.IndexFunc(labels, func(label string) bool { return labelRepoIds[label] == repoId }); 0 <= at {
			resource = AclResource{Kind: AclResourceRepo, Name: labels[at]}
		}
		resources = append(resources, resource)
	}
	for _, name := range rule.publicNames {
		kind := AclResourceDns
		if strings.Contains(name, "/") {
			kind = AclResourceSocket
		}
		resources = append(resources, AclResource{Kind: kind, Name: name})
	}
	for _, socket := range rule.sockets {
		for _, tokenPath := range socket.tokenPaths {
			resources = append(resources, AclResource{Kind: AclResourceSocket, Name: hex.EncodeToString(tokenPath)})
		}
	}
	if self.route != nil {
		ports = self.route.Ports
		for _, cidr := range self.route.Cidrs {
			resources = append(resources, AclResource{Kind: AclResourceIp, Cidr: cidr})
		}
	}
	keys := aclPolicyEffectKeys(resources, aclGrantsActions(rule.row.GetActions()), ports, false)
	if len(rule.row.GetAgentId()) != 0 || rule.row.GetAgentLevel() != 0 || rule.row.GetSpendLimitNanoUsd() != 0 {
		for i := range keys {
			keys[i].part = string(rule.row.GetRuleId())
		}
	}
	return keys
}

// What people may do by who they are and with no device: keys of one tag or one request rule.
type aclPolicyEffectPower struct {
	memberIds []Id
	keys      []aclPolicyEffectKey
}

// What a rule names beside devices, one action of it.
type aclPolicyEffectKey struct {
	resource AclResource
	text     string
	action   string
	ports    string
	// the id of an approval that gave only a part of it, one agent's terms: it takes in nothing else
	part string
}

// One rule that lets people ask, as the comparison reads it.
type aclPolicyEffectAsk struct {
	row *protocol.AclRequestRule
	// its approvers, with what they approve
	power aclPolicyEffectPower
	// who asks approves it too
	own bool
}

// What a device may ask for, and the part of it that needs nobody else's yes.
type aclPolicyEffectAsked struct {
	keys []aclPolicyEffectKey
	own  []aclPolicyEffectKey
}

// The actions that mean something on a kind of resource. A rule's others there compile to nothing.
var aclPolicyResourceActions = map[AclResourceKind][]protocol.AclAction{
	AclResourceSubject: {protocol.AclAction_ACL_ACTION_DIAL, protocol.AclAction_ACL_ACTION_ROUTE, protocol.AclAction_ACL_ACTION_SSH,
		protocol.AclAction_ACL_ACTION_ATTACH},
	AclResourceSocket: {protocol.AclAction_ACL_ACTION_DIAL, protocol.AclAction_ACL_ACTION_LISTEN},
	AclResourceIp:     {protocol.AclAction_ACL_ACTION_ROUTE},
	AclResourceRepo: {protocol.AclAction_ACL_ACTION_READ, protocol.AclAction_ACL_ACTION_WRITE, protocol.AclAction_ACL_ACTION_ADMIN,
		protocol.AclAction_ACL_ACTION_DEPOSIT},
	AclResourceRepoKind: {protocol.AclAction_ACL_ACTION_DEPOSIT},
	AclResourceDns:      {protocol.AclAction_ACL_ACTION_PUBLISH},
	AclResourceMail:     {protocol.AclAction_ACL_ACTION_SEND, protocol.AclAction_ACL_ACTION_LISTEN},
}

// The keys of a rule's resources. A dial or a route to devices is none in a grant: the comparison of devices has those.
func aclPolicyEffectKeys(resources []AclResource, actions []protocol.AclAction, ports []AclPortRange, ask bool) []aclPolicyEffectKey {
	keys := []aclPolicyEffectKey{}
	portsText := strings.Join(aclSortedTexts(ports, aclPortRangeCanonical), " ")
	for _, resource := range resources {
		means := aclPolicyResourceActions[resource.Kind]
		for _, action := range actions {
			reach := action == protocol.AclAction_ACL_ACTION_DIAL || action == protocol.AclAction_ACL_ACTION_ROUTE
			switch {
			case means != nil && !slices.Contains(means, action):
				continue
			case !ask && reach && (resource.Kind == AclResourceSubject || resource.Kind == AclResourceAll && action == protocol.AclAction_ACL_ACTION_DIAL):
				continue
			}
			key := aclPolicyEffectKey{resource: resource, text: resource.String(), action: aclActionName(action)}
			if resource.Kind == AclResourceIp || resource.Kind == AclResourceListener {
				key.ports = portsText
			}
			if !slices.Contains(keys, key) {
				keys = append(keys, key)
			}
		}
	}
	return keys
}

// Whether what held names takes in all of key.
func (self aclPolicyEffectKey) covers(key aclPolicyEffectKey) bool {
	if self.part != "" || self.action != key.action || self.ports != "" && self.ports != key.ports {
		return false
	}
	if self.resource == key.resource || self.resource.covers(key.resource) {
		return true
	}
	return self.resource.Kind == key.resource.Kind && self.resource.Name == "*" && self.resource.RepoId == (Id{})
}

// Reads head's document, over the rows that acl judges by. numbers counts both sides' rules by the bytes of their ids: a
// document's rule has 16, one that an approval activated its grant's 32. details opens the ports of the latter.
func newAclPolicyEffectSide(input *AclCompileInput, acl *AclState, local *AclLocalPolicy, details AclGrantDetails, numbers map[string]int) (*aclPolicyEffectSide, error) {
	compiler, err := newAclCompiler(input)
	if err != nil {
		return nil, err
	}
	self := &aclPolicyEffectSide{acl: acl, local: local, policy: compiler.policy, numbers: make([]int, len(acl.rules)), keys: make([][]aclPolicyEffectKey, len(acl.rules)),
		grants: map[int]*aclPolicyEffectGrant{}, asked: map[string]aclPolicyEffectAsked{}}
	keys, err := AclPolicyRuleKeys(self.policy)
	if err != nil {
		return nil, err
	}
	grants, requests := map[string]int{}, map[string]int{}
	for i, key := range keys {
		ruleId, err := compiler.ruleId(key, uint32(i))
		if err != nil {
			return nil, err
		}
		if i < len(self.policy.Grants) {
			grants[string(ruleId[:])] = i
		} else {
			requests[string(ruleId[:])] = i - len(self.policy.Grants)
		}
	}
	for i := range acl.rules {
		ruleId := string(acl.rules[i].row.GetRuleId())
		number, found := numbers[ruleId]
		if !found {
			number = len(numbers)
			numbers[ruleId] = number
		}
		self.numbers[i] = number
		if at, found := grants[ruleId]; found {
			grant := &self.policy.Grants[at]
			self.keys[i] = aclPolicyEffectKeys(grant.Dst, grant.Allow, grant.Ip, false)
		} else if len(acl.rules[i].row.GetSourceRuleId()) != 0 {
			self.grants[number] = newAclPolicyEffectGrant(&acl.rules[i], details)
			self.keys[i] = self.grants[number].keys(&acl.rules[i], compiler.labels, compiler.labelRepoIds)
		}
	}
	for _, row := range acl.Rows().GetRequests() {
		if at, found := requests[string(row.GetRuleId())]; found {
			request := &self.policy.Requests[at]
			self.asks = append(self.asks, aclPolicyEffectAsk{row: row, power: aclPolicyEffectPower{
				memberIds: compiler.namedMembers(request.Approver), keys: aclPolicyEffectKeys(request.Dst, request.Allow, nil, true)},
				own: slices.ContainsFunc(request.Approver, func(approver AclSelector) bool {
					return approver.Kind == AclSelectorAutogroup && approver.Autogroup == protocol.AclAutogroup_ACL_AUTOGROUP_SELF
				})})
		}
	}
	for _, entry := range self.policy.TagOwners {
		self.tags = append(self.tags, aclPolicyEffectPower{memberIds: compiler.namedMembers(entry.Owners),
			keys: []aclPolicyEffectKey{{resource: AclResource{Kind: AclResourceSubject, Subject: entry.Tag}, text: entry.Tag.String()}}})
	}
	return self, nil
}

// The ports a set of rules opens: all of them, or ranges, and those of grants that don't open here, by their numbers.
type aclPolicyEffectPorts struct {
	all    bool
	ranges []AclPortRange
	unread []int
}

// Opens ranges beside those that are open. None is every port.
func (self *aclPolicyEffectPorts) add(ranges []AclPortRange) {
	if len(ranges) == 0 {
		self.all = true
	}
	self.ranges = append(self.ranges, ranges...)
}

// Whether nothing is open.
func (self *aclPolicyEffectPorts) none() bool {
	return !self.all && len(self.ranges) == 0 && len(self.unread) == 0
}

// Each range as a text, once. No text is every port, or ports that aren't known.
func (self *aclPolicyEffectPorts) texts() []string {
	if self.all || len(self.unread) != 0 {
		return nil
	}
	return slices.Compact(aclSortedTexts(self.ranges, aclPortRangeCanonical))
}

// What self opens and other does not: the grants alone where there is one whose ports aren't known. Of every port, less
// than every port takes nothing away.
func (self *aclPolicyEffectPorts) beyond(other *aclPolicyEffectPorts) aclPolicyEffectPorts {
	switch {
	case self.none() || other.all:
		return aclPolicyEffectPorts{}
	case self.all:
		return aclPolicyEffectPorts{all: true}
	}
	if unread := slices.DeleteFunc(slices.Clone(self.unread), func(number int) bool { return slices.Contains(other.unread, number) }); len(unread) != 0 {
		return aclPolicyEffectPorts{unread: unread}
	}
	left := slices.Clone(self.ranges)
	for _, taken := range other.ranges {
		next := []AclPortRange{}
		for _, held := range left {
			if held.Protocol != taken.Protocol && taken.Protocol != 0 || held.Last < taken.First || taken.Last < held.First {
				next = append(next, held)
				continue
			}
			if held.First < taken.First {
				next = append(next, AclPortRange{Protocol: held.Protocol, First: held.First, Last: taken.First - 1})
			}
			if taken.Last < held.Last {
				next = append(next, AclPortRange{Protocol: held.Protocol, First: taken.Last + 1, Last: held.Last})
			}
		}
		left = next
	}
	return aclPolicyEffectPorts{ranges: left}
}

// The devices whom the same rules name, on both sides, as one that asks (rules it is in the src of) or one that is asked
// for (rules that name it).
type aclPolicyEffectClass struct {
	devices []Id
	// by side
	bits [2]aclBits
	via  [2]aclBits
	keys [2][]aclPolicyEffectKey
	asks [2]aclPolicyEffectAsked
}

// Whether the class reaches something else after the save than before.
func (self *aclPolicyEffectClass) moves() bool {
	return !slices.Equal(self.bits[0], self.bits[1]) || !slices.Equal(self.via[0], self.via[1])
}

// One comparison's working state.
type aclPolicyComparison struct {
	sides [2]*aclPolicyEffectSide
	nowMs int64
	// how many words a set of both sides' rules takes
	words int
	// by side and rule number: its ports, whether it is in force, and what it allows
	ports  [2]map[int][]AclPortRange
	dials  [2]aclBits
	routes [2]aclBits
	selves [2]aclBits
	selfV  [2]aclBits

	owners  map[Id]Id
	devices map[Id][]Id
	// by the text of what is gained or lost
	effects map[string]*AclPolicyEffect
	// the devices of every effect of its key
	who map[string]map[Id]bool
}

// A side's set in both sides' numbers.
func (self *aclPolicyComparison) numbered(side int, set aclBits) aclBits {
	numbered := make(aclBits, self.words)
	for w, word := range set {
		for word != 0 {
			bit := bits.TrailingZeros64(word)
			word &= word - 1
			if rule := &self.sides[side].acl.rules[w*64+bit]; rule.activeAt(self.nowMs) {
				numbered.set(int32(self.sides[side].numbers[rule.index]))
			}
		}
	}
	return numbered
}

// The ports that the rules of one side open between an asker and what it asks to dial or to route through: the devices of
// target, or nil for the asker's own, which no approval names.
func (self *aclPolicyComparison) opened(side int, action protocol.AclAction, asker aclBits, asked aclBits, target *aclPolicyEffectClass) aclPolicyEffectPorts {
	ports, allowed := aclPolicyEffectPorts{}, self.dials[side]
	if action == protocol.AclAction_ACL_ACTION_ROUTE {
		allowed = self.routes[side]
	}
	for w := range asker {
		word := asker[w] & asked[w] & allowed[w]
		for word != 0 {
			bit := bits.TrailingZeros64(word)
			word &= word - 1
			number := w*64 + bit
			grant := self.sides[side].grants[number]
			switch {
			case grant == nil:
				ports.add(self.ports[side][number])
			case grant.unread || action == protocol.AclAction_ACL_ACTION_ROUTE && grant.routeUnread:
				ports.unread = append(ports.unread, number)
			case action == protocol.AclAction_ACL_ACTION_ROUTE:
				if grant.route != nil {
					ports.add(grant.route.Ports)
				}
			case grant.allPorts:
				ports.add(nil)
			case target != nil:
				// a device that a detail names is a class of its own. One that it names no port of has none open
				if local := grant.dials.at(target.devices[0]); len(local.Ports) != 0 {
					ports.add(local.Ports)
				}
			}
		}
	}
	return ports
}

// Notes that devices gain or lose what effect says.
func (self *aclPolicyComparison) note(devices []Id, effect AclPolicyEffect, to []Id) {
	key := strings.Join([]string{effect.Kind, effect.To, strings.Join(effect.Actions, ","), strings.Join(effect.Ports, ",")}, "\x00")
	if effect.Gains {
		key += "\x00+"
	}
	sorted := slices.Clone(to)
	slices.SortFunc(sorted, Id.Cmp)
	for _, id := range sorted {
		key += string(id[:])
	}
	if self.effects[key] == nil {
		effect.ToMembers, effect.ToDevices = self.people(sorted)
		self.effects[key], self.who[key] = &effect, map[Id]bool{}
	}
	for _, id := range devices {
		self.who[key][id] = true
	}
}

// Devices as whole people and the rest, each in id order.
func (self *aclPolicyComparison) people(devices []Id) ([]Id, []Id) {
	counts := map[Id]int{}
	for _, id := range devices {
		if owner, found := self.owners[id]; found {
			counts[owner] += 1
		}
	}
	var members, rest []Id
	for _, id := range devices {
		owner, found := self.owners[id]
		if !found || counts[owner] != len(self.devices[owner]) {
			rest = append(rest, id)
		} else if !slices.Contains(members, owner) {
			members = append(members, owner)
		}
	}
	slices.SortFunc(members, Id.Cmp)
	slices.SortFunc(rest, Id.Cmp)
	return members, rest
}

// Compares what before and after give the network's standing devices. me is the member who saves.
func aclPolicyEffects(state *ConfigState, before *aclPolicyEffectSide, after *aclPolicyEffectSide, numbers map[string]int, me Id, nowMs int64) ([]*AclPolicyEffect, []*AclPolicyWarning) {
	self := &aclPolicyComparison{sides: [2]*aclPolicyEffectSide{before, after}, nowMs: nowMs, words: (len(numbers) + 63) / 64,
		owners: map[Id]Id{}, devices: map[Id][]Id{}, effects: map[string]*AclPolicyEffect{}, who: map[string]map[Id]bool{}}
	for side, policy := range self.sides {
		self.ports[side] = map[int][]AclPortRange{}
		all := make(aclBits, max(policy.acl.ruleWordCount, 1))
		for i := range policy.acl.rules {
			all.set(int32(i))
			if local := policy.local.Rule(policy.acl.rules[i].row.GetRuleId()); local != nil {
				self.ports[side][policy.numbers[i]] = local.Ports
			}
		}
		allowed := func(action protocol.AclAction) aclBits {
			return self.numbered(side, policy.acl.actionRules[action])
		}
		self.dials[side], self.routes[side] = allowed(protocol.AclAction_ACL_ACTION_DIAL), allowed(protocol.AclAction_ACL_ACTION_ROUTE)
		self.selves[side], self.selfV[side] = self.numbered(side, policy.acl.selfDialRules), self.numbered(side, policy.acl.selfViaRules)
	}

	// the devices that an approved dial has ports of its own at
	dialed := map[Id]bool{}
	for _, policy := range self.sides {
		for _, grant := range policy.grants {
			for _, dial := range grant.dials {
				dialed[dial.sidecarId] = true
			}
		}
	}

	askers, asked := map[string]*aclPolicyEffectClass{}, map[string]*aclPolicyEffectClass{}
	askerOf, askedOf := map[Id]*aclPolicyEffectClass{}, map[Id]*aclPolicyEffectClass{}
	ids := []Id{}
	for _, id := range state.SidecarIds() {
		states := [2]*aclSidecarState{before.acl.sidecarState(id), after.acl.sidecarState(id)}
		if states[0] == nil || states[1] == nil || states[0].hardDeny(nowMs) != 0 || states[1].hardDeny(nowMs) != 0 {
			continue
		}
		ids = append(ids, id)
		if memberId := states[1].memberId; memberId != (Id{}) {
			self.owners[id] = memberId
			self.devices[memberId] = append(self.devices[memberId], id)
		}
		asker, target := &aclPolicyEffectClass{}, &aclPolicyEffectClass{}
		askerKey, targetKey := []byte{}, []byte{}
		for side, held := range states {
			asker.bits[side] = self.numbered(side, held.srcRules)
			target.bits[side], target.via[side] = self.numbered(side, held.dialRules), self.numbered(side, held.viaRules)
			asker.asks[side] = self.sides[side].mayAsk(held)
			for _, word := range asker.bits[side] {
				askerKey = binary.LittleEndian.AppendUint64(askerKey, word)
			}
			for _, keys := range [][]aclPolicyEffectKey{asker.asks[side].keys, asker.asks[side].own} {
				for _, key := range keys {
					askerKey = append(append(append(append(askerKey, key.text...), 0), key.action...), 0)
				}
				askerKey = append(askerKey, 1)
			}
			for _, set := range []aclBits{target.bits[side], target.via[side]} {
				for _, word := range set {
					targetKey = binary.LittleEndian.AppendUint64(targetKey, word)
				}
			}
		}
		if dialed[id] {
			targetKey = append(targetKey, id[:]...)
		}
		if askers[string(askerKey)] == nil {
			askers[string(askerKey)] = asker
			for side := range states {
				asker.keys[side] = self.sides[side].named(states[side].srcRules, nowMs)
			}
		}
		if asked[string(targetKey)] == nil {
			asked[string(targetKey)] = target
		}
		askerOf[id], askedOf[id] = askers[string(askerKey)], asked[string(targetKey)]
		askerOf[id].devices, askedOf[id].devices = append(askerOf[id].devices, id), append(askedOf[id].devices, id)
	}

	// between people
	for _, asker := range askers {
		type opening struct {
			gains bool
			kind  string
			ports string
		}
		found := map[opening][]Id{}
		opened := map[opening]aclPolicyEffectPorts{}
		for _, target := range asked {
			if !asker.moves() && !target.moves() {
				continue
			}
			for _, relation := range []struct {
				kind   string
				named  [2]aclBits
				action protocol.AclAction
			}{
				{kind: AclPolicyEffectReach, named: target.bits, action: protocol.AclAction_ACL_ACTION_DIAL},
				{kind: AclPolicyEffectRoute, named: target.via, action: protocol.AclAction_ACL_ACTION_ROUTE},
			} {
				self.compare(asker, relation.action, relation.named, target, func(gains bool, ports aclPolicyEffectPorts) {
					key := opening{gains: gains, kind: relation.kind, ports: strings.Join(ports.texts(), " ")}
					found[key], opened[key] = append(found[key], target.devices...), ports
				})
			}
		}
		for key, targets := range found {
			self.noteOthers(asker, AclPolicyEffect{Gains: key.gains, Kind: key.kind}, opened[key], targets)
		}
		self.noteOwn(asker, askedOf, AclPolicyEffectOwn)
		self.noteOwn(asker, askedOf, AclPolicyEffectOwnRoute)
		self.compareKeys(asker, AclPolicyEffectResource, asker.keys)
		self.compareKeys(asker, AclPolicyEffectAsk, [2][]aclPolicyEffectKey{asker.asks[0].keys, asker.asks[1].keys})
		self.compareKeys(asker, AclPolicyEffectApproveOwn, [2][]aclPolicyEffectKey{asker.asks[0].own, asker.asks[1].own})
	}

	self.comparePowers(AclPolicyEffectTag, func(side *aclPolicyEffectSide) []aclPolicyEffectPower { return side.tags })
	self.comparePowers(AclPolicyEffectApprove, func(side *aclPolicyEffectSide) []aclPolicyEffectPower {
		powers := make([]aclPolicyEffectPower, 0, len(side.asks))
		for _, ask := range side.asks {
			powers = append(powers, ask.power)
		}
		return powers
	})

	effects := make([]*AclPolicyEffect, 0, len(self.effects))
	for key, effect := range self.effects {
		who := make([]Id, 0, len(self.who[key]))
		for id := range self.who[key] {
			who = append(who, id)
		}
		slices.SortFunc(who, Id.Cmp)
		if effect.Kind == AclPolicyEffectTag || effect.Kind == AclPolicyEffectApprove {
			effect.Members = who
		} else {
			effect.Members, effect.Devices = self.people(who)
		}
		effects = append(effects, effect)
	}
	slices.SortFunc(effects, func(a *AclPolicyEffect, b *AclPolicyEffect) int {
		order := func(effect *AclPolicyEffect) int {
			if effect.Gains {
				return 0
			}
			return 1
		}
		return cmp.Or(cmp.Compare(order(a), order(b)), cmp.Compare(len(b.Members)+len(b.Devices), len(a.Members)+len(a.Devices)),
			cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.To, b.To), slices.Compare(a.Actions, b.Actions), slices.Compare(a.Ports, b.Ports),
			slices.CompareFunc(a.Members, b.Members, Id.Cmp), slices.CompareFunc(a.Devices, b.Devices, Id.Cmp),
			slices.CompareFunc(a.ToMembers, b.ToMembers, Id.Cmp), slices.CompareFunc(a.ToDevices, b.ToDevices, Id.Cmp))
	})
	return effects, self.warnings(state, effects, ids, askerOf, askedOf, me)
}

// What asker's rules open of the ones that named holds, before and after. target is as opened takes it.
func (self *aclPolicyComparison) compare(asker *aclPolicyEffectClass, action protocol.AclAction, named [2]aclBits, target *aclPolicyEffectClass, found func(gains bool, ports aclPolicyEffectPorts)) {
	opened := [2]aclPolicyEffectPorts{}
	for side := range opened {
		opened[side] = self.opened(side, action, asker.bits[side], named[side], target)
	}
	if more := opened[1].beyond(&opened[0]); !more.none() {
		found(true, more)
	}
	if less := opened[0].beyond(&opened[1]); !less.none() {
		found(false, less)
	}
}

// Notes an effect between devices, by ports. Where what a person gains or loses is their own devices alone, what the rules
// for people's own devices open anyway is left out.
func (self *aclPolicyComparison) noteOthers(asker *aclPolicyEffectClass, effect AclPolicyEffect, ports aclPolicyEffectPorts, targets []Id) {
	owned := map[Id]int{}
	for _, id := range targets {
		if owner, found := self.owners[id]; found {
			owned[owner] += 1
		}
	}
	side, selves, action := 1, self.selves, protocol.AclAction_ACL_ACTION_DIAL
	if effect.Gains {
		side = 0
	}
	if effect.Kind == AclPolicyEffectRoute {
		selves, action = self.selfV, protocol.AclAction_ACL_ACTION_ROUTE
	}
	opened := self.opened(side, action, asker.bits[side], selves[side], nil)
	beside := ports.beyond(&opened)
	others, owners := []Id{}, []Id{}
	for _, id := range asker.devices {
		if owner, found := self.owners[id]; !found || owned[owner] != len(targets) {
			others = append(others, id)
		} else if 2 <= len(self.devices[owner]) {
			owners = append(owners, id)
		}
	}
	if len(others) != 0 {
		effect.Ports = ports.texts()
		self.note(others, effect, targets)
	}
	if len(owners) != 0 && !beside.none() {
		effect.Ports = beside.texts()
		self.note(owners, effect, targets)
	}
}

// Notes what the rules for people's own devices give and take, each device's by itself: what a rule that names a person's
// other devices, as one for every member's does, opens on the other side too is neither gained nor lost. A person's only
// device stands for the ones they add.
func (self *aclPolicyComparison) noteOwn(asker *aclPolicyEffectClass, askedOf map[Id]*aclPolicyEffectClass, kind string) {
	selves, action := self.selves, protocol.AclAction_ACL_ACTION_DIAL
	if kind == AclPolicyEffectOwnRoute {
		selves, action = self.selfV, protocol.AclAction_ACL_ACTION_ROUTE
	}
	for side, gains := range [2]bool{false, true} {
		other := 1 - side
		opened := self.opened(side, action, asker.bits[side], selves[side], nil)
		if opened.none() {
			continue
		}
		beside := map[*aclPolicyEffectClass]aclPolicyEffectPorts{}
		for _, id := range asker.devices {
			own := self.devices[self.owners[id]]
			changed := aclPolicyEffectPorts{}
			for _, ownId := range own {
				if ownId == id && len(own) != 1 {
					continue
				}
				target := askedOf[ownId]
				ports, found := beside[target]
				if !found {
					named := target.bits[other]
					if kind == AclPolicyEffectOwnRoute {
						named = target.via[other]
					}
					asked := slices.Clone(selves[other])
					for w := range asked {
						asked[w] |= named[w]
					}
					held := self.opened(other, action, asker.bits[other], asked, target)
					ports = opened.beyond(&held)
					beside[target] = ports
				}
				changed.all = changed.all || ports.all
				for _, held := range ports.ranges {
					if !slices.Contains(changed.ranges, held) {
						changed.ranges = append(changed.ranges, held)
					}
				}
			}
			if !changed.none() {
				self.note([]Id{id}, AclPolicyEffect{Gains: gains, Kind: kind, Ports: changed.texts()}, nil)
			}
		}
	}
}

// The keys of the rules that a device is in the src of.
func (self *aclPolicyEffectSide) named(set aclBits, nowMs int64) []aclPolicyEffectKey {
	keys, held := []aclPolicyEffectKey{}, map[aclPolicyEffectKey]bool{}
	for w, word := range set {
		for word != 0 {
			bit := bits.TrailingZeros64(word)
			word &= word - 1
			if rule := &self.acl.rules[w*64+bit]; rule.activeAt(nowMs) {
				for _, key := range self.keys[rule.index] {
					if !held[key] {
						held[key], keys = true, append(keys, key)
					}
				}
			}
		}
	}
	return keys
}

// What the device may ask for. Devices with the same atoms get the same list.
func (self *aclPolicyEffectSide) mayAsk(device *aclSidecarState) aclPolicyEffectAsked {
	if len(self.asks) == 0 {
		return aclPolicyEffectAsked{}
	}
	atoms := binary.LittleEndian.AppendUint32(nil, device.autogroups)
	for _, index := range device.atoms {
		atoms = binary.LittleEndian.AppendUint32(atoms, uint32(index))
	}
	if asked, found := self.asked[string(atoms)]; found {
		return asked
	}
	asked := aclPolicyEffectAsked{}
	held, own := map[aclPolicyEffectKey]bool{}, map[aclPolicyEffectKey]bool{}
	for _, ask := range self.asks {
		if !slices.ContainsFunc(ask.row.GetSrcAtoms(), func(atom []byte) bool {
			index, found := self.acl.atomIndexes[Id(atom)]
			if !found {
				return false
			}
			if index <= int32(aclAutogroupMax) {
				return device.autogroups&(1<<uint32(index)) != 0
			}
			_, holds := slices.BinarySearch(device.atoms, index)
			return holds
		}) {
			continue
		}
		for _, key := range ask.power.keys {
			if !held[key] {
				held[key], asked.keys = true, append(asked.keys, key)
			}
			if ask.own && !own[key] {
				own[key], asked.own = true, append(asked.own, key)
			}
		}
	}
	self.asked[string(atoms)] = asked
	return asked
}

// Notes the keys that one side has and nothing of the other covers, those of one resource as one effect.
func (self *aclPolicyComparison) compareKeys(asker *aclPolicyEffectClass, kind string, keys [2][]aclPolicyEffectKey) {
	if slices.Equal(keys[0], keys[1]) {
		return
	}
	for side, gains := range [2]bool{false, true} {
		others := map[aclPolicyEffectKey]bool{}
		for _, key := range keys[1-side] {
			others[key] = true
		}
		actions := map[[2]string][]string{}
		order := [][2]string{}
		for _, key := range keys[side] {
			if others[key] || slices.ContainsFunc(keys[1-side], func(other aclPolicyEffectKey) bool { return other.covers(key) }) {
				continue
			}
			at := [2]string{key.text, key.ports}
			if actions[at] == nil {
				order = append(order, at)
			}
			actions[at] = append(actions[at], key.action)
		}
		for _, at := range order {
			effect := AclPolicyEffect{Gains: gains, Kind: kind, To: at[0]}
			if kind != AclPolicyEffectTag {
				effect.Actions = actions[at]
				slices.Sort(effect.Actions)
				effect.Actions = slices.Compact(effect.Actions)
			}
			if at[1] != "" {
				effect.Ports = strings.Split(at[1], " ")
			}
			self.note(asker.devices, effect, nil)
		}
	}
}

// Notes what people may do by who they are, those who have the same powers on both sides at once.
func (self *aclPolicyComparison) comparePowers(kind string, powersOf func(side *aclPolicyEffectSide) []aclPolicyEffectPower) {
	held := [2]map[Id][]byte{}
	members := map[Id]bool{}
	for side := range held {
		held[side] = map[Id][]byte{}
		for i, power := range powersOf(self.sides[side]) {
			for _, memberId := range power.memberIds {
				held[side][memberId], members[memberId] = binary.LittleEndian.AppendUint32(held[side][memberId], uint32(i)), true
			}
		}
	}
	classes := map[[2]string]*aclPolicyEffectClass{}
	for memberId := range members {
		at := [2]string{string(held[0][memberId]), string(held[1][memberId])}
		if classes[at] == nil {
			class := &aclPolicyEffectClass{}
			for side := range held {
				powers, found := powersOf(self.sides[side]), map[aclPolicyEffectKey]bool{}
				for indexes := []byte(at[side]); len(indexes) != 0; indexes = indexes[4:] {
					for _, key := range powers[binary.LittleEndian.Uint32(indexes)].keys {
						if !found[key] {
							found[key], class.keys[side] = true, append(class.keys[side], key)
						}
					}
				}
			}
			classes[at] = class
		}
		classes[at].devices = append(classes[at].devices, memberId)
	}
	for _, class := range classes {
		self.compareKeys(class, kind, class.keys)
	}
}

// What to think of twice.
func (self *aclPolicyComparison) warnings(state *ConfigState, effects []*AclPolicyEffect, ids []Id, askerOf map[Id]*aclPolicyEffectClass,
	askedOf map[Id]*aclPolicyEffectClass, me Id) []*AclPolicyWarning {
	warnings := []*AclPolicyWarning{}
	warn := func(warning AclPolicyWarning) {
		warning.Hard = slices.Contains(aclPolicyWarnsHard, warning.Id)
		warnings = append(warnings, &warning)
	}
	mine := self.devices[me]
	if slices.ContainsFunc(effects, func(effect *AclPolicyEffect) bool {
		return !effect.Gains && effect.Kind != AclPolicyEffectAsk && effect.Kind != AclPolicyEffectApproveOwn && (slices.Contains(effect.Members, me) ||
			slices.ContainsFunc(effect.Devices, func(id Id) bool { return slices.Contains(mine, id) }))
	}) {
		warn(AclPolicyWarning{Id: AclPolicyWarnYou})
	}

	// the classes of the devices of those who may change the rules
	admins := map[*aclPolicyEffectClass][]Id{}
	for _, id := range ids {
		if owner, found := self.owners[id]; found && configPolicySigns(state, owner) {
			if class := askerOf[id]; !slices.Contains(admins[class], owner) {
				admins[class] = append(admins[class], owner)
			}
		}
	}
	reaches := func(side int, target Id) bool {
		for class, owners := range admins {
			if len(owners) == 1 && owners[0] == self.owners[target] {
				continue
			}
			ports := self.opened(side, protocol.AclAction_ACL_ACTION_DIAL, class.bits[side], askedOf[target].bits[side], askedOf[target])
			if !ports.none() {
				return true
			}
		}
		return false
	}
	lost := []Id{}
	judged := map[*aclPolicyEffectClass]bool{}
	for _, id := range ids {
		target := askedOf[id]
		_, owned := self.owners[id]
		if owned || !judged[target] {
			// whose a device is matters to a person's alone
			gone := reaches(0, id) && !reaches(1, id)
			if !owned {
				judged[target] = gone
			}
			if gone {
				lost = append(lost, id)
			}
		} else if judged[target] {
			lost = append(lost, id)
		}
	}
	if len(lost) != 0 {
		members, devices := self.people(lost)
		warn(AclPolicyWarning{Id: AclPolicyWarnAdmins, Members: members, Devices: devices})
	}

	inForce := func(side int) bool {
		return slices.ContainsFunc(self.sides[side].acl.rules, func(rule aclRule) bool {
			return rule.activeAt(self.nowMs) && len(rule.row.GetSourceRuleId()) == 0
		})
	}
	if inForce(0) && !inForce(1) {
		warn(AclPolicyWarning{Id: AclPolicyWarnNobody})
	}
	own := AclPolicyWarning{Id: AclPolicyWarnOwn}
	for _, effect := range effects {
		if !effect.Gains && effect.Kind == AclPolicyEffectOwn && len(effect.Ports) == 0 {
			own.Members, own.Devices = append(own.Members, effect.Members...), append(own.Devices, effect.Devices...)
		}
	}
	if len(own.Members)+len(own.Devices) != 0 {
		warn(own)
	}
	self.warnRules(state, warn)
	return warnings
}

// The warnings that a new or changed rule brings by what it says.
func (self *aclPolicyComparison) warnRules(state *ConfigState, warn func(warning AclPolicyWarning)) {
	before, after := self.sides[0].policy, self.sides[1].policy
	stood := map[[32]byte]bool{}
	if keys, err := AclPolicyRuleKeys(before); err == nil {
		for _, key := range keys {
			stood[key.CanonicalSha256] = true
		}
	}
	keys, err := AclPolicyRuleKeys(after)
	if err != nil {
		return
	}
	outside, everyone := []string{}, false
	for i := range after.Grants {
		grant := &after.Grants[i]
		if stood[keys[i].CanonicalSha256] {
			continue
		}
		all := false
		for _, selector := range grant.Src {
			switch {
			case selector.Kind == AclSelectorNetwork, selector.Kind == AclSelectorRole, selector.Kind == AclSelectorPrincipal,
				selector.Kind == AclSelectorAutogroup && selector.Autogroup == protocol.AclAutogroup_ACL_AUTOGROUP_PUBLIC:
				if text := selector.String(); !slices.Contains(outside, text) {
					outside = append(outside, text)
				}
			case selector.Kind == AclSelectorAutogroup && (selector.Autogroup == protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER ||
				selector.Autogroup == protocol.AclAutogroup_ACL_AUTOGROUP_NETWORK || selector.Autogroup == protocol.AclAutogroup_ACL_AUTOGROUP_SIDECAR):
				all = true
			}
		}
		everyone = everyone || all && len(grant.Ip) == 0 && slices.Contains(grant.Allow, protocol.AclAction_ACL_ACTION_DIAL) &&
			slices.ContainsFunc(grant.Dst, func(resource AclResource) bool {
				return resource.Kind == AclResourceAll || resource.Kind == AclResourceSubject && resource.Subject.Kind == AclSelectorAutogroup &&
					(resource.Subject.Autogroup == protocol.AclAutogroup_ACL_AUTOGROUP_NETWORK ||
						resource.Subject.Autogroup == protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER || resource.Subject.Autogroup == protocol.AclAutogroup_ACL_AUTOGROUP_SIDECAR)
			})
	}
	if len(outside) != 0 {
		warn(AclPolicyWarning{Id: AclPolicyWarnOutside, Texts: outside})
	}
	if everyone {
		warn(AclPolicyWarning{Id: AclPolicyWarnEveryone})
	}
	// a request rule whose approvers are a group with nobody in it, or a role that nobody has
	empty := func(side *aclPolicyEffectSide, request *AclRequest) bool {
		for _, approver := range request.Approver {
			switch {
			case approver.Kind == AclSelectorGroup:
				if strings.Contains(approver.Name, "@") || slices.ContainsFunc(side.policy.Groups, func(group AclGroup) bool {
					return group.Group == approver && len(group.Members) != 0
				}) {
					return false
				}
			case approver.Kind == AclSelectorAutogroup && approver.Autogroup == protocol.AclAutogroup_ACL_AUTOGROUP_AUDITOR:
				if slices.ContainsFunc(state.MemberIds(), func(memberId Id) bool {
					return state.Member(memberId).GetRole() == bridge.MemberRole_MEMBER_ROLE_AUDITOR
				}) {
					return false
				}
			default:
				return false
			}
		}
		return true
	}
	texts := []string{}
	for i := range after.Requests {
		request := &after.Requests[i]
		if !empty(self.sides[1], request) || slices.ContainsFunc(before.Requests, func(was AclRequest) bool {
			return aclPolicySameTexts(aclSortedTexts(was.Approver, AclSelector.String), aclSortedTexts(request.Approver, AclSelector.String)) &&
				empty(self.sides[0], &was)
		}) {
			continue
		}
		for _, approver := range request.Approver {
			if text := approver.String(); !slices.Contains(texts, text) {
				texts = append(texts, text)
			}
		}
	}
	if len(texts) != 0 {
		warn(AclPolicyWarning{Id: AclPolicyWarnApprover, Texts: texts})
	}
}
