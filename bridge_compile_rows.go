// The bridge compile's rows (DESIGN-DETAILS 12.2.4's steps 2 and 7): the reach pass over the rows' sidecars, and the
// BridgeRules it builds, every repeated field in 12.2.4's order:
//
//	addresses  S's live address in the block, and in the previous block while it drains
//	entries    each block's unassigned /16 and services /24; a /32 link entry for each sidecar S may dial, or whose
//	           listed entries S reaches by the listeners rule (bridge_compile_listeners.go), that holds a live address;
//	           for each subnet route in force S may use, its prefix, or its exposed prefix in the block,
//	           its links the advertisers of that identical prefix (D-BRIDGE-8's replicas), a withdrawn one until its
//	           drain's end; S may use one by a rule of via[its advertiser] whose CIDRs meet its prefix, or by one that
//	           names no ip: destination and no autogroup:internet and whose subject destinations name the advertiser
//	           for S too (owner decision 575); on Community a device this island is paired with is linked at its
//	           derived address and through the routes its reach answer gives, as bridge_community_paired.go checks
//	           them, S using a route of it as of any advertiser
//	maps       S's maps in force, their match read into the block by host bits; one onto a block address or a daemon
//	           listener, or one the device role would refuse, is void here and alarms map_refused
//	served     S's routes in force, an exposed prefix read into the block, a withdrawn one until its drain's end
//	subjects   each sidecar that reaches S, its member, tag, client ids and dial, route, exit and listener rows (the
//	           listeners rule's, bridge_compile_listeners.go, with its own overlay addresses beside them), one a rule and
//	           port range, ports and prefixes from AclLocalPolicy or an activated grant's sealed detail (a dial
//	           grant's ports at S, a route grant's prefixes and ports: bridge_compile_grants.go, whose detail that
//	           does not open here waits or alarms alike for both); a port-limited rule whose ports the device cannot
//	           open gives no row
//	egress     S's mode from the rows' BridgeRows, and under exits the exits of S's own spec, else of the first atom S
//	           holds that has one, each S can leave through a link (egressExit), and whether that spec requires default
//	           egress on (QD-1053)
//	untagged   autogroup:untagged's rows at S, what an sdk provider gives a sealed subject no row binds (QD-733)
//	compute    where the host asks (BridgeCompileLocal.LinkComputeExits), the exits of the compute block's fetch,
//	           connect and calendar under exits, by selector, each resolved as egress resolves a spec's exits but to
//	           those advertising an exit route in force and not draining, each a link (QD-1478)
//
// Route rows name what a flow is sent to: a served prefix's part a rule's CIDR covers, and for a remapped route the
// same part of its exposed prefix, so a CIDR that happens to cover the block reaches no remap it was not granted. A
// route rule that names no ip: destination and no autogroup:internet holds no CIDR: where its subject destinations
// name S for the source it gives a row for each prefix of S's subnet routes in force, whole, its exposed prefix
// included, and elsewhere none (§8.4's readings; owner decision 575, QD-1019). It gives no exit row, which only an
// internet or /0 rule does. An activated route grant's prefixes and ports are its sealed detail's, opened where this
// device holds its key (owner decision 679; bridge_compile_grants.go), so it gives entries and rows as a rule of that
// detail would, and one whose detail does not open here gives none, QD-003's closed direction. On every leg, with no
// connect import.

package sidecar

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"math"
	"net/netip"
	"slices"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What one other sidecar is to S at t.
type bridgeCompileReach struct {
	sidecarId Id
	row       *bridge.SidecarRow
	tagged    bool
	memberId  Id
	// in[X]: the rules by which X reaches S
	dial  []AclReachRule
	route []AclReachRule
	exit  []AclReachRule
	in    bool
	// out[X]: whether S may dial X, or reaches X's listed entries by the listeners rule
	out bool
	// via[X]: the rules by which S routes or exits through X
	viaRoute []AclReachRule
	viaExit  []AclReachRule
	// the listeners rule's rules by which X reaches S's listed entries (bridge_compile_listeners.go)
	listener []AclReachRule
	// on Community, what X's reach answer gives as a device this island is paired with, once checked; nil for any
	// other X (bridge_community_paired.go)
	paired *bridgeCompilePaired
}

// One route of S's in force.
type bridgeCompileServed struct {
	rule          *BridgeLedgerRule
	drainingSince int64
	drainUntil    int64
	exit          bool
	prefixes      []bridgePrefix
	// the exposed prefix read into the current block, and whether there is one
	exposed    bridgePrefix
	hasExposed bool
}

// The member of an untagged row, zero for a tagged one.
func bridgeCompileMember(row *bridge.SidecarRow) Id {
	memberId, _ := configRowMember(row)
	return memberId
}

// Step 2: one pass over the rows' sidecars in sidecar_id order, each standing X other than S with no hard deny at t.
// With no document an untagged X reaches S with no rows, which rule 4 passes, and S, untagged, reaches every X.
func (self *bridgeCompiler) reachPass() {
	for _, sidecarId := range self.state.SidecarIds() {
		if sidecarId == self.self || (self.local.Sources != nil && !slices.Contains(self.local.Sources, sidecarId)) {
			continue
		}
		row, standing := self.state.standingSidecar(sidecarId, self.t)
		if !standing {
			continue
		}
		if configRowPaired(row) && slices.Contains(self.local.RefusedPairedPeers, sidecarId) {
			continue
		}
		if sidecarState := self.acl.sidecarState(sidecarId); sidecarState == nil || sidecarState.hardDeny(self.t) != 0 {
			continue
		}
		subject := AclSidecarSubject(sidecarId)
		reach := &bridgeCompileReach{sidecarId: sidecarId, row: row, tagged: 0 < len(row.GetTagIds()), memberId: bridgeCompileMember(row)}
		reach.dial = self.acl.DialRules(subject, self.selfSubject, self.now)
		reach.route = self.acl.RouteRules(subject, self.selfSubject, self.now)
		reach.exit = self.exitRules(self.acl.ExitRules(subject, self.selfSubject, self.now))
		reach.listener = self.listenerRules(subject, self.selfSubject)
		reach.in = 0 < len(reach.dial)+len(reach.route)+len(reach.exit)+len(reach.listener) || (!self.hasDocument && !reach.tagged)
		if !self.selfDenied {
			reach.out = 0 < len(self.acl.DialRules(self.selfSubject, subject, self.now)) || (!self.hasDocument && !self.selfTagged) ||
				self.reachesListeners(subject)
			reach.viaRoute = self.acl.RouteRules(self.selfSubject, subject, self.now)
			reach.viaExit = self.acl.ExitRules(self.selfSubject, subject, self.now)
		}
		self.reach = append(self.reach, reach)
	}
	// the devices this island is paired with, by their reach answers (bridge_community_paired.go)
	self.pairedPass()
	other := AclClientSubject(Id{}, Id{}, nil, "")
	untagged := &bridge.BridgeRuleSubject{}
	untagged.Dial = self.reachRows(self.acl.DialRules(other, self.selfSubject, self.now), bridgeCompileRowDial)
	untagged.Route = self.reachRows(self.acl.RouteRules(other, self.selfSubject, self.now), bridgeCompileRowRoute)
	untagged.Exit = self.reachRows(self.exitRules(self.acl.ExitRules(other, self.selfSubject, self.now)), bridgeCompileRowExit)
	untagged.Listener = self.reachRows(self.listenerRules(other, self.selfSubject), bridgeCompileRowDial)
	if 0 < len(untagged.Dial)+len(untagged.Route)+len(untagged.Exit)+len(untagged.Listener) {
		self.untagged = untagged
	}
}

// The rules of an exit's rows: those that reach public destinations, an autogroup:internet one or one whose prefixes
// hold IPv4's 0.0.0.0/0, as a standing exit's cover reads them (StandingCovers). Rows hold no prefix, so ExitRules
// answers every route rule through its vias, a rule of 10.0.0.0/8 among them, whose via an advertiser of a no-via rule
// is too (QD-764): its rows here are route rows alone. An activated grant's prefixes are its sealed detail's
// (grantRoute), and one whose detail does not open here, or whose prefixes the device does not hold, reaches no public
// destination here, the closed direction.
func (self *bridgeCompiler) exitRules(rules []AclReachRule) []AclReachRule {
	exits := []AclReachRule{}
	for _, rule := range rules {
		if rule.Internet {
			exits = append(exits, rule)
			continue
		}
		local := self.aclLocal.Rule(rule.RuleId)
		switch {
		case len(rule.GrantId) != 0:
			local = self.grantRoute(rule)
		case local == nil && !self.hasDocument:
			local = aclImplicitLocalPolicy().Rule(rule.RuleId)
		}
		if local != nil && slices.ContainsFunc(local.Cidrs, func(cidr netip.Prefix) bool { return cidr.Bits() == 0 && cidr.Addr().Is4() }) {
			exits = append(exits, rule)
		}
	}
	return exits
}

// The reach of one sidecar, nil for one the pass left out.
func (self *bridgeCompiler) reachOf(sidecarId Id) *bridgeCompileReach {
	index, found := slices.BinarySearchFunc(self.reach, sidecarId, func(reach *bridgeCompileReach, target Id) int {
		return reach.sidecarId.Cmp(target)
	})
	if !found {
		return nil
	}
	return self.reach[index]
}

// S's routes in force, in rule id order: a subnet route's prefixes and its exposed prefix in the current block, or an
// exit's 0.0.0.0/0.
func (self *bridgeCompiler) servedRoutes() {
	if self.selfDenied {
		return
	}
	for _, rule := range self.ledger.Rules(bridge.SignedType_SIGNED_BRIDGE_ROUTE) {
		if rule.Owner != self.self {
			continue
		}
		inForce, since, until := self.ruleInForce(rule)
		if !inForce {
			continue
		}
		served := &bridgeCompileServed{rule: rule, drainingSince: since, drainUntil: until}
		switch rule.Route.GetKind() {
		case bridge.BridgeRouteKind_BRIDGE_ROUTE_KIND_EXIT:
			served.exit = true
		case bridge.BridgeRouteKind_BRIDGE_ROUTE_KIND_SUBNET:
			for _, wirePrefix := range rule.Route.GetPrefixes() {
				if prefix, err := bridgePrefixOf(wirePrefix); err == nil {
					served.prefixes = append(served.prefixes, prefix)
				}
			}
			if exposed := rule.Route.GetExposedPrefix(); exposed != nil {
				if len(self.blocks) == 0 {
					// a remap reads into the block, and with none it reaches nothing
					continue
				}
				first, _, err := bridgeUpperRangeOf(exposed)
				if err != nil {
					continue
				}
				served.exposed = bridgePrefix{address: bridgeCompileInBlock(self.blocks[0], first), length: exposed.GetLength()}
				served.hasExposed = true
			}
		default:
			continue
		}
		self.served = append(self.served, served)
	}
}

// Every advertiser's subnet routes in force at t, S's own among them, as AclEngine.AllowRoute reads them for a route
// rule that names no prefix (owner decision 575): each prefix of a route, and a remapped route's exposed prefix read into
// each block, which is what a sender addresses; a withdrawn route until its drain's end, as the entries hold it. A remap
// with no block reaches nothing, so it serves nothing here. Exits serve no subnet prefix and are left out. On Community
// a device this island is paired with serves the routes its checked answer gives (bridge_community_paired.go).
func (self *bridgeCompiler) servedRoutesByAdvertiser() *AclServedRoutes {
	netipPrefix := func(prefix bridgePrefix) netip.Prefix {
		address := netip.AddrFrom4([4]byte{byte(prefix.address >> 24), byte(prefix.address >> 16), byte(prefix.address >> 8), byte(prefix.address)})
		return netip.PrefixFrom(address, int(prefix.length))
	}
	routes := []AclServedRoute{}
	for _, rule := range self.ledger.Rules(bridge.SignedType_SIGNED_BRIDGE_ROUTE) {
		if rule.Route.GetKind() != bridge.BridgeRouteKind_BRIDGE_ROUTE_KIND_SUBNET || self.pairedReachOnly(self.state.SidecarRow(rule.Owner)) {
			continue
		}
		if inForce, _, _ := self.ruleInForce(rule); !inForce {
			continue
		}
		route := AclServedRoute{Advertiser: rule.Owner}
		if exposed := rule.Route.GetExposedPrefix(); exposed != nil {
			first, _, err := bridgeUpperRangeOf(exposed)
			if err != nil || len(self.blocks) == 0 {
				continue
			}
			for _, block := range self.blocks {
				route.Prefixes = append(route.Prefixes, netipPrefix(bridgePrefix{address: bridgeCompileInBlock(block, first), length: exposed.GetLength()}))
			}
		}
		for _, wirePrefix := range rule.Route.GetPrefixes() {
			if prefix, err := bridgePrefixOf(wirePrefix); err == nil {
				route.Prefixes = append(route.Prefixes, netipPrefix(prefix))
			}
		}
		routes = append(routes, route)
	}
	// on Community, each paired device's routes as its checked answer gives them (bridge_community_paired.go)
	for _, reach := range self.reach {
		if reach.paired == nil || len(reach.paired.routes) == 0 {
			continue
		}
		route := AclServedRoute{Advertiser: reach.sidecarId}
		for _, prefix := range reach.paired.routes {
			route.Prefixes = append(route.Prefixes, netipPrefix(prefix))
		}
		routes = append(routes, route)
	}
	return NewAclServedRoutes(routes)
}

// Step 7: the rules.
func (self *bridgeCompiler) build() *bridge.BridgeRules {
	if self.local.modelExitOnly {
		return &bridge.BridgeRules{ComputeExits: self.computeExits()}
	}
	rules := &bridge.BridgeRules{}
	if 0 < len(self.blocks) {
		rules.Block = bridgeCompileWire(self.blocks[0])
		if 1 < len(self.blocks) {
			rules.PreviousBlock = bridgeCompileWire(self.blocks[1])
			rules.PreviousBlockDrainUntil = self.block.GetDrainUntil()
		}
		rules.Addresses = self.addressesOf(self.self)
		rules.PairedSshAddress = self.pairedSshAddress
	}
	rules.Entries = self.entries()
	rules.Maps = self.maps()
	rules.Served = self.servedRows()
	rules.Subjects = self.subjects()
	rules.Egress = self.egress()
	rules.Untagged = self.untagged
	rules.Shares, self.shareKeys = self.hostedShares()
	rules.ComputeExits = self.computeExits()
	self.harnessRules(rules)
	return rules
}

// A link to a target sidecar, from its current binding, verified under the identity key the config admits, which the
// link pins by its hash (D-TEAM-44); nil, and a wait, for one with none. Where no source of that key answers, the
// binding's own key is the one admitted if the row's hash is its, and else the binding is waited for, which brings a
// compile once it is read. A live forwarding Delegation that names a host client links to that client and pins the
// client key the Delegation names, which the target's identity key signed (§17.9's target row; DESIGN-DETAILS 4.7): an
// app host's link holds every contract to that key and never to a fetched binding's, which names the sidecar's own
// client. A Delegation that names a host client without a 32-byte key of its own pins nothing a link can check, so the
// target gets no link, and no binding stands in for it.
// Paired reach bypasses forwarding delegations and always uses the peer's own verified binding.
func (self *bridgeCompiler) link(target Id) *bridge.BridgeRuleLink {
	row := self.state.SidecarRow(target)
	if row == nil {
		return nil
	}
	binding := self.bindings.Current(target)
	identityKey, err := self.state.findIdentityKey(target)
	if err != nil {
		if binding == nil || !self.state.IdentityKeyMatches(target, binding.IdentityPublicKey) {
			self.wait(BridgeCompileWait{Kind: BridgeCompileWaitBinding, SidecarId: target})
			return nil
		}
		identityKey = binding.IdentityPublicKey
	}
	if len(identityKey) != bridge.SigningPublicKeySize {
		return nil
	}
	link := &bridge.BridgeRuleLink{
		TargetSidecarId:         target.Bytes(),
		TargetIdentityKeySha256: bridgeCompileKeyHash(identityKey),
		Weight:                  1,
	}
	if memberId := bridgeCompileMember(row); memberId != (Id{}) {
		link.TargetMemberId = memberId.Bytes()
	}
	// a paired device is another network's, which no direct link shows this device's address to (config_direct_links.go)
	link.Direct = self.state.DirectLinksOn() && !configRowPaired(row)
	if forwarding := self.state.ForwardingDelegation(target); !self.pairedReachOnly(row) && forwarding != nil && len(forwarding.GetHostClientId()) == len(Id{}) {
		hostClientKey := forwarding.GetHostClientPublicKey()
		// a client key is never the identity key's Ed25519 half (§5.5)
		if len(hostClientKey) != ed25519.PublicKeySize || bytes.Equal(hostClientKey, identityKey[:ed25519.PublicKeySize]) {
			return nil
		}
		link.TargetClientId = bytes.Clone(forwarding.GetHostClientId())
		link.TargetClientPublicKey = bytes.Clone(hostClientKey)
		return link
	}
	if binding == nil || !bytes.Equal(binding.IdentityPublicKey, identityKey) || binding.SidecarId != target {
		self.wait(BridgeCompileWait{Kind: BridgeCompileWaitBinding, SidecarId: target})
		return nil
	}
	link.TargetClientId = binding.ClientId.Bytes()
	return link
}

// One entry being built.
type bridgeCompileEntry struct {
	prefix bridgePrefix
	kind   bridge.BridgeRuleEntryKind
	links  []*bridge.BridgeRuleLink
}

// The sender's table: each block's own entries, a /32 for each sidecar S may dial or whose listed entries it reaches,
// and each subnet route in force S may use, by prefix address then length, an entry's links by target then rule id. A
// route entry that would collide with the table's own, or that the device role would refuse inside a block, is left out
// and alarms block_conflict.
func (self *bridgeCompiler) entries() []*bridge.BridgeRuleEntry {
	entries := []*bridgeCompileEntry{}
	find := func(prefix bridgePrefix) *bridgeCompileEntry {
		for _, entry := range entries {
			if entry.prefix == prefix {
				return entry
			}
		}
		return nil
	}
	for _, block := range self.blocks {
		entries = append(entries,
			&bridgeCompileEntry{prefix: block, kind: bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_UNASSIGNED},
			&bridgeCompileEntry{prefix: bridgePrefix{address: block.address, length: 24}, kind: bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_SERVICE},
		)
	}
	// overlay addresses
	for _, reach := range self.reach {
		if !reach.out {
			continue
		}
		addresses := self.addressesOf(reach.sidecarId)
		if reach.paired != nil && 1 < len(addresses) {
			// a paired device holds its derived address in the derived block alone (bridge_community_paired.go)
			addresses = addresses[:1]
		}
		if len(addresses) == 0 {
			continue
		}
		link := self.link(reach.sidecarId)
		for _, address := range addresses {
			entry := &bridgeCompileEntry{prefix: bridgePrefix{address: address, length: 32}, kind: bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_LINK}
			if link != nil {
				entry.links = append(entry.links, link)
			}
			entries = append(entries, entry)
		}
	}
	// subnet routes S may use, its own island's and then its paired devices' (bridge_community_paired.go)
	if !self.selfDenied {
		for _, rule := range self.ledger.Rules(bridge.SignedType_SIGNED_BRIDGE_ROUTE) {
			self.routeEntries(rule, find, func(entry *bridgeCompileEntry) { entries = append(entries, entry) })
		}
		self.pairedEntries(find, func(entry *bridgeCompileEntry) { entries = append(entries, entry) })
	}
	// shares' aliases S may use (bridge_compile_share.go)
	self.shareEntries(find, func(entry *bridgeCompileEntry) { entries = append(entries, entry) })
	slices.SortFunc(entries, func(a *bridgeCompileEntry, b *bridgeCompileEntry) int {
		return cmp.Or(cmp.Compare(a.prefix.address, b.prefix.address), cmp.Compare(a.prefix.length, b.prefix.length))
	})
	wireEntries := make([]*bridge.BridgeRuleEntry, 0, len(entries))
	for _, entry := range entries {
		slices.SortFunc(entry.links, func(a *bridge.BridgeRuleLink, b *bridge.BridgeRuleLink) int {
			return cmp.Or(bytes.Compare(a.GetTargetSidecarId(), b.GetTargetSidecarId()), bytes.Compare(a.GetRuleId(), b.GetRuleId()))
		})
		wireEntries = append(wireEntries, &bridge.BridgeRuleEntry{Prefix: bridgeCompileWire(entry.prefix), Kind: entry.kind, Links: entry.links})
	}
	return wireEntries
}

// One route's entries, when it is a subnet route in force that S may use: a link on each of its prefixes, or on its
// exposed prefix in each block, added to the entry of that identical prefix.
func (self *bridgeCompiler) routeEntries(rule *BridgeLedgerRule, find func(prefix bridgePrefix) *bridgeCompileEntry, add func(entry *bridgeCompileEntry)) {
	if rule.Owner == self.self || rule.Route.GetKind() != bridge.BridgeRouteKind_BRIDGE_ROUTE_KIND_SUBNET ||
		self.pairedReachOnly(self.state.SidecarRow(rule.Owner)) {
		return
	}
	inForce, since, until := self.ruleInForce(rule)
	if !inForce {
		return
	}
	reach := self.reachOf(rule.Owner)
	if reach == nil {
		return
	}
	prefixes := []bridgePrefix{}
	for _, wirePrefix := range rule.Route.GetPrefixes() {
		if prefix, err := bridgePrefixOf(wirePrefix); err == nil {
			prefixes = append(prefixes, prefix)
		}
	}
	if !self.mayUseRoute(reach, prefixes) {
		return
	}
	targets := prefixes
	if exposed := rule.Route.GetExposedPrefix(); exposed != nil {
		first, _, err := bridgeUpperRangeOf(exposed)
		if err != nil {
			return
		}
		targets = nil
		for _, block := range self.blocks {
			targets = append(targets, bridgePrefix{address: bridgeCompileInBlock(block, first), length: exposed.GetLength()})
		}
	}
	link := self.link(rule.Owner)
	if link != nil {
		link.RuleId = bytes.Clone(rule.RuleId)
		link.Weight = max(1, rule.Route.GetWeight())
		link.SiteId = bytes.Clone(rule.Route.GetSiteId())
		link.DrainingSince, link.DrainUntil = since, until
	}
	for _, target := range targets {
		entry := find(target)
		switch {
		case entry != nil && entry.kind != bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_LINK:
			self.alarm(SidecarBridgeAlarmBlockConflict, rule.FirstAt, rule.Owner, "a route's prefix is the block's own entry")
			continue
		case rule.Route.GetExposedPrefix() == nil && slices.ContainsFunc(self.blocks, func(block bridgePrefix) bool { return block.contains(target) }):
			// a subnet inside the overlay would take hosts' addresses from them; one around the block leaves the
			// block's own entries the more specific
			self.alarm(SidecarBridgeAlarmBlockConflict, rule.FirstAt, rule.Owner, "a route's prefix lies inside the network's block")
			continue
		case !self.linkEntryFits(target):
			self.alarm(SidecarBridgeAlarmBlockConflict, rule.FirstAt, rule.Owner, "a route's prefix covers the block's services")
			continue
		case entry == nil:
			entry = &bridgeCompileEntry{prefix: target, kind: bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_LINK}
			add(entry)
		}
		if link == nil {
			continue
		}
		index := slices.IndexFunc(entry.links, func(held *bridge.BridgeRuleLink) bool {
			return bytes.Equal(held.GetTargetClientId(), link.GetTargetClientId())
		})
		switch {
		case index < 0:
			entry.links = append(entry.links, link)
		case entry.links[index].GetDrainingSince() != 0 && link.GetDrainingSince() == 0:
			// A re-shared prefix can keep the same transport link while its previous rule drains.
			entry.links[index] = link
		}
	}
}

// Whether S may use a subnet route of an advertiser: a rule of via[it] whose CIDRs meet one of its prefixes; one that
// names no ip: destination and no autogroup:internet and whose subject destinations name the advertiser for S, which
// reaches every subnet route of the advertiser's in force whole (owner decision 575); or no document and S untagged. An
// activated grant is read by its sealed detail (grantRoute), and one whose detail does not open here opens none, the
// closed direction (QD-003).
func (self *bridgeCompiler) mayUseRoute(reach *bridgeCompileReach, prefixes []bridgePrefix) bool {
	if !self.hasDocument && !self.selfTagged {
		return true
	}
	for _, rule := range reach.viaRoute {
		local := self.aclLocal.Rule(rule.RuleId)
		if len(rule.GrantId) != 0 {
			local = self.grantRoute(rule)
		}
		if local == nil {
			continue
		}
		if aclRouteBySubject(local, rule.Internet) {
			if rule.ViaDestination {
				return true
			}
			continue
		}
		for _, cidr := range local.Cidrs {
			if overlap, ok := bridgeCompileCidr(cidr); ok && slices.ContainsFunc(prefixes, func(prefix bridgePrefix) bool {
				return overlap.contains(prefix) || prefix.contains(overlap)
			}) {
				return true
			}
		}
	}
	return false
}

// A CIDR of the policy as a prefix, false for one that is not IPv4.
func bridgeCompileCidr(cidr netip.Prefix) (bridgePrefix, bool) {
	if !cidr.Addr().Is4() || !cidr.IsValid() {
		return bridgePrefix{}, false
	}
	octets := cidr.Masked().Addr().As4()
	address := uint32(octets[0])<<24 | uint32(octets[1])<<16 | uint32(octets[2])<<8 | uint32(octets[3])
	return bridgePrefix{address: address, length: uint32(cidr.Bits())}, true
}

// Whether a link entry at prefix is one the device role takes: inside a block, clear of its services and, as a /32,
// no .0 or .255.
func (self *bridgeCompiler) linkEntryFits(prefix bridgePrefix) bool {
	for _, block := range self.blocks {
		if !block.contains(prefix) {
			continue
		}
		services := bridgePrefix{address: block.address, length: 24}
		if services.contains(prefix) || prefix.contains(services) {
			return false
		}
		if lastOctet := prefix.address & 0xff; prefix.length == 32 && (lastOctet == 0 || lastOctet == 255) {
			return false
		}
	}
	return true
}

// S's maps in force at t, in rule id order, their match read into the current block.
func (self *bridgeCompiler) maps() []*bridge.BridgeRuleMap {
	maps := []*bridge.BridgeRuleMap{}
	if len(self.blocks) == 0 || self.selfDenied {
		return maps
	}
	for _, rule := range self.ledger.Rules(bridge.SignedType_SIGNED_BRIDGE_MAP) {
		if rule.Owner != self.self {
			continue
		}
		inForce, since, until := self.ruleInForce(rule)
		if !inForce || (rule.Expires != 0 && rule.Expires <= self.t) {
			continue
		}
		body := rule.Map
		match, err := bridgePrefixOf(self.ledger.MapMatch(rule))
		if err != nil || match.length < bridgeBlockPrefixLength {
			continue
		}
		ruleMap := &bridge.BridgeRuleMap{
			MapId:         bytes.Clone(rule.RuleId),
			MatchPrefix:   bridgeCompileWire(bridgePrefix{address: bridgeCompileInBlock(self.blocks[0], match.address), length: match.length}),
			Protocol:      body.GetProtocol(),
			Target:        self.mapTarget(body.GetTarget()),
			TargetPort:    body.GetTargetPort(),
			Expires:       rule.Expires,
			DrainingSince: since,
			DrainUntil:    until,
		}
		for _, ports := range body.GetPorts() {
			ruleMap.Ports = append(ruleMap.Ports, &bridge.BridgePortRange{First: ports.GetFirst(), Last: ports.GetLast()})
		}
		if reason := self.mapRefusal(ruleMap); reason != "" {
			self.alarm(SidecarBridgeAlarmMapRefused, rule.FirstAt, self.self, reason)
			continue
		}
		maps = append(maps, ruleMap)
	}
	return maps
}

// A map's target as the rules carry it: an address of a block read into the current one, host bits kept, so a target
// in one of S's exposed prefixes follows a cycled block as the prefix does; any other address as filed.
func (self *bridgeCompiler) mapTarget(target []byte) []byte {
	address, ok := netip.AddrFromSlice(target)
	if !ok || !address.Unmap().Is4() || len(self.blocks) == 0 {
		return bytes.Clone(target)
	}
	octets := address.Unmap().As4()
	value := uint32(octets[0])<<24 | uint32(octets[1])<<16 | uint32(octets[2])<<8 | uint32(octets[3])
	if !self.inBlocks(value) {
		return bytes.Clone(target)
	}
	value = bridgeCompileInBlock(self.blocks[0], value)
	return []byte{byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)}
}

// Whether address lies in the exposed prefix of one of S's subnet routes in force, read into the current block.
func (self *bridgeCompiler) exposedHolds(address uint32) bool {
	return slices.ContainsFunc(self.served, func(served *bridgeCompileServed) bool {
		return served.hasExposed && served.exposed.containsAddress(address)
	})
}

// Why a map is void here, empty for none: a target in a block outside S's own exposed prefixes, which is another
// host's overlay address or one a hop away (§17.6's rule 2), where one in them dials its served address at the hook
// (§17.6's exposed prefixes; owner decision 778); a target that is one of the daemon's listeners (D-BRIDGE-19); or a
// form the device role refuses, which would refuse the whole state.
func (self *bridgeCompiler) mapRefusal(ruleMap *bridge.BridgeRuleMap) string {
	target, ok := netip.AddrFromSlice(ruleMap.GetTarget())
	if !ok || !target.IsValid() || target.IsUnspecified() {
		return "a target that is no address"
	}
	target = target.Unmap()
	if target.Is4() {
		octets := target.As4()
		value := uint32(octets[0])<<24 | uint32(octets[1])<<16 | uint32(octets[2])<<8 | uint32(octets[3])
		if self.inBlocks(value) && !self.exposedHolds(value) {
			return "a target in the network's block outside this host's exposed prefixes"
		}
	}
	if ruleMap.GetTargetPort() != 0 && len(ruleMap.GetPorts()) != 1 {
		return "a target port with other than one port range"
	}
	firstPort, lastPort := uint32(1), uint32(math.MaxUint16)
	if ruleMap.GetTargetPort() != 0 {
		ports := ruleMap.GetPorts()[0]
		firstPort, lastPort = ruleMap.GetTargetPort(), ruleMap.GetTargetPort()+(ports.GetLast()-ports.GetFirst())
		if math.MaxUint16 < lastPort {
			return "a range that maps past 65535"
		}
	} else if 0 < len(ruleMap.GetPorts()) {
		firstPort, lastPort = math.MaxUint16, 0
		for _, ports := range ruleMap.GetPorts() {
			firstPort, lastPort = min(firstPort, ports.GetFirst()), max(lastPort, ports.GetLast())
		}
	}
	if ruleMap.GetProtocol() != 1 && bridgeCompileListenerHit(self.local.DaemonListeners, target, firstPort, lastPort) {
		return "a target that is one of the daemon's listeners"
	}
	return ""
}

// Whether a target address and port range reaches a daemon listener: a listener's port in the range on a loopback or
// unspecified target, or on the listener's own address. A listener that does not parse holds every port.
func bridgeCompileListenerHit(listeners []string, target netip.Addr, firstPort uint32, lastPort uint32) bool {
	for _, listener := range listeners {
		addrPort, err := netip.ParseAddrPort(listener)
		if err != nil {
			// a name, or no port: every port of a loopback or local target is the daemon's
			if target.IsLoopback() {
				return true
			}
			continue
		}
		port := uint32(addrPort.Port())
		if port < firstPort || lastPort < port {
			continue
		}
		listenerAddr := addrPort.Addr().Unmap()
		if target.IsLoopback() || listenerAddr == target {
			return true
		}
	}
	return false
}

// S's routes in force as served rows: each prefix of a subnet route, with its exposed prefix, or an exit's
// 0.0.0.0/0, by route id then prefix.
func (self *bridgeCompiler) servedRows() []*bridge.BridgeRuleServed {
	servedRows := []*bridge.BridgeRuleServed{}
	for _, served := range self.served {
		if served.exit {
			servedRows = append(servedRows, &bridge.BridgeRuleServed{
				RouteId: bytes.Clone(served.rule.RuleId), Kind: bridge.BridgeRouteKind_BRIDGE_ROUTE_KIND_EXIT,
				Prefix: &bridge.BridgeIpv4Prefix{}, DrainingSince: served.drainingSince, DrainUntil: served.drainUntil,
			})
			continue
		}
		for _, prefix := range served.prefixes {
			row := &bridge.BridgeRuleServed{
				RouteId: bytes.Clone(served.rule.RuleId), Kind: bridge.BridgeRouteKind_BRIDGE_ROUTE_KIND_SUBNET,
				Prefix: bridgeCompileWire(prefix), DrainingSince: served.drainingSince, DrainUntil: served.drainUntil,
			}
			if served.hasExposed {
				row.ExposedPrefix = bridgeCompileWire(served.exposed)
			}
			servedRows = append(servedRows, row)
		}
	}
	slices.SortFunc(servedRows, func(a *bridge.BridgeRuleServed, b *bridge.BridgeRuleServed) int {
		return cmp.Or(bytes.Compare(a.GetRouteId(), b.GetRouteId()), cmp.Compare(a.GetPrefix().GetAddress(), b.GetPrefix().GetAddress()),
			cmp.Compare(a.GetPrefix().GetLength(), b.GetPrefix().GetLength()))
	})
	return servedRows
}

// The subjects: each sidecar that reaches S, in sidecar_id order, with its rows. A client id the bindings hand two
// subjects is left out of both and alarms principal_mismatch: a sealed subject resolves through these ids, so one id
// must name one sidecar (QD-009), and the device role refuses a state that binds a client twice.
func (self *bridgeCompiler) subjects() []*bridge.BridgeRuleSubject {
	subjects := []*bridge.BridgeRuleSubject{}
	if self.selfDenied {
		return subjects
	}
	clientIdCounts := map[Id]int{}
	for _, reach := range self.reach {
		if reach.in {
			for _, clientId := range self.bindings.ClientIds(reach.sidecarId) {
				clientIdCounts[clientId] += 1
			}
		}
	}
	for _, reach := range self.reach {
		if !reach.in {
			continue
		}
		subject := &bridge.BridgeRuleSubject{SidecarId: reach.sidecarId.Bytes(), Tagged: reach.tagged}
		if !reach.tagged && reach.memberId != (Id{}) {
			subject.MemberId = reach.memberId.Bytes()
		}
		clientIds := self.bindings.ClientIds(reach.sidecarId)
		if len(clientIds) == 0 {
			self.wait(BridgeCompileWait{Kind: BridgeCompileWaitBinding, SidecarId: reach.sidecarId})
		}
		for _, clientId := range clientIds {
			if 1 < clientIdCounts[clientId] {
				self.alarm(SidecarBridgeAlarmPrincipalMismatch, 0, reach.sidecarId, "a client id the bindings give two sidecars")
				continue
			}
			subject.ClientIds = append(subject.ClientIds, clientId.Bytes())
		}
		subject.Dial = self.reachRows(reach.dial, bridgeCompileRowDial)
		subject.Route = self.reachRows(reach.route, bridgeCompileRowRoute)
		subject.Exit = self.reachRows(reach.exit, bridgeCompileRowExit)
		subject.Listener = self.reachRows(reach.listener, bridgeCompileRowDial)
		if 0 < len(subject.Listener) {
			subject.Addresses = self.addressesOf(reach.sidecarId)
		}
		subjects = append(subjects, subject)
	}
	return subjects
}

// Which of a subject's lists of rows reachRows builds.
type bridgeCompileRowKind int

const (
	bridgeCompileRowDial bridgeCompileRowKind = iota
	bridgeCompileRowRoute
	bridgeCompileRowExit
)

// The rows of a list of reach rules, by grant id, prefix, protocol and first port: each rule's protocols and port
// ranges, and on route rows its CIDRs' parts of what S serves, or for a rule with no CIDR that names S a destination
// what S serves whole (routeRowPrefixes). An activated grant's ports and prefixes are its sealed detail's, opened once
// a compile for both readings, each detail that does not open here waiting or alarming as bridge_compile_grants.go
// says: a port-limited dial grant's the ports it names at S (grantDialRule), and a route or exit grant's its prefixes
// and ports (grantRouteRule). A rule expired at t gives none.
func (self *bridgeCompiler) reachRows(rules []AclReachRule, kind bridgeCompileRowKind) []*bridge.BridgeRuleReach {
	rows := []*bridge.BridgeRuleReach{}
	for _, rule := range rules {
		if rule.ExpiresMs != 0 && rule.ExpiresMs <= self.t {
			continue
		}
		local := self.aclLocal.Rule(rule.RuleId)
		switch {
		case len(rule.GrantId) == 0:
			// a rule of the head, whose detail is the local policy's
		case kind != bridgeCompileRowDial:
			rule, local = self.grantRouteRule(rule)
		case rule.PortsLimited:
			local = self.grantDialRule(rule)
		}
		ports, ok := bridgeCompilePortRows(rule, local)
		if !ok {
			continue
		}
		prefixes := []*bridge.BridgeIpv4Prefix{nil}
		if kind == bridgeCompileRowRoute {
			prefixes = self.routeRowPrefixes(rule, local)
		}
		for _, prefix := range prefixes {
			for _, port := range ports {
				row := &bridge.BridgeRuleReach{Prefix: prefix, Protocol: port.protocol, Expires: rule.ExpiresMs}
				if 0 < len(rule.GrantId) {
					row.GrantId = bytes.Clone(rule.GrantId)
				}
				if port.ranged {
					row.Ports = []*bridge.BridgePortRange{{First: port.first, Last: port.last}}
				}
				rows = append(rows, row)
			}
		}
	}
	slices.SortStableFunc(rows, bridgeCompileReachCompare)
	return rows
}

// 12.2.4's order of a subject's rows, then the rest of each row, so equal rows sort alike.
func bridgeCompileReachCompare(a *bridge.BridgeRuleReach, b *bridge.BridgeRuleReach) int {
	firstPort := func(row *bridge.BridgeRuleReach) (uint32, uint32) {
		if len(row.GetPorts()) == 0 {
			return 0, 0
		}
		return row.GetPorts()[0].GetFirst(), row.GetPorts()[0].GetLast()
	}
	aFirst, aLast := firstPort(a)
	bFirst, bLast := firstPort(b)
	return cmp.Or(
		bytes.Compare(a.GetGrantId(), b.GetGrantId()),
		cmp.Compare(a.GetPrefix().GetAddress(), b.GetPrefix().GetAddress()),
		cmp.Compare(a.GetPrefix().GetLength(), b.GetPrefix().GetLength()),
		cmp.Compare(a.GetProtocol(), b.GetProtocol()),
		cmp.Compare(aFirst, bFirst),
		cmp.Compare(aLast, bLast),
		cmp.Compare(a.GetExpires(), b.GetExpires()),
	)
}

// One protocol and port range of a rule.
type bridgeCompilePortRow struct {
	protocol uint32
	ranged   bool
	first    uint32
	last     uint32
}

// A rule's protocols and ports as rows take them: every protocol for one that limits no ports; for one that does, each
// of its local ranges, an any-protocol range split into TCP and UDP since ICMP has no port; and false, no row, for a
// port-limited rule whose ports the device does not hold.
func bridgeCompilePortRows(rule AclReachRule, local *AclLocalRule) ([]bridgeCompilePortRow, bool) {
	if !rule.PortsLimited {
		return []bridgeCompilePortRow{{protocol: 0}}, true
	}
	if local == nil {
		return nil, false
	}
	rows := []bridgeCompilePortRow{}
	for _, ports := range local.Ports {
		every := ports.First == 0 && ports.Last == math.MaxUint16
		first, last := max(1, ports.First), min(ports.Last, math.MaxUint16)
		switch ports.Protocol {
		case 0:
			if every {
				rows = append(rows, bridgeCompilePortRow{protocol: 0})
				continue
			}
			rows = append(rows,
				bridgeCompilePortRow{protocol: aclIpProtocolTcp, ranged: true, first: first, last: last},
				bridgeCompilePortRow{protocol: aclIpProtocolUdp, ranged: true, first: first, last: last})
		case aclIpProtocolTcp, aclIpProtocolUdp:
			rows = append(rows, bridgeCompilePortRow{protocol: ports.Protocol, ranged: !every, first: first, last: last})
		case aclIpProtocolIcmp:
			rows = append(rows, bridgeCompilePortRow{protocol: aclIpProtocolIcmp})
		}
	}
	return rows, 0 < len(rows)
}

// A route rule's prefixes on S's route rows: each part of a subnet prefix S serves that one of its CIDRs covers, and
// that part of a remapped route's exposed prefix, which is what a flow to it is sent to. A rule that names no ip:
// destination and no autogroup:internet gives each subnet prefix S serves whole, with its exposed prefix, where its
// subject destinations name S for the source, and none where they do not (owner decision 575); S's exits are no
// subnet prefix, so it reaches none of them. None for a rule whose CIDRs the device does not hold.
func (self *bridgeCompiler) routeRowPrefixes(rule AclReachRule, local *AclLocalRule) []*bridge.BridgeIpv4Prefix {
	prefixes := []*bridge.BridgeIpv4Prefix{}
	if local == nil {
		return prefixes
	}
	add := func(prefix bridgePrefix) {
		if !slices.ContainsFunc(prefixes, func(held *bridge.BridgeIpv4Prefix) bool {
			return held.GetAddress() == prefix.address && held.GetLength() == prefix.length
		}) {
			prefixes = append(prefixes, bridgeCompileWire(prefix))
		}
	}
	if aclRouteBySubject(local, rule.Internet) {
		if !rule.ViaDestination {
			return prefixes
		}
		for _, served := range self.served {
			for _, prefix := range served.prefixes {
				add(prefix)
				if served.hasExposed {
					add(bridgePrefix{address: served.exposed.address, length: prefix.length})
				}
			}
		}
		return prefixes
	}
	for _, cidr := range local.Cidrs {
		covered, ok := bridgeCompileCidr(cidr)
		if !ok {
			continue
		}
		for _, served := range self.served {
			for _, prefix := range served.prefixes {
				var part bridgePrefix
				switch {
				case covered.contains(prefix):
					part = prefix
				case prefix.contains(covered):
					part = covered
				default:
					continue
				}
				add(part)
				if served.hasExposed {
					add(bridgePrefix{address: served.exposed.address + (part.address - prefix.address), length: part.length})
				}
			}
		}
	}
	return prefixes
}

// S's default route (§17.9's egress spec): the rows' mode for S, and under exits the exits of the ledger's spec that
// mode comes from (egressSpec), each a link, and whether that spec requires S's devices to keep default egress on
// (QD-1053), which ur tun holds the person's choice to.
func (self *bridgeCompiler) egress() *bridge.BridgeRuleEgress {
	mode := self.acl.EgressMode(self.selfSubject)
	egress := &bridge.BridgeRuleEgress{Mode: mode}
	if mode != bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS {
		if mode != bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE {
			egress.Mode = bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO
		}
		return egress
	}
	spec := self.egressSpec()
	if spec == nil {
		return egress
	}
	egress.RequireDefaultEgress = spec.RequireDefaultEgress
	exits := slices.Clone(spec.ExitSidecarIds)
	if len(spec.ExitTagId) == len(Id{}) {
		tagId := Id(spec.ExitTagId)
		for _, sidecarId := range self.state.SidecarIds() {
			if sidecar := self.state.Sidecar(sidecarId); sidecar != nil && slices.Contains(sidecar.TagIds, tagId) {
				exits = append(exits, sidecarId)
			}
		}
	}
	slices.SortFunc(exits, Id.Cmp)
	for _, exitId := range slices.Compact(exits) {
		if exitId == self.self {
			continue
		}
		if row, standing := self.state.standingSidecar(exitId, self.t); !standing || self.pairedReachOnly(row) {
			continue
		}
		ruleId, drainingSince, drainUntil, usable := self.egressExit(exitId)
		if !usable {
			continue
		}
		link := self.link(exitId)
		if link == nil {
			continue
		}
		link.RuleId, link.DrainingSince, link.DrainUntil = ruleId, drainingSince, drainUntil
		index := slices.IndexFunc(egress.Exits, func(held *bridge.BridgeRuleLink) bool {
			return bytes.Equal(held.GetTargetClientId(), link.GetTargetClientId())
		})
		switch {
		case index < 0:
			egress.Exits = append(egress.Exits, link)
		case egress.Exits[index].GetDrainingSince() != 0 && drainingSince == 0:
			// one client serves both exits, and new connections leave a draining link, as an entry's do (routeEntry)
			egress.Exits[index] = link
		}
	}
	return egress
}

// Whether S can leave through an exit its spec names (§17.9's approved exit), with the exit route it leaves by and that
// route's drain: an exit with no hard deny, whose exit route is in force and which a rule lets S leave by, the two its
// hook asks of each flow (§17.6's rule 7), a route withdrawn to drain until its drain's end; and with no document any
// exit for an untagged S, whose flows rule 4 passes, under a route or none. One whose hook would refuse every flow is no
// exit S can use: it would hold its share of S's connections beside an exit that works, and ur tun would take the
// host's default route for it.
func (self *bridgeCompiler) egressExit(exitId Id) (ruleId []byte, drainingSince int64, drainUntil int64, usable bool) {
	if exitState := self.acl.sidecarState(exitId); exitState == nil || exitState.hardDeny(self.t) != 0 {
		return nil, 0, 0, false
	}
	if !self.hasDocument && !self.selfTagged {
		return self.exitRuleId(exitId), 0, 0, true
	}
	ruleId, drainingSince, drainUntil = self.exitRoute(exitId)
	if ruleId == nil || len(self.exitRules(self.acl.ExitRules(self.selfSubject, AclSidecarSubject(exitId), self.now))) == 0 {
		return nil, 0, 0, false
	}
	return ruleId, drainingSince, drainUntil, true
}

// The egress spec S's exits come from.
func (self *bridgeCompiler) egressSpec() *BridgeLedgerEgress {
	return bridgeEgressSpecOf(self.ledger.Egress(), self.acl, self.self)
}

// The one of specs, the ledger's in subject order, that sidecarId's mode comes from, in the order AclState.EgressMode
// takes the mode: its own, else the network's for tag:enclave where it holds that tag (QD-1704), else the first naming
// an atom it holds; nil for none.
func bridgeEgressSpecOf(specs []*BridgeLedgerEgress, acl *AclState, sidecarId Id) *BridgeLedgerEgress {
	for _, spec := range specs {
		if spec.Subject == sidecarId {
			return spec
		}
	}
	sidecarState := acl.sidecarState(sidecarId)
	if sidecarState == nil {
		return nil
	}
	var held *BridgeLedgerEgress
	for _, spec := range specs {
		if !acl.sidecarHoldsEgressSubject(sidecarState, spec.Subject) {
			continue
		}
		if spec.Subject == aclEnclaveTagAtom {
			return spec
		}
		if held == nil {
			held = spec
		}
	}
	return held
}

// The compute block's exits (DESIGN-COMPUTE §16.4, §22.4's Path row; QD-1478): each exit selector of fetch, connect,
// calendar and git under exits, a tool the block turns off left out, each selector once and by its text, resolved as
// egress resolves a spec's exits, tag: to every sidecar carrying the tag the policy's tags file names and sidecar: to
// its own, and each standing sidecar of those other than S, with no hard deny at t, as the reach pass leaves a
// suspended one out, that advertises an exit route in force and not draining a link, its rule that route's
// (exitRuleId). A selector that resolves to no such exit is left out, so the egress finds none for it and refuses,
// closed, as it does for a target with no binding yet, which waits. None unless the host asks, under no block, or for
// a denied S.
func (self *bridgeCompiler) computeExits() []*bridge.BridgeRuleComputeExit {
	computeExits := []*bridge.BridgeRuleComputeExit{}
	if !self.local.LinkComputeExits || self.selfDenied || self.aclLocal == nil {
		return computeExits
	}
	block := self.aclLocal.Compute
	if block == nil {
		block = &AclComputeBlock{}
	}
	routes := []*AclComputeRoute{block.Fetch, block.Calendar, block.Git}
	if block.Connect != nil {
		routes = append(routes, &block.Connect.AclComputeRoute)
	}
	if self.local.modelExitOnly {
		routes = nil
	}
	selectors := []AclSelector{}
	for _, route := range routes {
		if route == nil || route.Egress != AclComputeEgressExits || route.Exit == nil || (route.Enabled != nil && !*route.Enabled) {
			continue
		}
		if !slices.Contains(selectors, *route.Exit) {
			selectors = append(selectors, *route.Exit)
		}
	}
	if block.ModelEgress == "" || block.ModelEgress == AclComputeModelEgressAny || block.ModelEgress == AclComputeModelEgressExits {
		for _, id := range self.local.ModelExitIds {
			reach := self.reachOf(id)
			if reach == nil || !slices.ContainsFunc(reach.viaExit, func(rule AclReachRule) bool { return rule.Internet }) {
				continue
			}
			selector := AclSelector{Kind: AclSelectorSidecar, Id: id}
			if !slices.Contains(selectors, selector) {
				selectors = append(selectors, selector)
			}
		}
	}
	slices.SortFunc(selectors, func(a AclSelector, b AclSelector) int { return cmp.Compare(a.String(), b.String()) })
	for _, selector := range selectors {
		exitIds := []Id{}
		switch selector.Kind {
		case AclSelectorSidecar:
			exitIds = append(exitIds, selector.Id)
		case AclSelectorTag:
			tagIndex := slices.IndexFunc(self.aclLocal.Names, func(name AclLocalName) bool { return name.Text == selector.String() })
			if tagIndex < 0 {
				// a tag the tags file does not hold names no sidecar
				continue
			}
			tagId := self.aclLocal.Names[tagIndex].Id
			for _, sidecarId := range self.state.SidecarIds() {
				if sidecar := self.state.Sidecar(sidecarId); sidecar != nil && slices.Contains(sidecar.TagIds, tagId) {
					exitIds = append(exitIds, sidecarId)
				}
			}
		}
		slices.SortFunc(exitIds, Id.Cmp)
		computeExit := &bridge.BridgeRuleComputeExit{Exit: selector.String()}
		for _, exitId := range slices.Compact(exitIds) {
			if exitId == self.self {
				continue
			}
			if _, standing := self.state.standingSidecar(exitId, self.t); !standing {
				continue
			}
			if exitState := self.acl.sidecarState(exitId); exitState == nil || exitState.hardDeny(self.t) != 0 {
				continue
			}
			ruleId := self.exitRuleId(exitId)
			if ruleId == nil {
				continue
			}
			link := self.link(exitId)
			if link == nil {
				continue
			}
			// what a compute block calls through an exit stays on the relay
			link.Direct = false
			link.RuleId = ruleId
			if !slices.ContainsFunc(computeExit.Links, func(held *bridge.BridgeRuleLink) bool {
				return bytes.Equal(held.GetTargetClientId(), link.GetTargetClientId())
			}) {
				computeExit.Links = append(computeExit.Links, link)
			}
		}
		if 0 < len(computeExit.Links) {
			computeExits = append(computeExits, computeExit)
		}
	}
	return computeExits
}

// The id of the lowest exit route in force an exit advertises, one draining left out, nil for none.
func (self *bridgeCompiler) exitRuleId(exitId Id) []byte {
	ruleId, drainingSince, _ := self.exitRoute(exitId)
	if drainingSince != 0 {
		return nil
	}
	return ruleId
}

// The exit route an exit advertises: the lowest id in force, else the one withdrawn to drain that drains longest, with
// its drain; nil for none.
func (self *bridgeCompiler) exitRoute(exitId Id) (ruleId []byte, drainingSince int64, drainUntil int64) {
	if self.pairedReachOnly(self.state.SidecarRow(exitId)) {
		return nil, 0, 0
	}
	for _, rule := range self.ledger.Rules(bridge.SignedType_SIGNED_BRIDGE_ROUTE) {
		if rule.Owner != exitId || rule.Route.GetKind() != bridge.BridgeRouteKind_BRIDGE_ROUTE_KIND_EXIT {
			continue
		}
		inForce, since, until := self.ruleInForce(rule)
		switch {
		case !inForce:
		case since == 0:
			return bytes.Clone(rule.RuleId), 0, 0
		case ruleId == nil || drainUntil < until:
			ruleId, drainingSince, drainUntil = bytes.Clone(rule.RuleId), since, until
		}
	}
	return ruleId, drainingSince, drainUntil
}
