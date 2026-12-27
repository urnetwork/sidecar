// The reads BRIDGE's compiler takes reach from (DESIGN-DETAILS 12.2.4's steps 2 and 7, 12.7's ACL-M2-17). The one-flow
// checks return the first rule that allows; a compile needs every one, since each becomes a row of a subject's reach with
// its own grant id, expiry and ports. DialRules, RouteRules and ExitRules run the checks' own search (acl_eval.go's
// nextSubjectRule and nextResourceRule, and routeTakes) to its end, so each is empty exactly where its check refuses:
//
//	DialRules(s, d)   MayDial(s, d): dial rules from s whose subject targets name d, autogroup:self where the two share
//	                  an owner or sponsor; a socket dial reaches no subject here, as in MayDial
//	RouteRules(s, v)  MayRoute(s, a, v) for an address a that is no public one: route rules from s whose via subjects
//	                  hold v, their AclRule.via or, for a rule that names none, the advertisers whose approved routes
//	                  name it in the rows' BridgeRows (QD-004, QD-764)
//	ExitRules(s, v)   MayRoute(s, a, v) for a public address a: the same rules, an autogroup:internet one included only
//	                  through its own vias (QD-764), since rows hold no prefix to tell a rule's public destinations
//	                  from its private ones; a compile holds a rule to its public part by Internet and its prefixes
//
// Each answers in rule id order, every rule and activated grant in force at now, and nothing for a hard-denied end. A
// rule's ports and prefixes are the device's: a rule of the head's from AclLocalPolicy.Rule by RuleId
// (plan-BRIDGE-gate-row-prefixes #1), and an activated grant's from its sealed detail, which a device holding the
// config key of its generation opens and reads by the one reader every reader reads it by (acl_grant_route.go's
// aclReadGrantRoute; owner decision 679, QD-1164). A route rule with no via reaches exactly its advertisers here, as in
// MayRoute and at the contract gate, and nothing before an approved route names it.
//
// A route rule that names no ip: destination and no autogroup:internet holds no prefix of its own: it reaches, through
// each advertiser its via subjects hold for the source that is also among its subject destinations for that source,
// every prefix of that advertiser's subnet routes in force, whole (§8.4's readings; owner decision 575, QD-1019). So
// RouteRules answers ViaDestination beside each rule, the compile, AclEngine.AllowRoute and Check's ip ranges read a
// rule's detail through aclRouteBySubject, and StandingCovers covers a subnet route by such a rule whose via and
// destinations both name its advertiser. An activated grant whose opened detail names no prefix reaches its
// advertisers' routes so too. An exit is never reached this way, and a rule whose detail the device does not hold or
// cannot read, a document rule's local detail missing or an activated grant's sealed detail not opening here or not
// sealed at all (QD-003), reaches nothing by it.
//
// EgressMode exports the mode the contract gate's egressRestricted reads (§17.9's egress spec, D-BRIDGE-13), and
// StandingCovers answers 12.2.4's "in force" for a bridge rule filed with no approval.
//
// Pure, with no clock, no lock and no map order, on every leg, the ios_extension leg's list naming this file: root Id,
// no connect type. Nothing here creates, derives or unwraps a key, so nothing calls testHookSecret.

package sidecar

import (
	"bytes"
	"math"
	"net/netip"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One rule or activated grant by which a source holds a reach. Its slices point into the state's rows, which the caller
// must not change.
type AclReachRule struct {
	// The row's rule_id: a document's, the implicit document's or a kind default's 16 bytes, or an activated grant's
	// grant_id (plan-ACL-folded-grant-state #2), by which AclLocalPolicy.Rule finds its ports and prefixes.
	RuleId []byte
	// An activated grant's grant_id, which a GrantRevoke names: the same bytes as RuleId. Nil for a rule of the head.
	GrantId []byte
	// ms since the epoch; 0 none.
	ExpiresMs int64
	// Whether the rule's ip field names ports, which only AclLocalPolicy holds; for an activated grant, whether its
	// action carries a sealed_detail, whose ports a reader opens (aclReadGrantRoute).
	PortsLimited bool
	// Whether its dst names autogroup:internet, which takes public destinations through its via subjects; any other
	// rule takes them only by a prefix that holds them, 0.0.0.0/0, which only AclLocalPolicy or an activated grant's
	// sealed detail holds.
	Internet bool
	// On RouteRules' and ExitRules' answers, whether the rule's subject destinations name the via for this source: an
	// atom the via holds, its id, or autogroup:self where the two share an owner or sponsor. A route rule that names no
	// prefix reaches the via's subnet routes in force only where this holds (owner decision 575). False on DialRules'.
	ViaDestination bool
}

// One advertiser's subnet routes in force, as a route rule that names no prefix reaches them.
type AclServedRoute struct {
	Advertiser Id
	// Each prefix its subnet routes in force serve, and a remapped route's exposed prefix as a sender addresses it.
	Prefixes []netip.Prefix
}

// The subnet routes in force by advertiser, which a route rule that names no ip: destination and no autogroup:internet
// reaches whole through an advertiser its destinations name (§8.4's readings; owner decision 575). Rows carry no prefix
// (D-BRIDGE-6), so an AclState holds none: BRIDGE's compile answers these from its ledger at the state it compiled
// (BridgeCompiled.ServedRoutes), and AclEngine.AllowRoute and Check's ip ranges read them. Never changed once built, so
// safe for concurrent use; a nil one serves nothing.
type AclServedRoutes struct {
	// in advertiser order, one an advertiser, its prefixes in address then length order, none twice
	routes []AclServedRoute
}

// The routes by advertiser, an advertiser named twice holding the prefixes of both. An invalid prefix is left out, and
// so is an advertiser with none. The caller's slices are not kept.
func NewAclServedRoutes(routes []AclServedRoute) *AclServedRoutes {
	served := &AclServedRoutes{}
	for _, route := range routes {
		index, found := slices.BinarySearchFunc(served.routes, route.Advertiser, func(held AclServedRoute, advertiser Id) int {
			return held.Advertiser.Cmp(advertiser)
		})
		if !found {
			served.routes = slices.Insert(served.routes, index, AclServedRoute{Advertiser: route.Advertiser})
		}
		for _, prefix := range route.Prefixes {
			if prefix.IsValid() {
				served.routes[index].Prefixes = append(served.routes[index].Prefixes, prefix.Masked())
			}
		}
	}
	for i := range served.routes {
		slices.SortFunc(served.routes[i].Prefixes, func(a netip.Prefix, b netip.Prefix) int {
			if order := a.Addr().Compare(b.Addr()); order != 0 {
				return order
			}
			return a.Bits() - b.Bits()
		})
		served.routes[i].Prefixes = slices.Compact(served.routes[i].Prefixes)
	}
	served.routes = slices.DeleteFunc(served.routes, func(route AclServedRoute) bool { return len(route.Prefixes) == 0 })
	return served
}

// An advertiser's prefixes, in address then length order, nil for one that serves none. The caller must not change them.
func (self *AclServedRoutes) Prefixes(advertiser Id) []netip.Prefix {
	if self == nil {
		return nil
	}
	index, found := slices.BinarySearchFunc(self.routes, advertiser, func(held AclServedRoute, target Id) int {
		return held.Advertiser.Cmp(target)
	})
	if !found {
		return nil
	}
	return self.routes[index].Prefixes
}

// Whether a subnet route in force of the advertiser's serves the address. Allocates nothing.
func (self *AclServedRoutes) serves(advertiser Id, address netip.Addr) bool {
	if !address.IsValid() {
		return false
	}
	for _, prefix := range self.Prefixes(advertiser) {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

// The advertisers one of whose subnet routes in force holds the whole of prefix, in advertiser order; none for an
// invalid prefix or a nil set.
func (self *AclServedRoutes) advertisersHolding(prefix netip.Prefix) []Id {
	if self == nil || !prefix.IsValid() {
		return nil
	}
	advertisers := []Id{}
	for _, route := range self.routes {
		if slices.ContainsFunc(route.Prefixes, func(served netip.Prefix) bool {
			return served.Bits() <= prefix.Bits() && served.Contains(prefix.Addr())
		}) {
			advertisers = append(advertisers, route.Advertiser)
		}
	}
	return advertisers
}

// Whether a route rule reaches its subject destinations' routes in force rather than prefixes of its own (§8.4's
// readings; owner decision 575): the device holds its detail, a rule of the head's local one or an activated grant's
// opened sealed detail (aclReadGrantRoute), which names no prefix, and it names no autogroup:internet. False for a rule
// whose detail the device does not hold or cannot read, local nil, the closed direction (QD-003).
func aclRouteBySubject(local *AclLocalRule, internet bool) bool {
	return local != nil && len(local.Cidrs) == 0 && !internet
}

// A rule as the enumerators answer it.
func aclReachRuleOf(rule *aclRule) AclReachRule {
	reach := AclReachRule{
		RuleId:       rule.row.GetRuleId(),
		ExpiresMs:    rule.expiresMs,
		PortsLimited: rule.portsLimited,
		Internet:     rule.internetTarget,
	}
	if len(rule.row.GetSourceRuleId()) != 0 {
		reach.GrantId = rule.row.GetRuleId()
	}
	return reach
}

// Rules in rule id order. Compiled rows are in that order already, so this only holds rows from elsewhere to it.
func aclSortReachRules(reach []AclReachRule) []AclReachRule {
	slices.SortStableFunc(reach, func(a AclReachRule, b AclReachRule) int {
		return bytes.Compare(a.RuleId, b.RuleId)
	})
	return reach
}

// Every rule in force at now by which source may dial destination, in rule id order: MayDial's search to its end.
func (self *AclState) DialRules(source AclSubject, destination AclSubject, now time.Time) []AclReachRule {
	nowMs := now.UnixMilli()
	sourceResolved := self.resolve(&source, nowMs)
	destinationResolved := self.resolve(&destination, nowMs)
	if sourceResolved.deny != 0 || destinationResolved.deny != 0 {
		return nil
	}
	dial := uint32(1) << uint32(protocol.AclAction_ACL_ACTION_DIAL)
	var reach []AclReachRule
	next := func(from int32) *aclRule {
		return self.nextSubjectRule(&sourceResolved, &destinationResolved, nowMs, dial, nil, false, from)
	}
	for rule := next(0); rule != nil; rule = next(rule.index + 1) {
		reach = append(reach, aclReachRuleOf(rule))
	}
	return aclSortReachRules(reach)
}

// Every rule in force at now by which source may route through via to an address that is no public one, in rule id
// order: MayRoute's search to its end. The prefixes are the device's to meet (AclLocalPolicy).
func (self *AclState) RouteRules(source AclSubject, via AclSubject, now time.Time) []AclReachRule {
	return self.routeRules(source, via, now.UnixMilli())
}

// Every rule in force at now by which source may reach public destinations through via, an exit, in rule id order:
// MayRoute's search to its end for a public address. Rows tell no public destination from a private one, so these are
// RouteRules' rules; an autogroup:internet one answers Internet, and any other reaches public destinations only by a
// prefix that holds them, which AclLocalPolicy holds.
func (self *AclState) ExitRules(source AclSubject, via AclSubject, now time.Time) []AclReachRule {
	return self.routeRules(source, via, now.UnixMilli())
}

// RouteRules' and ExitRules' search.
func (self *AclState) routeRules(source AclSubject, via AclSubject, nowMs int64) []AclReachRule {
	sourceResolved := self.resolve(&source, nowMs)
	viaResolved := self.resolve(&via, nowMs)
	if sourceResolved.deny != 0 || viaResolved.deny != 0 {
		return nil
	}
	match := func(rule *aclRule) bool {
		return self.routeTakes(&sourceResolved, &viaResolved, rule)
	}
	var reach []AclReachRule
	next := func(from int32) *aclRule {
		return self.nextResourceRule(&sourceResolved, nowMs, protocol.AclAction_ACL_ACTION_ROUTE, match, from)
	}
	for rule := next(0); rule != nil; rule = next(rule.index + 1) {
		reachRule := aclReachRuleOf(rule)
		reachRule.ViaDestination = self.targetsSubject(&sourceResolved, &viaResolved, rule)
		reach = append(reach, reachRule)
	}
	return aclSortReachRules(reach)
}

// tag:enclave's atom, hashed once: the contract gate reads it for every subject and allocates nothing.
var aclEnclaveTagAtom = EnclaveTagAtom()

// The egress mode the rows' BridgeRows give a subject (§17.9's egress spec): the mode of the row naming its sidecar or
// client id, else the network's for tag:enclave where it holds that tag, which goes before the sponsor's for the
// enclave's own tag (QD-1704), else of the first row, in the rows' subject order, naming an atom it holds, which is the
// spec whose exits 12.2.4's step 7 takes; auto where no row names it. Every row is exits or none, since auto removes a
// subject's row (bridge_rows.go), so a mode other than auto is what the contract gate refuses Public contracts on
// (§8.10). Bytes no verifier folded, or a field this build cannot name, anywhere in the section, its route rows
// included, read as none, the closed direction ParseBridgeRows takes. A hard-denied subject is answered too: every gate
// refuses it on its own.
func (self *AclState) EgressMode(subject AclSubject) bridge.BridgeEgressMode {
	resolved := self.resolve(&subject, 0)
	return self.egressMode(&resolved)
}

// EgressMode for a resolved subject, read from AclRows.bridge's bytes in place, so it allocates nothing.
func (self *AclState) egressMode(resolved *aclResolved) bridge.BridgeEgressMode {
	// whether a row's subject is an atom the subject holds: a tag, a group, a derived atom or an autogroup
	holdsAtom := func(subject Id) bool {
		if resolved.sidecar != nil {
			return self.sidecarHoldsEgressSubject(resolved.sidecar, subject)
		}
		index, found := self.atomIndexes[subject]
		return found && self.holdsAtom(resolved, index)
	}
	if self.bridgeMalformed {
		return bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE
	}
	var direct, enclaves, held bridge.BridgeEgressMode
	data := self.rows.GetBridge()
	for 0 < len(data) {
		number, wireType, n := protowire.ConsumeTag(data)
		if n < 0 || (number != 1 && number != 2) || wireType != protowire.BytesType {
			return bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE
		}
		data = data[n:]
		row, n := protowire.ConsumeBytes(data)
		if n < 0 {
			return bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE
		}
		data = data[n:]
		if number == 2 {
			// a route row (QD-764), which the state's build read whole
			continue
		}
		subject, mode, ok := aclEgressRow(row)
		if !ok || (mode != bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS && mode != bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE) {
			return bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE
		}
		switch {
		case direct == bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_UNSPECIFIED && resolved.subject.Id == subject:
			direct = mode
		case enclaves == bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_UNSPECIFIED && subject == aclEnclaveTagAtom && holdsAtom(subject):
			enclaves = mode
		case held == bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_UNSPECIFIED && holdsAtom(subject):
			held = mode
		}
	}
	switch {
	case direct != bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_UNSPECIFIED:
		return direct
	case enclaves != bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_UNSPECIFIED:
		return enclaves
	case held != bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_UNSPECIFIED:
		return held
	}
	return bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO
}

// Whether an egress row's subject is an atom the sidecar holds. The tags of its admission count by themselves: one that
// no rule names has no index, as an enclave's own tag has none, and an agents' incarnation takes no rule's atoms at all,
// while the network's row and its sponsor's still say how it leaves (QD-1704).
func (self *AclState) sidecarHoldsEgressSubject(sidecar *aclSidecarState, subject Id) bool {
	if sidecar.facts != nil && slices.Contains(sidecar.facts.TagIds, subject) {
		return true
	}
	index, found := self.atomIndexes[subject]
	if !found {
		return false
	}
	_, holds := slices.BinarySearch(sidecar.atoms, index)
	return holds
}

// One BridgeEgressRow's subject and mode, false for bytes CompileBridgeRows never writes.
func aclEgressRow(row []byte) (Id, bridge.BridgeEgressMode, bool) {
	var subject Id
	var mode bridge.BridgeEgressMode
	subjectSet := false
	for 0 < len(row) {
		number, wireType, n := protowire.ConsumeTag(row)
		if n < 0 {
			return Id{}, 0, false
		}
		row = row[n:]
		switch {
		case number == 1 && wireType == protowire.BytesType:
			value, n := protowire.ConsumeBytes(row)
			if n < 0 || len(value) != len(Id{}) {
				return Id{}, 0, false
			}
			subject, subjectSet = Id(value), true
			row = row[n:]
		case number == 2 && wireType == protowire.VarintType:
			value, n := protowire.ConsumeVarint(row)
			if n < 0 {
				return Id{}, 0, false
			}
			mode = bridge.BridgeEgressMode(value)
			row = row[n:]
		default:
			return Id{}, 0, false
		}
	}
	return subject, mode, subjectSet
}

// Whether a grant of the policy in force covers a bridge rule filed with no approval, which 12.2.4 holds in force only
// while one does (§17.7: a standing grant activates it):
//
//	route   a route rule of the head among the ids its route_rule_ids name, in force at now, whose prefixes hold every
//	        prefix of a subnet route, or for an exit route reach public destinations (autogroup:internet, or a /0 such as
//	        a bare * gives), and whose via, AclRule.via, holds its advertiser; a rule that names no via is held by every
//	        advertiser whose route names it (QD-004, QD-764); a rule that names no ip: destination and no
//	        autogroup:internet covers a subnet route whole where its subject destinations name the advertiser too, and
//	        no exit (owner decision 575)
//	map     a dial rule of the head in force at now whose subject targets name its host, autogroup:self naming any host
//	        with an owner or sponsor, and whose ports cover the map's protocol and ports
//
// With no document an untagged owner's rules are covered (owner decision 120), and a tagged owner's only by the implicit
// document's rules, which this judges as it does a document's. A rule of the head is the document's or the implicit
// one's: an activated grant is no standing grant. Ports and prefixes are this policy's; a nil policy with no document
// reads the implicit document's own, so it judges as CompileAclLocal's, and a nil one under a document holds none, so a
// map is covered only by a rule that limits no ports and a route by none, a rule with no prefix included, since whether
// it names one is the policy's to say: the closed direction AclEngine takes. The owner must be a sidecar the state admits
// with no hard deny at now. Whether the rule's body is active is the ledger's to say.
func (self *AclLocalPolicy) StandingCovers(state *AclState, rule *BridgeLedgerRule, now time.Time) bool {
	if state == nil || rule == nil {
		return false
	}
	nowMs := now.UnixMilli()
	owner := state.sidecarState(rule.Owner)
	if owner == nil || owner.hardDeny(nowMs) != 0 {
		return false
	}
	if !state.HasDocument() && !owner.tagged {
		return true
	}
	local := self
	if local == nil && !state.HasDocument() {
		local = aclImplicitLocalPolicy()
	}
	switch {
	case rule.SignedType == bridge.SignedType_SIGNED_BRIDGE_ROUTE && rule.Route != nil:
		return local.routeCovered(state, owner, rule.RouteRuleIds, rule.Route, nowMs)
	case rule.SignedType == bridge.SignedType_SIGNED_BRIDGE_MAP && rule.Map != nil:
		return local.mapCovered(state, owner, rule.Map, nowMs)
	}
	return false
}

// Whether a rule of the head among routeRuleIds holds a route for its advertiser.
func (self *AclLocalPolicy) routeCovered(state *AclState, advertiser *aclSidecarState, routeRuleIds [][]byte,
	route *bridge.BridgeRouteBody, nowMs int64) bool {
	prefixes := []netip.Prefix{}
	for _, wirePrefix := range route.GetPrefixes() {
		if wirePrefix == nil || 32 < wirePrefix.GetLength() {
			return false
		}
		address := wirePrefix.GetAddress()
		prefix := netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(address >> 24), byte(address >> 16), byte(address >> 8), byte(address)}),
			int(wirePrefix.GetLength()))
		if prefix.Masked() != prefix {
			return false
		}
		prefixes = append(prefixes, prefix)
	}
	exit := route.GetKind() == bridge.BridgeRouteKind_BRIDGE_ROUTE_KIND_EXIT
	if !exit && (route.GetKind() != bridge.BridgeRouteKind_BRIDGE_ROUTE_KIND_SUBNET || len(prefixes) == 0) {
		return false
	}
	// whether every prefix lies in one of the cidrs, a /0 holding none inside loopback or link-local, which it leaves
	// out (§8.4)
	holdsPrefixes := func(cidrs []netip.Prefix) bool {
		for _, prefix := range prefixes {
			held := slices.ContainsFunc(cidrs, func(cidr netip.Prefix) bool {
				if cidr.Bits() == 0 && (prefix.Addr().IsLoopback() || prefix.Addr().IsLinkLocalUnicast()) {
					return false
				}
				return cidr.Addr().Is4() == prefix.Addr().Is4() && cidr.Bits() <= prefix.Bits() && cidr.Contains(prefix.Addr())
			})
			if !held {
				return false
			}
		}
		return true
	}
	// whether a cidr is IPv4's 0.0.0.0/0, which reaches public destinations as an exit does
	ipv4Default := func(cidr netip.Prefix) bool {
		return cidr.Bits() == 0 && cidr.Addr().Is4()
	}
	for _, routeRuleId := range routeRuleIds {
		for i := range state.rules {
			rule := &state.rules[i]
			if !bytes.Equal(rule.row.GetRuleId(), routeRuleId) || !state.standingRule(rule, nowMs, protocol.AclAction_ACL_ACTION_ROUTE) {
				continue
			}
			if rule.viaNamed && !state.namesVia(advertiser, rule) {
				continue
			}
			local := self.Rule(rule.row.GetRuleId())
			if exit {
				if rule.internetTarget || (local != nil && slices.ContainsFunc(local.Cidrs, ipv4Default)) {
					return true
				}
				continue
			}
			if aclRouteBySubject(local, rule.internetTarget) {
				// no prefix of its own: the routes of the advertisers its destinations name (owner decision 575)
				if state.namesTarget(advertiser, rule) {
					return true
				}
				continue
			}
			if local != nil && holdsPrefixes(local.Cidrs) {
				return true
			}
		}
	}
	return false
}

// Whether a dial rule of the head names the map's host and covers its ports: an ICMP map by icmp:* or *; a TCP or UDP
// map's every range, none meaning every port, by the union of its protocol's ranges and the any-protocol ones; another
// protocol only by a rule that limits no ports.
func (self *AclLocalPolicy) mapCovered(state *AclState, host *aclSidecarState, body *bridge.BridgeMapBody, nowMs int64) bool {
	protocolNumber := body.GetProtocol()
	// whether the union of the ranges of the map's protocol, and of any protocol, holds first to last
	coverRange := func(ports []AclPortRange, first uint32, last uint32) bool {
		for next := first; ; {
			advanced := false
			for _, held := range ports {
				if (held.Protocol == 0 || held.Protocol == protocolNumber) && held.First <= next && next <= held.Last {
					if last <= held.Last {
						return true
					}
					next = held.Last + 1
					advanced = true
				}
			}
			if !advanced {
				return false
			}
		}
	}
	cover := func(ports []AclPortRange) bool {
		switch protocolNumber {
		case aclIpProtocolIcmp:
			return slices.ContainsFunc(ports, func(held AclPortRange) bool {
				return held.Protocol == aclIpProtocolIcmp || (held.Protocol == 0 && held.First == 0 && held.Last == math.MaxUint16)
			})
		case aclIpProtocolTcp, aclIpProtocolUdp:
		default:
			return false
		}
		if len(body.GetPorts()) == 0 {
			return coverRange(ports, 1, math.MaxUint16)
		}
		for _, mapRange := range body.GetPorts() {
			if mapRange.GetLast() < mapRange.GetFirst() || !coverRange(ports, mapRange.GetFirst(), mapRange.GetLast()) {
				return false
			}
		}
		return true
	}
	for i := range state.rules {
		rule := &state.rules[i]
		if !state.standingRule(rule, nowMs, protocol.AclAction_ACL_ACTION_DIAL) || !state.namesTarget(host, rule) {
			continue
		}
		if !rule.portsLimited {
			return true
		}
		if local := self.Rule(rule.row.GetRuleId()); local != nil && cover(local.Ports) {
			return true
		}
	}
	return false
}

// Whether a rule is a rule of the head, the document's or the implicit one's rather than an activated grant, in force
// at nowMs and allowing the action.
func (self *AclState) standingRule(rule *aclRule, nowMs int64, action protocol.AclAction) bool {
	return len(rule.row.GetSourceRuleId()) == 0 && rule.activeAt(nowMs) && rule.allows(action)
}

// Whether a rule's subject targets name a sidecar for some source: an atom it holds, its id, or autogroup:self, which
// names it for the sources sharing its owner or sponsor.
func (self *AclState) namesTarget(sidecar *aclSidecarState, rule *aclRule) bool {
	return (rule.selfTarget && sidecar.hasOwner) || self.sidecarIsSubjectTarget(sidecar, rule)
}

// Whether a rule's via names a sidecar for some source: an atom it holds, its id, or autogroup:self, which names it for
// the sources sharing its owner or sponsor. A rule's advertisers are no via it names: routeCovered reads them off the
// route it judges.
func (self *AclState) namesVia(sidecar *aclSidecarState, rule *aclRule) bool {
	if rule.viaSelf && sidecar.hasOwner {
		return true
	}
	for _, atomIndex := range rule.viaAtoms {
		if _, found := slices.BinarySearch(sidecar.atoms, atomIndex); found {
			return true
		}
	}
	return slices.Contains(rule.viaSidecars, sidecar.id)
}

// The implicit document's local policy, compiled once from the binary's own document, which never changes (acl_implicit.go):
// what a nil policy reads with no document.
var aclImplicitLocal struct {
	once   sync.Once
	policy *AclLocalPolicy
}

// The implicit document's local policy, nil if the binary's document did not compile, which acl_reach_test.go holds.
func aclImplicitLocalPolicy() *AclLocalPolicy {
	aclImplicitLocal.once.Do(func() {
		if policy, err := CompileAclLocal(&AclCompileInput{}); err == nil {
			aclImplicitLocal.policy = policy
		}
	})
	return aclImplicitLocal.policy
}
