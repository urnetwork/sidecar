// §17.8's disposition, the provider side (D-BRIDGE-7, D-BRIDGE-21): which rule tags a newly published state no longer
// keeps, so the bridge ends their flows with CloseFlows after the swap. A tag names a (subject, rule) pair
// (plan-BRIDGE-small-readings #11), so the bridge enumerates a subject's tags from its rows and the pseudo rules without
// tracking the flows it admitted.
//
// Each tag a state admits under, at a time, rests on atoms: the rows and rules its flows could have been admitted by.
// A tag whose atoms at the last publish are not all present now has lost something one of its flows may have stood on,
// and since a tag cannot tell its flows apart, all of them end:
//
//	every tag of a subject    the subject is gone, revoked or suspended, by the state or between states, or the state
//	                          denies every Network flow (pending, refused rules, legacy at a host)
//	(subject, map)            the map, while kept: in force, or draining until its drain ends, its flows kept and no new
//	                          ones taken; and the subject's dial rows
//	(subject, 3, address)     the hosted address, until its block's drain ends; the subject's dial rows; the allow-all,
//	                          which a document or a tag ends
//	(subject, 4)              the allow-all
//	(subject, route)          the served route, until its drain ends, and its remap, until its block's; the subject's
//	                          route rows that meet it; the allow-all for a remap
//	(subject, 7)              the subject's exit rows, and at a host that it serves an exit
//	(share, 0x53, index)      the share, its grant and the target; and every map, hosted address, served route and remap
//	                          the target leads through (bridge_share.go)
//	(subject, 0x4C, port)     the subject's listener rows that admit the listed port, and the maps on that port and the
//	                          hosted addresses its flows may lead through (bridge_listeners.go); the listed set itself
//	                          changes only through SetListedPorts, which closes a removed port's flows on its own
//
// So a revocation or an expiry resets at once, an edit drains: a removed route or address keeps admitting until
// max(drain_seconds, 600 s), a retargeted map keeps only the flows it opened, and then their tags end. Rule 3's tag
// names the hosted address (bridge-m4-11-rule-three-tags, DESIGN-DETAILS 12.2.2), so an old address's drain end closes
// its own flows and none to the new address. Elsewhere a tag is coarse, and an ending reaches every flow of its pair: a
// revoked grant ends the subject's flows under every rule the grant reached.
//
// A rule 0 change ends nothing: an open flow is connected to wherever it was dialed, and rule 0 is checked per flow.
//
// A subject whose forwarding key admits (owner decision 197) has a second tag for each pair above, BridgeForwardRuleTag
// with its forwarding Delegation, on the pair's atoms and the Delegation's own. So a DelegationRevoke, a supersession
// or a state that lists another Delegation or none ends every flow that key admitted and none the subject's identity
// key did (DESIGN-DETAILS 4.2.5).

package device

import (
	"fmt"
	"net/netip"
	"slices"
	"time"
)

// A tag's atoms: the rows and rules its flows could stand on.
type bridgeAdmission map[uint64]map[string]bool

// Adds an atom to a tag's.
func (self bridgeAdmission) add(tag uint64, atoms ...string) {
	held := self[tag]
	if held == nil {
		held = map[string]bool{}
		self[tag] = held
	}
	for _, atom := range atoms {
		held[atom] = true
	}
}

// A row's atom: what it admits and until when, and its grant.
func (self *bridgePolicyReach) atom(kind string) string {
	return fmt.Sprintf("%s:%x:%v:%d:%v:%d", kind, self.grantId, self.prefix, self.protocol, self.ports, self.expires.UnixMilli())
}

// The atoms of a subject's rows that admit at a time, of one kind.
func bridgeReachAtoms(kind string, rows []bridgePolicyReach, at time.Time, meets func(row *bridgePolicyReach) bool) []string {
	atoms := []string{}
	for i := range rows {
		row := &rows[i]
		if row.revoked || (!row.expires.IsZero() && !at.Before(row.expires)) {
			continue
		}
		if meets != nil && !meets(row) {
			continue
		}
		atoms = append(atoms, row.atom(kind))
	}
	return atoms
}

// Whether a map keeps its flows at a time: in force, or draining until its drain ends, or until the next state times
// a drain begun between states.
func (self *bridgePolicyState) mapKept(policyMap *bridgePolicyMap, at time.Time) bool {
	if policyMap.withdrawn || (!policyMap.expires.IsZero() && !at.Before(policyMap.expires)) {
		return false
	}
	if self.lapsedInPreviousBlock(policyMap.match.Addr(), at) {
		return false
	}
	return !policyMap.draining || policyMap.drainEnd.IsZero() || at.Before(policyMap.drainEnd)
}

// The tags this state admits under at a time, with listed the listeners rule's set in force, and their atoms (the
// file's comment).
func (self *bridgePolicyState) admission(profile BridgePolicyProfile, at time.Time, listed *bridgeListedSet) bridgeAdmission {
	admission := bridgeAdmission{}
	if !self.posture.Enforcing() || self.rulesRefused {
		return admission
	}
	// the sdk provider before C16; an sdk host admits as a host does, its public role holding no tag
	sdk := !profile.principals()
	subjects := make([]*bridgePolicySubject, 0, len(self.subjectBySidecarId)+1)
	for _, subject := range self.subjectBySidecarId {
		subjects = append(subjects, subject)
	}
	if sdk {
		subjects = append(subjects, self.otherClient)
	}
	hostedAddrs := []netip.Addr{}
	for _, addr := range self.hostedAddrs {
		if !self.lapsedInPreviousBlock(addr, at) {
			hostedAddrs = append(hostedAddrs, addr)
		}
	}
	if profile == BridgePolicyProfileHost {
		for client, subject := range self.harnessByClientId {
			if self.harnessBySidecarId[subject.sidecarId] != subject || !subject.hasIdentity || !subject.admitted {
				continue
			}
			row := subject.allowDial(bridgeProtocolTcp, BridgeDeviceSshPort, at)
			if row == nil {
				continue
			}
			for _, addr := range hostedAddrs {
				if !self.block.Contains(addr) {
					continue
				}
				ruleId := bridgeHostedRuleId(addr)
				admission.add(BridgeRuleTag(subject.sidecarId, ruleId[:]), row.atom("harness"), fmt.Sprintf("direct:%x:%x:%x", client, subject.memberId, subject.identityKeySha256))
			}
		}
	}
	servesExit := self.servesExit(at)
	for _, subject := range subjects {
		if !subject.admitted || (!sdk && !subject.hasIdentity) {
			continue
		}
		// the pair's tag for the flows the identity key admitted and, where a forwarding key admits, its own
		forward := !sdk && subject.forwardAdmitted()
		forwardAtom := ""
		if forward {
			forwardAtom = fmt.Sprintf("forward:%x", subject.forwardDelegationId)
		}
		add := func(ruleId []byte, atoms ...string) {
			admission.add(BridgeRuleTag(subject.sidecarId, ruleId), atoms...)
			if forward {
				admission.add(BridgeForwardRuleTag(subject.sidecarId, subject.forwardDelegationId, ruleId), atoms...)
				admission.add(BridgeForwardRuleTag(subject.sidecarId, subject.forwardDelegationId, ruleId), forwardAtom)
			}
		}
		allowAll := self.posture == PostureEnforcingNoDocument && !subject.tagged
		allowAllAtoms := []string{}
		if allowAll {
			allowAllAtoms = append(allowAllAtoms, "allow_all")
			add([]byte{BridgeRuleAllowAll}, allowAllAtoms...)
		}
		exitAtoms := bridgeReachAtoms("exit", subject.exit, at, nil)
		if 0 < len(exitAtoms) && (sdk || servesExit) {
			if !sdk {
				exitAtoms = append(exitAtoms, "serves_exit")
			}
			add([]byte{BridgeRuleExit}, exitAtoms...)
		}
		if sdk {
			continue
		}
		dialAtoms := bridgeReachAtoms("dial", subject.dial, at, nil)
		if 0 < len(dialAtoms) {
			for _, policyMap := range self.maps {
				if self.mapKept(policyMap, at) {
					add(policyMap.mapId, append(slices.Clone(dialAtoms), bridgeMapAtom(policyMap))...)
				}
			}
		}
		if allowAll || 0 < len(dialAtoms) {
			// one tag an address, so an address's end closes its flows alone; a session at the address stated to paired
			// devices alone stays as the device claims that address, whose tag is the same
			answered := hostedAddrs
			if self.pairedSshAddr.IsValid() {
				answered = append(slices.Clone(hostedAddrs), self.pairedSshAddr)
			}
			for _, addr := range answered {
				ruleId := bridgeHostedRuleId(addr)
				add(ruleId[:], slices.Concat([]string{"hosted:" + addr.String()}, dialAtoms, allowAllAtoms)...)
			}
		}
		for _, served := range self.served {
			if served.exit || !served.admits(at) {
				continue
			}
			remapKept := served.exposed.IsValid() && !self.lapsedInPreviousBlock(served.exposed.Addr(), at)
			routeAtoms := bridgeReachAtoms("route", subject.route, at, func(row *bridgePolicyReach) bool {
				return row.prefix.Overlaps(served.prefix) || (served.exposed.IsValid() && row.prefix.Overlaps(served.exposed))
			})
			atoms := slices.Clone(routeAtoms)
			if remapKept && allowAll {
				atoms = append(atoms, allowAllAtoms...)
			}
			if len(atoms) == 0 {
				continue
			}
			atoms = append(atoms, bridgeServedAtom(served))
			if remapKept {
				atoms = append(atoms, bridgeRemapAtom(served))
			}
			add(served.routeId, atoms...)
		}
		// the listeners rule's flows, a tag a listed port the subject's listener rows admit
		if listed != nil {
			for _, listedPort := range listed.ports {
				atoms := bridgeReachAtoms("listener", subject.listener, at, func(row *bridgePolicyReach) bool {
					return row.admits(listedPort.Protocol, listedPort.Port, at)
				})
				if len(atoms) == 0 {
					continue
				}
				for _, policyMap := range self.maps {
					if policyMap.protocol == listedPort.Protocol && self.mapKept(policyMap, at) && bridgeMapTakesPort(policyMap, listedPort.Port) {
						atoms = append(atoms, bridgeMapAtom(policyMap))
					}
				}
				for _, addr := range hostedAddrs {
					atoms = append(atoms, "hosted:"+addr.String())
				}
				ruleId := bridgeListenerRuleId(listedPort.Protocol, listedPort.Port)
				add(ruleId[:], atoms...)
			}
		}
	}
	// a share's flows at a host, by their own tags (bridge_share.go); an sdk host serves no share
	if profile == BridgePolicyProfileHost {
		self.shareAdmission(admission, at)
	}
	return admission
}

// Whether a map takes a port: every port where it names none, else one of its ranges.
func bridgeMapTakesPort(policyMap *bridgePolicyMap, port uint16) bool {
	if len(policyMap.ports) == 0 {
		return true
	}
	for _, portRange := range policyMap.ports {
		if portRange.first <= port && port <= portRange.last {
			return true
		}
	}
	return false
}

// A map's atom: what it matches and where it leads.
func bridgeMapAtom(policyMap *bridgePolicyMap) string {
	return fmt.Sprintf("map:%x:%v:%d:%v:%v:%d", policyMap.mapId, policyMap.match, policyMap.protocol, policyMap.ports,
		policyMap.target, policyMap.targetPort)
}

// A served route's atom, and its remap's.
func bridgeServedAtom(served *bridgePolicyServed) string {
	return fmt.Sprintf("served:%x:%v", served.routeId, served.prefix)
}

func bridgeRemapAtom(served *bridgePolicyServed) string {
	return fmt.Sprintf("remap:%x:%v", served.routeId, served.exposed)
}

// A share target's atom: its alias, where it leads and what it admits.
func bridgeShareTargetAtom(target *bridgePolicyShareTarget) string {
	return fmt.Sprintf("share_target:%d:%d:%d:%v:%d:%v", target.index, target.aliasFirst, target.aliasLast, target.target,
		target.protocol, target.ports)
}

// The tags previous admitted under at previousAt whose atoms next, at now, no longer holds all of, sorted (the file's
// comment). At an sdk provider legacy passes every flow, as no hook does, so a move to it ends nothing. An sdk host's
// move to legacy ends every tag its host rows admitted, as at a host: a map into loopback or the LAN stands only on a
// state, and a new flow at legacy passes as sent, never mapped.
func bridgeDispositionTags(
	previous *bridgePolicyState,
	previousAt time.Time,
	next *bridgePolicyState,
	now time.Time,
	profile BridgePolicyProfile,
	listed *bridgeListedSet,
) []uint64 {
	if profile == BridgePolicyProfileSdkProvider && next.posture == PostureLegacy {
		return nil
	}
	before := previous.admission(profile, previousAt, listed)
	after := next.admission(profile, now, listed)
	tags := []uint64{}
	for tag, atoms := range before {
		kept := after[tag]
		for atom := range atoms {
			if !kept[atom] {
				tags = append(tags, tag)
				break
			}
		}
	}
	slices.Sort(tags)
	return tags
}
