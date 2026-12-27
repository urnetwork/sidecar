// A measured agents' incarnation has no ordinary ACL subject class.
// These separately typed witnesses (QD-2105) reach only its private SSH
// receiver. They never join routes, names, generic subjects or exits.
package sidecar

import (
	"bytes"
	"slices"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Only a matching in-process consumer may opt into fields 13 and 14.
// An older device refuses all rules carrying an unknown field.
type bridgeHarnessSink interface {
	SupportsDedicatedHarness() bool
}

// The absence of a versioned reader keeps the old compile byte-for-byte.
func bridgeSupportsDedicatedHarness(sink any) bool {
	typed, ok := sink.(bridgeHarnessSink)
	return ok && typed.SupportsDedicatedHarness()
}

// The one TCP port of the private Harness receiver.
const bridgeHarnessPort = 22

// Check both live roles independently. A sponsor reaches its own where the
// network lets people open their own sessions. A requested grant can only be
// used until its expiry, under the matching active approval.
func (self *bridgeCompiler) harnessReach(caller, target Id) *bridge.BridgeRuleReach {
	if caller == (Id{}) || target == (Id{}) || caller == target || self.acl == nil {
		return nil
	}
	source, destination := AclSidecarSubject(caller), AclSidecarSubject(target)
	member := self.acl.harnessDeviceMember(source, self.t)
	owner := self.acl.harnessEnclaveMember(destination, self.now)
	if member == (Id{}) || owner == (Id{}) {
		return nil
	}
	var grant []byte
	own := member == owner && self.acl.deviceHarnessDeniedBy(source, self.now) == ""
	if !own {
		grant = self.acl.requestedReach(source, destination, self.now)
	}
	expires := self.state.SidecarRow(target).GetNotAfter()
	if expires <= self.t {
		return nil
	}
	if limit := self.state.SidecarRow(caller).GetNotAfter(); limit != 0 {
		expires = min(expires, limit)
	}
	switch {
	case own:
	case len(grant) != 0:
		limit := int64(0)
		for _, active := range self.acl.rules {
			if bytes.Equal(active.row.GetRuleId(), grant) {
				limit = active.row.GetExpires()
				break
			}
		}
		expires = min(expires, limit)
	case self.hasDocument:
		// The document's own ssh rule for either user reaches this
		// endpoint. The server checks the exact user and purpose anew.
		rule, err := self.acl.enclaveLoginRule(self.aclLocal, source, destination, "agent", nil, self.now)
		if err != nil {
			rule, err = self.acl.enclaveLoginRule(self.aclLocal, source, destination, "root", nil, self.now)
		}
		if err != nil {
			return nil
		}
		if rule.expiresMs > 0 {
			expires = min(expires, rule.expiresMs)
		}
	default:
		return nil
	}
	if expires <= self.t {
		return nil
	}
	return &bridge.BridgeRuleReach{GrantId: grant, Protocol: 6, Ports: []*bridge.BridgePortRange{{First: bridgeHarnessPort, Last: bridgeHarnessPort}}, Expires: expires}
}

// A dedicated witness always uses the subject's current signed direct
// binding. A forwarding delegation or a stale client cannot replace it.
func (self *bridgeCompiler) harnessBinding(peer Id) *BridgeBinding {
	binding := self.bindings.Current(peer)
	key := self.state.IdentityKey(peer)
	if binding == nil || binding.SidecarId != peer || binding.ClientId == (Id{}) || len(key) != bridge.SigningPublicKeySize || !bytes.Equal(binding.IdentityPublicKey, key) {
		self.wait(BridgeCompileWait{Kind: BridgeCompileWaitBinding, SidecarId: peer})
		return nil
	}
	return binding
}

// Compile only the caller's target or the measured host's caller,
// always as a separate witness. The private link does not enter the
// ordinary delegation allow list, even when a current grant exists.
func (self *bridgeCompiler) harnessRules(rules *bridge.BridgeRules) {
	if !self.local.DedicatedHarness || self.local.Sources != nil || len(self.blocks) == 0 || self.acl == nil {
		return
	}
	caller := self.acl.harnessDeviceMember(self.selfSubject, self.t) != (Id{})
	recipient := self.acl.harnessEnclaveMember(self.selfSubject, self.now) != (Id{})
	if caller == recipient || recipient && len(rules.GetAddresses()) == 0 {
		return
	}
	counts := map[Id]int{}
	for _, id := range self.state.SidecarIds() {
		for _, client := range self.bindings.ClientIds(id) {
			counts[client]++
		}
	}
	for _, peer := range self.state.SidecarIds() {
		if peer == self.self || slices.Contains(self.local.RefusedPairedPeers, peer) {
			continue
		}
		if recipient {
			reach := self.harnessReach(peer, self.self)
			if reach == nil {
				continue
			}
			binding := self.harnessBinding(peer)
			if binding == nil || counts[binding.ClientId] != 1 {
				continue
			}
			member := self.acl.harnessDeviceMember(AclSidecarSubject(peer), self.t)
			rules.HarnessCallers = append(rules.HarnessCallers, &bridge.BridgeRuleSubject{
				SidecarId: peer.Bytes(), MemberId: member.Bytes(), ClientIds: [][]byte{binding.ClientId.Bytes()}, Dial: []*bridge.BridgeRuleReach{reach},
			})
			continue
		}
		if self.harnessReach(self.self, peer) == nil {
			continue
		}
		addresses := self.addressesOf(peer)
		if len(addresses) == 0 || slices.Contains(rules.GetAddresses(), addresses[0]) {
			continue
		}
		binding := self.harnessBinding(peer)
		if binding == nil || counts[binding.ClientId] != 1 {
			continue
		}
		link := &bridge.BridgeRuleLink{TargetSidecarId: peer.Bytes(), TargetClientId: binding.ClientId.Bytes(), TargetIdentityKeySha256: bridgeCompileKeyHash(binding.IdentityPublicKey), Weight: 1}
		rules.HarnessTargets = append(rules.HarnessTargets, &bridge.BridgeRuleEntry{
			Prefix: &bridge.BridgeIpv4Prefix{Address: addresses[0], Length: 32}, Kind: bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_LINK, Links: []*bridge.BridgeRuleLink{link},
		})
	}
}
