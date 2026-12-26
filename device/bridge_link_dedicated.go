// A link of its own to one target, outside any bridge's table (QD-1478): what a sidecar role's egress takes, under a
// compute policy's exits, to the exit its selector resolves to (DESIGN-COMPUTE §22.4's Path row), a window whose replies
// its host hands that window and never the tun. It is a BridgeLinkManager of that one target, so it keeps every rule of
// bridge_link.go's links: the target's binding fetched and verified against the identity key the rules pin before the
// build, or an app host's pinned client key in its place; each window client's WindowDelegation signed through
// settings.LinkSign, which refuses a target the newest compile links nowhere, and carried in every contract; every
// contract held to the target's client key; health, idle and rebuild. A host builds it a fixed window of one window
// client in ProvideMode_Network, as BridgeHost builds a route's.
//
// Safe for concurrent use. Client is lock- and allocation-free.

package device

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The links of the compute exit of selector that stand now (BridgeRules.compute_exits; QD-1478), by target: the state
// the bridge enforces, less a link whose target the denials held past that state deny, or whose exit route they reset
// or withdraw to drain (the posture's overlay and Revoke's narrowing), as the router leaves its own links
// (bridge_route.go), since a compute exit is one not draining. None while the bridge enforces no state, its rules were
// refused, or they hold no such exit. A measured enclave's bridge answers any selector with the exits of the enclave's
// own egress while exits is in force there, and with none otherwise: its daemon's fetches leave as its agents do. What a
// dedicated link's owner opens to and holds at each change; off the packet path, since it waits out a publish. The
// caller must not change them.
func (self *Bridge) ComputeExitLinks(selector string) []*bridge.BridgeRuleLink {
	var rules *bridge.BridgeRules
	var overlayEntries []PostureOverlayEntry
	func() {
		self.operationLock.Lock()
		defer self.operationLock.Unlock()
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !self.decision.State.Enforcing() {
			return
		}
		rules = self.rules
		overlayEntries = slices.Concat(self.decision.Overlay, self.revocations)
	}()
	links := []*bridge.BridgeRuleLink{}
	if rules == nil {
		return links
	}
	overlay := newBridgePolicyOverlay(overlayEntries)
	stand := func(candidates []*bridge.BridgeRuleLink) {
		for _, link := range candidates {
			ruleId := string(link.GetRuleId())
			if overlay.narrows(link.GetTargetSidecarId(), link.GetTargetMemberId()) || overlay.resetRuleIds[ruleId] || overlay.drainedRuleIds[ruleId] {
				continue
			}
			links = append(links, link)
		}
	}
	if self.settings.EnclaveEgressNone {
		egress := bridgeRouteRulesFor(rules, self.settings, bridge.BridgeEgressMode(self.enclaveEgress.Load())).GetEgress()
		if egress.GetMode() == bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS {
			stand(egress.GetExits())
		}
		return links
	}
	for _, computeExit := range rules.GetComputeExits() {
		if computeExit.GetExit() == selector {
			stand(computeExit.GetLinks())
		}
	}
	return links
}

// The target a compute exit's link names, as the router takes one (bridgeRouteLinkTarget): its client, its sidecar, the
// hash of the identity key the rules pin, and an app host's pinned client key. False for a link whose ids or keys are
// not the rules' sizes, which ParseBridgeRules refuses before any reaches here.
func BridgeComputeExitTarget(link *bridge.BridgeRuleLink) (BridgeLinkTarget, bool) {
	clientId, clientErr := connect.IdFromBytes(link.GetTargetClientId())
	sidecarId, sidecarErr := connect.IdFromBytes(link.GetTargetSidecarId())
	if clientErr != nil || sidecarErr != nil || len(link.GetTargetIdentityKeySha256()) != bridgeRuleIdentityByteCount || 0 < len(link.GetShareId()) {
		return BridgeLinkTarget{}, false
	}
	target := BridgeLinkTarget{ClientId: clientId, SidecarId: sidecarId}
	copy(target.IdentityKeySha256[:], link.GetTargetIdentityKeySha256())
	if hostClientKey := link.GetTargetClientPublicKey(); 0 < len(hostClientKey) {
		if len(hostClientKey) != bridgeRuleClientKeyByteCount {
			return BridgeLinkTarget{}, false
		}
		copy(target.HostClientPublicKey[:], hostClientKey)
	}
	return target, true
}

// One dedicated link (the file's comment).
type BridgeDedicatedLink struct {
	manager *BridgeLinkManager
	target  BridgeLinkTarget
	// the target's current link, which a rebuild replaces; set again at each change of the manager's
	linkId       atomic.Uint32
	removeChange func()
	closeOnce    sync.Once
}

// A link to target, built through host and signed for as sidecarId of networkId under settings, its build asked for at
// once so it is up by the window's first packet. Refused for a share link, which reaches another network's host and
// never an exit, and with no host. Nil settings are DefaultBridgeSettings; everything it starts ends with ctx or Close.
func NewBridgeDedicatedLink(ctx context.Context, host BridgeHost, settings *BridgeSettings, networkId []byte, sidecarId []byte, target BridgeLinkTarget) (*BridgeDedicatedLink, error) {
	if host == nil {
		return nil, fmt.Errorf("%w: no host to build it", ErrBridgeLinkRefused)
	}
	if target.shareLink() || target.TargetNetworkId != (connect.Id{}) {
		return nil, fmt.Errorf("%w: a dedicated link to another network's host", ErrBridgeLinkRefused)
	}
	manager := NewBridgeLinkManager(ctx, host, settings)
	manager.SetIdentity(networkId, sidecarId)
	self := &BridgeDedicatedLink{manager: manager, target: target}
	// a rebuild replaces the target's link, and the replacement is what the next packet takes
	self.removeChange = manager.AddChangeCallback(self.retain)
	self.retain()
	self.Client()
	return self, nil
}

// Keeps the target's link and notes its current one.
func (self *BridgeDedicatedLink) retain() {
	for _, use := range self.manager.Retain([]BridgeLinkTarget{self.target})[self.target] {
		if use.DrainingSince.IsZero() {
			self.linkId.Store(uint32(use.Link))
		}
	}
}

// The target.
func (self *BridgeDedicatedLink) Target() BridgeLinkTarget {
	return self.target
}

// The client a packet to the target goes to now, nil while the link builds, waits out a failed build or has closed:
// the caller then keeps its packet, as Route's refusal leaves it the caller's. Asks for a build where the link has no
// client.
func (self *BridgeDedicatedLink) Client() connect.UserNatClient {
	client, _ := self.manager.route(BridgeLinkId(self.linkId.Load()), self.manager.clock.Now())
	return client
}

// Ends the link: its manager, every build joined and its client closed. Safe to call again.
func (self *BridgeDedicatedLink) Close() {
	self.closeOnce.Do(func() {
		self.removeChange()
		self.manager.Close()
	})
}
