//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon reads addresses, grants and rules from the same verified revision used to file bridge changes.
package sidecar

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The advertised routes and maps in the verified ledger of the sidecars that stand, a map with what it matches now
// (BridgeLedger.MapMatch): a revoked one's rule stays in the log, and no compile takes it.
func (self *BridgeFiler) ListRules(ctx context.Context) ([]*BridgeLedgerRule, error) {
	view, err := self.view(ctx)
	if err != nil {
		return nil, err
	}
	rules := slices.Concat(view.ledger.Rules(bridge.SignedType_SIGNED_BRIDGE_ROUTE), view.ledger.Rules(bridge.SignedType_SIGNED_BRIDGE_MAP))
	for i, rule := range rules {
		if match := view.ledger.MapMatch(rule); rule.Map != nil && match != rule.Map.GetMatchPrefix() {
			moved := *rule
			moved.Map = proto.Clone(rule.Map).(*bridge.BridgeMapBody)
			moved.Map.MatchPrefix = match
			rules[i] = &moved
		}
	}
	now := self.clock.Now().UnixMilli()
	return slices.DeleteFunc(rules, func(rule *BridgeLedgerRule) bool {
		_, standing := view.state.standingSidecar(rule.Owner, now)
		return !standing
	}), nil
}

// Resolves the target and the grant that authorized the listener. A different grant cannot keep a withdrawn
// listener open; a forward filed under a standing rule may use a matching standing rule, which is any rule in force
// opening its port, a document's rule by its local detail or an activated dial grant by the ports its sealed detail
// names at the target, as AclEngine.ActiveGrant passed the forward as standing on either (§16.6's step 2; QD-1428), so
// it ends with the last of them.
//
// Every save of the network's config makes a new base, whose rows stand at once and whose detail this device reads a
// moment later. A forward that only a rule with ports could open is not judged in that moment: ErrBridgeFileNoState,
// under which a forward already up stays as it is until the detail says whether its port is still open. So a save ends
// the forwards it takes a rule from and leaves every other as it was, as it does streams (D-SOCK-14).
func (self *BridgeFiler) ForwardRoute(ctx context.Context, request *BridgeForwardRequest, grantId []byte) (*DaemonBridgeForwardRoute, error) {
	view, err := self.view(ctx)
	if err != nil {
		return nil, err
	}
	route := &DaemonBridgeForwardRoute{}
	if request == nil || request.Port == 0 {
		return route, nil
	}
	block, row := view.block.GetIpv4Prefix(), view.ledger.Address(request.Target)
	if block == nil || row == nil {
		return route, nil
	}
	route.Address = bridgeAddressOf(block.GetAddress() | row.HostBits)
	acl, err := view.state.Acl()
	if err != nil {
		return nil, err
	}
	var policy *AclLocalPolicy
	if self.args.AclLocal != nil {
		policy = self.args.AclLocal()
	}
	if policy == nil && !acl.HasDocument() {
		policy = aclImplicitLocalPolicy()
	}
	now := self.clock.Now()
	detailWaits := false
	protocol := request.Protocol
	if protocol == 0 {
		protocol = bridgeProtocolTcp
	}
	for _, rule := range acl.DialRules(AclSidecarSubject(view.self), AclSidecarSubject(request.Target), now) {
		if len(grantId) != 0 && !bytes.Equal(rule.GrantId, grantId) {
			continue
		}
		local := policy.Rule(rule.RuleId)
		if len(rule.GrantId) != 0 && rule.PortsLimited {
			actions := view.state.grantActionsAtHead(view.head)
			local = view.state.grantPortRule(actions[string(rule.GrantId)], request.Target, self.repoKeyAt())
		} else if rule.PortsLimited && local == nil && self.args.AclLocal != nil {
			// a head's detail holds each of its rules, so this one's is not installed yet
			detailWaits = true
		}
		if !aclLocalPortsMatch(rule.PortsLimited, local, protocol, request.Port) {
			continue
		}
		route.Live = true
		if rule.ExpiresMs == 0 {
			route.ExpiresAt = time.Time{}
			break
		}
		if end := time.UnixMilli(rule.ExpiresMs); route.ExpiresAt.Before(end) {
			route.ExpiresAt = end
		}
	}
	if !route.Live && detailWaits {
		return nil, fmt.Errorf("%w: the ports of a rule that may open the forward are not read yet", ErrBridgeFileNoState)
	}
	return route, nil
}
