// The listeners rule in the bridge compile (DESIGN-COMPUTE §26.7, D-LSTN-5, Q-LSTN-2, Q-LSTN-8; LSTN-M13-07): each
// subject's BridgeRuleSubject.listener rows, from AclState.ListenerReach for this host, one a rule and port range as its
// dial rows are, its ports the device's (AclLocalPolicy) and every port where a rule names none; and beside them the
// subject's own overlay addresses, which a delivered flow's source keeps only to be (LSTN-M13-09). The device role's
// hook admits a flow by them only to a port of the host's listed set (device/bridge_listeners.go), so the rows open
// nothing the host has not listed. A device the rule lets reach another's listed entries holds a link to it as to one it
// may dial (reachPass's out), with its private name, since the rule alone delivers any client to ip:port: what the
// link reaches is the host's hook's to say.
//
// The implicit document's listeners rule, autogroup:tagged to listener:* in a network with no document, compiles into
// every reader's rows once the listeners feature is on (CONTRACTS C-33), and whether the network's acknowledgment of
// listeners:publish stands is this host's check, here, where the host turns rows into the state its hook enforces: the
// rule gives no row while none stands (BridgeCompileLocal.ListenersNetworkAck nil), and where one stands only within a
// new version's grace its rows expire at the grace's end, so no release opens reach by itself (Q-LSTN-8).
//
// On every leg, the ios_extension legs' and the page Worker's included, as the compile is, so its name is the compile's
// rather than listeners_', which check/'s compute rule keeps off the page Worker: no connect import, no clock.

package sidecar

import (
	"bytes"
	"slices"
	"time"
)

// The network's acknowledgment of listeners:publish as a host's compile reads it (DESIGN-COMPUTE §26.6;
// ComputeNetworkDisclosures.Stands, on the device): present while one stands.
type BridgeListenersNetworkAck struct {
	// Where it stands only within a new version's grace, the grace's end, at which the implicit rule's rows expire; zero
	// for an acknowledgment of the current version.
	Until time.Time
}

// The listener rules by which source reaches host's listed entries at t (the file's comment), one of the two being S, in
// rule id order, the implicit document's held to the network's acknowledgment at either end.
func (self *bridgeCompiler) listenerRules(source AclSubject, host AclSubject) []AclReachRule {
	rules := self.acl.ListenerReach(source, host, self.now)
	if self.hasDocument {
		return rules
	}
	implicitId := ListenersImplicitRuleId()
	held := make([]AclReachRule, 0, len(rules))
	for _, rule := range rules {
		if bytes.Equal(rule.RuleId, implicitId.Bytes()) {
			ack := self.local.ListenersNetworkAck
			if ack == nil {
				continue
			}
			if !ack.Until.IsZero() {
				untilMs := ack.Until.UnixMilli()
				if rule.ExpiresMs == 0 || untilMs < rule.ExpiresMs {
					rule.ExpiresMs = untilMs
				}
			}
		}
		held = append(held, rule)
	}
	return held
}

// Whether S reaches host's listed entries at t by a listeners rule: what its table links host for, though no rule lets it
// dial host.
func (self *bridgeCompiler) reachesListeners(host AclSubject) bool {
	return slices.ContainsFunc(self.listenerRules(self.selfSubject, host), func(rule AclReachRule) bool {
		return rule.ExpiresMs == 0 || self.t < rule.ExpiresMs
	})
}
