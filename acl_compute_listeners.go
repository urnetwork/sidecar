// The listeners rule (DESIGN-COMPUTE §26.6, §26.7, D-LSTN-4, D-LSTN-5, Q-LSTN-2, Q-LSTN-8, Q-LSTN-9; LSTN-M13-06) over
// CACL-M12-04's listener:<selector> grants, which compile into port-limited dial rows whose targets are
// AclTarget.listener atoms, their ports in AclLocalPolicy, refused before the listeners feature's base:
//
//	implicit  listeners_implicit.hujson, the feature's fragment: autogroup:tagged dials listener:* in a network with no
//	          document, where untagged sources already reach every entry by DESIGN's allow-all (rule 4). It compiles
//	          into rows once the feature is on, unconditionally, so every reader compiles the same rows from one head
//	          (CONTRACTS C-33); the host's hook admits a flow by it only while the network's acknowledgment of
//	          listeners:publish stands (bridge_compile_listeners.go), so no release opens reach by itself (Q-LSTN-8)
//	start     Team's starting document, the template of every new document, gives every client the rule
//	          (acl_team_start.hujson's listeners block); a saved document never gains it by a release
//	block     the document's listeners block, {"publish": [<subjects>]}: every subject publishes where it is absent,
//	          and it only narrows, refused before the feature's base (aclCompiler.compileListenersBlock). It enters no
//	          row, since every reader holds the sealed policy: AclLocalPolicy.Listeners, which ListenersPublish reads
//	reach     ListenerReach: the rules by which a source holds listener reach on a host, every port where a rule names
//	          none, for the bridge compile (bridge_compile_listeners.go) and the badges; and the contract gate's
//	          reach counts them (listenerRuleReaching), so a source the rule names holds the data-class contract to
//	          the host, whose hook checks the port, as any rule with ports (§8.6, §8.10)
//	enclave   ListenerGrantsReach: whether any listener grant lets a subject dial another device's services, HARN's
//	          §7.8 reading that an egress-none enclave a listener grant lets dial reaches out
//	other     ListenerReachOfOtherClient: on Community, a peer of the network the host's store does not admit, another
//	          island's device, is judged an other client of the network for the listeners rules alone (DESIGN §8's
//	          D-ACL-28, 8.4's class, as an app device is), given the listener: rules every client is given and no
//	          other; its asker_view's badges read it (listeners_ask.go), as the host's untagged rows do
//
// The rule changes R-BRIDGE-7's and R-CTX-28's promise as Appendix D's §1.7 row says, which ur listeners' help and the
// listeners text state (LSTN-M13-13, CTRUST). Nothing here decides delivery: rule 0's listeners, forwards, shared ports
// and a share's source are the hook's refusals (LSTN-M13-07).
//
// Pure, on every leg: root Id, no connect type, no clock. It is the ACL engine's, in acl_compute_'s family rather than
// listeners_', since every reader, the page Worker's sidecar_http leg among them, compiles the same rows from one head
// (C-33) and implements the feature alike, where check/'s compute rule keeps listeners_ files off that leg. Nothing here
// creates, derives or unwraps a key.

package sidecar

import (
	_ "embed"
	"fmt"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The listeners feature's implicit fragment (the file's header).
//
//go:embed listeners_implicit.hujson
var listenersImplicitFragment []byte

// The implicit fragment's one rule's id, which the host's hook holds to the network's acknowledgment
// (bridge_compile_listeners.go): its first grant, as aclImplicitFeatureRules numbers it.
func ListenersImplicitRuleId() Id {
	return aclImplicitFeatureRuleId(AuthFeatureListeners, 0)
}

// This build implements the listeners feature (DESIGN-COMPUTE §16.6, §26; LSTN-M13-05, LSTN-M13-06): every reader of the
// log here takes the listeners kind (acl_statement_repo.go), the listener: resource (CACL-M12-04) and the document's
// listeners block past the base that turns it on and refuses them before it; evs places the kind and gkm forms its
// group; and its implicit fragment compiles after the frozen implicit document only once a base turns the feature on,
// so every release compiles the same rows before that base and acl_implicit.hujson's golden does not move.
func init() {
	registerAuthFeature(AuthFeatureListeners, listenersImplicitFragment)
}

// The document's listeners block as parsed (§26.6's network's narrowing): the subjects whose devices publish.
type AclListenersBlock struct {
	// In the order written; empty publishes none.
	Publish []AclSelector
}

// The listeners block as this device compiled it (AclLocalPolicy.Listeners): the atoms of the subjects whose devices
// publish, in the order written. Nil on AclLocalPolicy, the block absent, publishes every subject.
type AclListenersPolicy struct {
	Publish []Id
}

// One subject of a listeners block: a sidecar of this network by its tag, group, user, sidecar id or an autogroup of its
// sidecars. Another network, the public, the internet and the subjects an approver alone names publish nothing here, so
// none widens the block past the default, every subject.
func parseAclListenersSubject(text string) (AclSelector, error) {
	selector, err := parseAclSelector(text, aclPositionSrc)
	if err != nil {
		return AclSelector{}, err
	}
	switch selector.Kind {
	case AclSelectorUser, AclSelectorGroup, AclSelectorTag, AclSelectorSidecar:
		return selector, nil
	case AclSelectorAutogroup:
		switch selector.Autogroup {
		case protocol.AclAutogroup_ACL_AUTOGROUP_PUBLIC, protocol.AclAutogroup_ACL_AUTOGROUP_INTERNET:
		default:
			return selector, nil
		}
	}
	return AclSelector{}, aclPolicyRefusal("a listeners publisher that is no subject of this network")
}

// listeners: {"publish": [<subjects>]} (§26.6), publish required, an empty list publishing none.
func (self *aclPolicyReader) readListeners() (*AclListenersBlock, error) {
	block := &AclListenersBlock{}
	hasPublish := false
	err := self.readFields(func(key string) func() error {
		switch key {
		case "publish":
			return func() (err error) {
				hasPublish = true
				block.Publish, err = aclPolicyReadList(self, parseAclListenersSubject, true)
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !hasPublish {
		// a block that says nothing would read as one narrowing to no one, or as none
		return nil, self.refuse(aclPolicyRefusal("a listeners block with no publish"))
	}
	return block, nil
}

// Compiles the document's listeners block into the local policy, under the listeners feature: its subjects' atoms, which
// enter the rows' atoms as any rule's subjects do, so a reader evaluates them against the state. A head naming one while
// the feature is off compiles in no reader.
func (self *aclCompiler) compileListenersBlock() error {
	block := self.policy.Listeners
	if !self.hasDocument || block == nil {
		return nil
	}
	if self.input.AuthFeatures&AuthFeatureListeners == 0 {
		return aclCompileRefusal("a listeners block while the network's listeners feature is off")
	}
	compiled := &AclListenersPolicy{Publish: []Id{}}
	for i, subject := range block.Publish {
		atomId, err := self.atom(subject)
		if err != nil {
			return fmt.Errorf("listeners.publish[%d]: %w", i, err)
		}
		compiled.Publish = append(compiled.Publish, atomId)
	}
	self.local.Listeners = compiled
	return nil
}

// Whether the network's listeners block leaves the sidecar publishing at now (§26.6): every admitted sidecar where the
// policy holds no block, local nil included, and otherwise one that holds an atom the block names; never one the state
// does not admit or hard denies. A device it leaves out publishes withheld: network.
func (self *AclState) ListenersPublish(local *AclLocalPolicy, sidecarId Id, now time.Time) bool {
	subject := AclSidecarSubject(sidecarId)
	resolved := self.resolve(&subject, now.UnixMilli())
	if resolved.deny != 0 || resolved.sidecar == nil {
		return false
	}
	if local == nil || local.Listeners == nil {
		return true
	}
	return slices.ContainsFunc(local.Listeners.Publish, func(atomId Id) bool {
		return self.SubjectHoldsAtom(subject, atomId, now)
	})
}

// Whether the destination holds the listener target atomIndex for this source: an atom it holds, or autogroup:self where
// the two share an owner or sponsor (§8.4).
func (self *AclState) listenerAtomNames(source *aclResolved, destination *aclResolved, atomIndex int32) bool {
	if atomIndex == int32(protocol.AclAutogroup_ACL_AUTOGROUP_SELF) {
		return source.hasOwner && destination.hasOwner && source.owner == destination.owner
	}
	if destination.sidecar != nil {
		_, found := slices.BinarySearch(destination.sidecar.atoms, atomIndex)
		return found
	}
	return self.holdsAtom(destination, atomIndex)
}

// Whether a rule in force at nowMs gives source listener reach on destination: dial among its actions, source in its src,
// and a listener target naming destination.
func (self *AclState) listenerRuleTakes(rule *aclRule, source *aclResolved, destination *aclResolved, nowMs int64) bool {
	if !rule.activeAt(nowMs) || !rule.allows(protocol.AclAction_ACL_ACTION_DIAL) {
		return false
	}
	targets := self.computeTargets[rule.index]
	if targets == nil || len(targets.listenerAtoms) == 0 || !self.inSrc(source, rule) {
		return false
	}
	return slices.ContainsFunc(targets.listenerAtoms, func(atomIndex int32) bool {
		return self.listenerAtomNames(source, destination, atomIndex)
	})
}

// The first rule in force at nowMs, in index order, by which source holds listener reach on destination, nil for none:
// what §8.10's contract gate counts beside dial and route (Reach, contractReach). Allocates nothing.
func (self *AclState) listenerRuleReaching(source *aclResolved, destination *aclResolved, nowMs int64) *aclRule {
	if len(self.computeTargets) == 0 {
		return nil
	}
	for i := range self.rules {
		rule := &self.rules[i]
		if self.listenerRuleTakes(rule, source, destination, nowMs) {
			return rule
		}
	}
	return nil
}

// Every rule in force at now by which source holds listener reach on host (§26.7), in rule id order: a grant allowing
// dial on a listener: target whose selector names host, source in its src. A rule's ports are the device's
// (AclLocalPolicy.Rule by RuleId, PortsLimited where it names any), every port where it names none; the host's hook
// admits a flow by one only to a port of its listed set. Nothing for a hard-denied end.
func (self *AclState) ListenerReach(source AclSubject, host AclSubject, now time.Time) []AclReachRule {
	nowMs := now.UnixMilli()
	sourceResolved := self.resolve(&source, nowMs)
	hostResolved := self.resolve(&host, nowMs)
	if sourceResolved.deny != 0 || hostResolved.deny != 0 {
		return nil
	}
	var reach []AclReachRule
	for i := range self.rules {
		rule := &self.rules[i]
		if self.listenerRuleTakes(rule, &sourceResolved, &hostResolved, nowMs) {
			reach = append(reach, aclReachRuleOf(rule))
		}
	}
	return aclSortReachRules(reach)
}

// An other client of the network, as a host's listener rules judge it (DESIGN §8's D-ACL-28, 8.4's class, as an app
// device is): the source a Community host takes a peer of its network to be whose binding verifies on a Network
// contract of the network but whose admission its store does not hold, another island's device on §6.4's restricted
// session, for the listeners rules alone. It resolves as an app device of no member the host knows, untagged and of
// the network, naming no client id, member or principal a rule could single out, so the rules that take it are the
// ones that give every client of the network; the bridge compile's untagged rows judge the same source
// (BridgeRules.untagged), which the host's hook holds such a client's flows to.
func AclOtherClientSubject() AclSubject {
	return AclClientSubject(Id{}, Id{}, nil, "")
}

// Every listener rule in force at now by which an other client of the network reaches host (D-ACL-28; §26.7's table),
// in rule id order: ListenerReach from AclOtherClientSubject, so never a rule that names the asker, which the host's
// store does not admit, nor any rule but a listener: grant's. In a network with no document DESIGN's allow-all is the
// caller's to read (HasDocument), as for an app device. Nothing for a hard-denied host.
func (self *AclState) ListenerReachOfOtherClient(host AclSubject, now time.Time) []AclReachRule {
	return self.ListenerReach(AclOtherClientSubject(), host, now)
}

// Whether rule, a listener rule ListenerReach answered, takes ipProtocol's port at nowMs (§26.7; DESIGN §8.4's ip
// field), as the host's compile writes its rows (bridgeCompilePortRows): every port where the rule names none; else the
// ranges its ip field names as local holds them, a range of no protocol taking TCP's and UDP's alike. None for a rule
// past its expiry, for one whose ports local does not hold, and for an activated grant whose ports only its sealed
// detail holds, which the bridge's own compile opens: the closed direction.
func AclListenerRuleTakesPort(local *AclLocalPolicy, rule AclReachRule, ipProtocol uint32, port uint16, nowMs int64) bool {
	if port == 0 || (rule.ExpiresMs != 0 && rule.ExpiresMs <= nowMs) {
		return false
	}
	if !rule.PortsLimited {
		return true
	}
	if len(rule.GrantId) != 0 {
		return false
	}
	detail := local.Rule(rule.RuleId)
	if detail == nil {
		return false
	}
	return slices.ContainsFunc(detail.Ports, func(ports AclPortRange) bool {
		if ports.Protocol != 0 && ports.Protocol != ipProtocol {
			return false
		}
		return max(1, ports.First) <= uint32(port) && uint32(port) <= ports.Last
	})
}

// Whether any listener grant in force at now lets subject dial another device's services (§7.8, §26.7's consequence): a
// rule naming it in its src that allows dial on a listener: target some other admitted sidecar of the network holds. An
// enclave whose egress is none and of which this holds reaches out, as HARN reads it.
func (self *AclState) ListenerGrantsReach(subject AclSubject, now time.Time) bool {
	nowMs := now.UnixMilli()
	resolved := self.resolve(&subject, nowMs)
	if resolved.deny != 0 {
		return false
	}
	for i := range self.sidecars {
		other := &self.sidecars[i]
		if other.hardDeny(nowMs) != 0 || (resolved.sidecar != nil && other.id == resolved.sidecar.id) {
			continue
		}
		otherResolved := aclResolved{subject: &AclSubject{Kind: AclSubjectSidecar, Id: other.id}, sidecar: other,
			owner: other.owner, hasOwner: other.hasOwner}
		if self.listenerRuleReaching(&resolved, &otherResolved, nowMs) != nil {
			return true
		}
	}
	return false
}
