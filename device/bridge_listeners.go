// The listeners rule's half in the device role (DESIGN-COMPUTE §26.7, D-LSTN-5, D-LSTN-6, D-LSTN-10, IC-21; Q-LSTN-4,
// Q-LSTN-5, Q-LSTN-11; LSTN-M13-07, LSTN-M13-09):
//
//	listed   the (protocol, port) of each socket and map entry the host last published but hidden ones, the root's
//	         ListenersListedSet, which the daemon and the apps adapt to SetListedPorts: BridgeEgressPolicy holds it by
//	         its own atomic pointer beside the published state, so a set change republishes no rules and the hook reads
//	         it with one load a flow. A port an entry marks shared, a second socket binding it on a narrower address, is
//	         never held, whatever other entry names it, so the rule admits no flow to it. A set of an older generation
//	         than the one in force is dropped; none, or an empty one, admits nothing by the listeners rule
//	remove   a removal swaps the smaller set in first, then moves the policy's generation, no rule republished
//	         (BridgeEgressPolicy.advanceGeneration), then closes each removed port's listener flows by their tags,
//	         enumerated per subject of the state in force without tracking flows (§17.8's order). connect's fence
//	         (D-BRIDGE-21) ends the flows decided below the moved generation, those alone, and decides one between its
//	         dial and its first byte again, under the smaller set. An addition only adds and moves nothing, so the hook
//	         never opens more than the host lists
//	admit    rules 1 and 3 (bridge_egress_rules.go): after rule 0, and only where the subject's dial rows and DESIGN's
//	         allow-all do not already admit, which keep today's verdicts, rule 3's 127.0.0.1 among them, a flow whose
//	         source's listener rows cover its protocol and port, the port in the listed set, is admitted by the
//	         listeners rule. Under rule 1 it maps to the map's target, its person's choice. Under rule 3, with a
//	         deliverer installed (SetDeliverer, ur tun's), the hook answers Deliver: the host's tun takes the flow's
//	         packets as sent, from the source's own overlay address, or from <block>.0.1 and a port the NAT draws where
//	         the flow's source address is no address the config gives its principal, a translated flow's <block>.0.46
//	         among them; without one it maps to the port at this device's first own IPv4 address that is neither
//	         loopback nor in a block, an app host's VPN component's map after C16 among them, and denies with none,
//	         never 127.0.0.1. A share's flow is §17.9's row's and never reaches these rules, so a share's source is never
//	         a listener source, and a forward, rule 0's listeners and a shared port are never in the set
//	tag      BridgeRuleTag(subject, {0x4C, protocol, port high, port low}), a forwarding key's BridgeForwardRuleTag of
//	         it, so a hide or a removal closes those flows alone, never rule 3's or a map's own
//	deliver  SetDeliverer hands ur tun's writer to every provider NAT the hook is installed on and each one bound later,
//	         and TakeDeliveredReplies hands the tun's batch to them before the router, so the host's replies to a
//	         delivered flow go back onto it, never onto a link; removing the deliverer ends the delivered flows first
//	reach    BridgeListenerReach: resolve's own code over a synthetic flow from a viewer, for its badge (D-LSTN-6)
//
// Safe for concurrent use.

package device

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The listeners rule's pseudo rule id (§26.7): this byte, then the protocol and the port, big-endian, so its tags split
// by port and a removal closes that port's flows alone. Shorter than a rule id's 32 bytes, so none can equal one.
const BridgeRuleListener byte = 0x4C

// <block>.0.1, the source a delivered flow takes where its own is no address of its principal's (§26.7's Delivery).
const bridgeListenersDeliverHost = 1

// A listed set this bridge does not take: a port of no protocol the listeners rule admits, port 0, or a generation
// older than the set in force.
var ErrBridgeListedRefused = errors.New("bridge listed ports refused")

// One port of the listed set, as the host's file lists it.
type BridgeListedPort struct {
	// The IP protocol number: 6 for TCP, 17 for UDP.
	Protocol uint32
	Port     uint16
	// The entry's shared mark (§26.7's Delivery): a second socket binds the port on a narrower address, loopback or one
	// interface, so the listeners rule admits no flow to it, since a delivery could reach the narrower socket. The set
	// never holds such a port, and a badge reads it as BridgeListenerReachShared.
	Shared bool
}

// Two ports' order: protocol, then port.
func bridgeListedPortCompare(a BridgeListedPort, b BridgeListedPort) int {
	if a.Protocol != b.Protocol {
		if a.Protocol < b.Protocol {
			return -1
		}
		return 1
	}
	return int(a.Port) - int(b.Port)
}

// A listed set as the policy holds it: sorted, each port once, never changed once stored; and apart, sorted, the ports
// shared entries mark, which it never holds.
type bridgeListedSet struct {
	generation uint64
	ports      []BridgeListedPort
	shared     []BridgeListedPort
}

// A set of ports under generation, checked: TCP and UDP ports 1 to 65535 alone. A port a shared entry marks is kept
// among the shared alone, whatever other entry names it.
func newBridgeListedSet(ports []BridgeListedPort, generation uint64) (*bridgeListedSet, error) {
	set := &bridgeListedSet{generation: generation, ports: make([]BridgeListedPort, 0, len(ports)), shared: []BridgeListedPort{}}
	for _, port := range ports {
		if (port.Protocol != bridgeProtocolTcp && port.Protocol != bridgeProtocolUdp) || port.Port == 0 {
			return nil, fmt.Errorf("%w: protocol %d port %d", ErrBridgeListedRefused, port.Protocol, port.Port)
		}
		key := BridgeListedPort{Protocol: port.Protocol, Port: port.Port}
		if port.Shared {
			set.shared = append(set.shared, key)
		} else {
			set.ports = append(set.ports, key)
		}
	}
	slices.SortFunc(set.shared, bridgeListedPortCompare)
	set.shared = slices.Compact(set.shared)
	set.ports = slices.DeleteFunc(set.ports, func(port BridgeListedPort) bool {
		return set.shares(port.Protocol, port.Port)
	})
	slices.SortFunc(set.ports, bridgeListedPortCompare)
	set.ports = slices.Compact(set.ports)
	return set, nil
}

// Whether the set holds the protocol and port; nothing for a nil set or port 0. Allocates nothing.
func (self *bridgeListedSet) holds(protocolNumber uint32, port uint16) bool {
	if self == nil || port == 0 {
		return false
	}
	_, found := slices.BinarySearchFunc(self.ports, BridgeListedPort{Protocol: protocolNumber, Port: port}, bridgeListedPortCompare)
	return found
}

// Whether a shared entry marks the protocol and port; nothing for a nil set or port 0. Allocates nothing.
func (self *bridgeListedSet) shares(protocolNumber uint32, port uint16) bool {
	if self == nil || port == 0 {
		return false
	}
	_, found := slices.BinarySearchFunc(self.shared, BridgeListedPort{Protocol: protocolNumber, Port: port}, bridgeListedPortCompare)
	return found
}

// The ports this set holds and next does not.
func (self *bridgeListedSet) removedBy(next *bridgeListedSet) []BridgeListedPort {
	removed := []BridgeListedPort{}
	if self == nil {
		return removed
	}
	for _, port := range self.ports {
		if !next.holds(port.Protocol, port.Port) {
			removed = append(removed, port)
		}
	}
	return removed
}

// The listeners rule's pseudo rule id of a protocol and port.
func bridgeListenerRuleId(protocolNumber uint32, port uint16) [4]byte {
	return [4]byte{BridgeRuleListener, byte(protocolNumber), byte(port >> 8), byte(port)}
}

// Swaps ports in as the listed set under generation (the file's comment), then, at a newer generation of the policy's,
// closes the listener flows of each port the set in force held and this one does not. Refuses a set of an older
// generation than the one in force, which stays, and a port the listeners rule never admits, which changes nothing.
// ports is not kept.
func (self *Bridge) SetListedPorts(ports []BridgeListedPort, generation uint64) error {
	next, err := newBridgeListedSet(ports, generation)
	if err != nil {
		return err
	}
	var closeTags []uint64
	err = func() error {
		self.operationLock.Lock()
		defer self.operationLock.Unlock()
		previous := self.policy.listed.Load()
		if previous != nil && generation < previous.generation {
			return fmt.Errorf("%w: generation %d below the set in force's %d", ErrBridgeListedRefused, generation, previous.generation)
		}
		closeTags = self.swapListedWithLock(previous, next)
		return nil
	}()
	if err != nil {
		return err
	}
	self.closeListenerFlows(closeTags)
	return nil
}

// Takes ports out of the set in force at once, under its generation, then, at a newer generation of the policy's,
// closes their listener flows, those alone (§26.6's When: a socket that closed or a port a narrower socket now shares,
// before the next publish). A port the set does not hold changes nothing.
func (self *Bridge) RemoveListedPorts(ports []BridgeListedPort) error {
	var closeTags []uint64
	func() {
		self.operationLock.Lock()
		defer self.operationLock.Unlock()
		previous := self.policy.listed.Load()
		if previous == nil {
			return
		}
		next := &bridgeListedSet{generation: previous.generation, shared: previous.shared, ports: slices.DeleteFunc(slices.Clone(previous.ports), func(port BridgeListedPort) bool {
			return slices.ContainsFunc(ports, func(gone BridgeListedPort) bool { return bridgeListedPortCompare(port, gone) == 0 })
		})}
		if len(next.ports) == len(previous.ports) {
			return
		}
		closeTags = self.swapListedWithLock(previous, next)
	}()
	self.closeListenerFlows(closeTags)
	return nil
}

// The listed set in force, a copy, and its generation; none and 0 before the first.
func (self *Bridge) ListedPorts() ([]BridgeListedPort, uint64) {
	set := self.policy.listed.Load()
	if set == nil {
		return []BridgeListedPort{}, 0
	}
	return slices.Clone(set.ports), set.generation
}

// Swaps next in for previous, the set in force, and, where next drops a port, moves the policy's generation past the
// swap. Returns the tags to close at it: for each port dropped, the listener tag of each subject of the state at the
// moved generation, and its forwarding key's where it has one; none for a set that only adds, which moves nothing.
// Under the operation lock, as a publish is, so no other set or state comes between the swap and the move: a set listing
// the port again there would have its flows decided below the move, and the closes would end them.
func (self *Bridge) swapListedWithLock(previous *bridgeListedSet, next *bridgeListedSet) []uint64 {
	testHookBarrier("bridge_listeners.swap.before", "")
	self.policy.listed.Store(next)
	testHookBarrier("bridge_listeners.swap.after", "")
	dropped := previous.removedBy(next)
	if len(dropped) == 0 {
		return nil
	}
	state := self.policy.advanceGeneration()
	tags := []uint64{}
	for _, subject := range state.subjectBySidecarId {
		for _, port := range dropped {
			ruleId := bridgeListenerRuleId(port.Protocol, port.Port)
			tags = append(tags, BridgeRuleTag(subject.sidecarId, ruleId[:]))
			if subject.hasForward {
				tags = append(tags, BridgeForwardRuleTag(subject.sidecarId, subject.forwardDelegationId, ruleId[:]))
			}
		}
	}
	return tags
}

// Ends the flows of swapListedWithLock's tags on every NAT the hook is installed on. Outside every lock.
func (self *Bridge) closeListenerFlows(tags []uint64) {
	if len(tags) == 0 {
		return
	}
	testHookBarrier("bridge_listeners.close.before", "")
	for _, closer := range self.closers.Get() {
		for _, tag := range tags {
			closer.CloseFlows(tag)
		}
	}
	testHookBarrier("bridge_listeners.close.after", "")
}

// What a provider NAT the hook is installed on offers the listeners rule's delivery: connect's LocalUserNat (C5's
// amendment).
type bridgeDeliverNat interface {
	SetEgressDeliverer(deliverer connect.EgressDeliverer)
	DeliverReply(packet []byte) bool
}

// Installs deliverer, ur tun's writer into the host's tun, on every provider NAT the hook is installed on and on each
// bound later, and has the hook answer Deliver for the flows the listeners rule admits under rule 3; nil removes it,
// which ends the flows delivered to it on each NAT first, then has the hook map those flows to a non-loopback address
// again. A NAT that offers no delivery keeps none, and a Deliver it is answered denies there (C5's rule).
func (self *Bridge) SetDeliverer(deliverer connect.EgressDeliverer) {
	// under the operation lock, which BindFlowCloser takes too, so a NAT bound meanwhile takes the newest
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	if deliverer == nil {
		// first the hook stops answering Deliver, then each NAT ends what it delivered
		self.policy.delivers.Store(false)
	}
	self.deliverer.Store(&bridgeDelivererBox{deliverer: deliverer})
	for _, closer := range self.closers.Get() {
		if nat, ok := closer.(bridgeDeliverNat); ok {
			nat.SetEgressDeliverer(deliverer)
		}
	}
	if deliverer != nil {
		self.policy.delivers.Store(true)
	}
}

// The deliverer SetDeliverer installed, which a NAT bound later takes too.
type bridgeDelivererBox struct {
	deliverer connect.EgressDeliverer
}

// Hands each packet the host's tun read to the provider NATs, which take a delivered flow's reply back onto the flow
// (LocalUserNat.DeliverReply), and answers the rest, in their order, in packets' own array, for the router. Takes the
// packets it answers false for, returning each to the message pool; the caller keeps those it answers. With no deliverer
// installed it answers packets as they are.
func (self *Bridge) TakeDeliveredReplies(packets [][]byte) [][]byte {
	if !self.policy.delivers.Load() || len(packets) == 0 {
		return packets
	}
	nats := []bridgeDeliverNat{}
	for _, closer := range self.closers.Get() {
		if nat, ok := closer.(bridgeDeliverNat); ok {
			nats = append(nats, nat)
		}
	}
	if len(nats) == 0 {
		return packets
	}
	kept := packets[:0]
	for _, packet := range packets {
		taken := slices.ContainsFunc(nats, func(nat bridgeDeliverNat) bool { return nat.DeliverReply(packet) })
		if taken {
			connect.MessagePoolReturn(packet)
			continue
		}
		kept = append(kept, packet)
	}
	clear(packets[len(kept):])
	return kept
}

// What BridgeListenerReach decided (D-LSTN-6): a flow from the viewer to the entry's port at the host's overlay address,
// as the host's hook would decide it.
type BridgeListenerReachVerdict int

const (
	// no row admits the viewer: the document has no listeners rule, an admin narrowed it past this viewer or entry, or
	// the port is not in the host's listed set
	BridgeListenerReachBlocked BridgeListenerReachVerdict = iota
	// DESIGN's allow-all, in a network with no document
	BridgeListenerReachAllowAll
	// the listeners rule
	BridgeListenerReachListenersRule
	// a rule of the document naming the host and port, or a requested grant: GrantId names the grant
	BridgeListenerReachRule
	// the listeners rule's rows cover the viewer, but the host's file marks the entry shared, a second socket binding
	// its port on a narrower address, so the rule admits no flow to it: the badge's shared port
	BridgeListenerReachShared
)

// A badge's evaluation.
type BridgeListenerReachResult struct {
	Verdict BridgeListenerReachVerdict
	// the requested grant that admits a BridgeListenerReachRule flow; empty for a document's rule, whose id no row
	// carries
	GrantId []byte
}

// The network id a synthetic evaluation's state and principal both carry: resolve holds the two equal, and nothing
// else reads it.
var bridgeListenerReachNetworkId = connect.Id{0x4C}

// A viewer's badge for one entry (D-LSTN-6): the host's hook's own resolve, over the host's state as the viewer compiled
// it for the host and the host's listed set from its file, for a synthetic flow from the viewer's verified principal over
// a sealed data contract in Network mode to the host's first overlay address at the entry's port. ur tun is taken to
// run there, since no badge sees the host's firewall (§26.7), and the host's own addresses are taken as unknown, so a
// map onto a daemon listener's port reads blocked. A port listed shared reads BridgeListenerReachShared where the
// listeners rule would admit the viewer were the port held, and blocked where it would not, as the hook admits no flow
// by the rule to it. Blocked for a state whose rules do not parse, a host with no address and any protocol but TCP and
// UDP.
func BridgeListenerReach(state *bridge.BridgeState, listed []BridgeListedPort, viewer connect.Id, protocolNumber uint32, port uint16, now time.Time, settings *BridgeSettings) BridgeListenerReachResult {
	blocked := BridgeListenerReachResult{Verdict: BridgeListenerReachBlocked}
	if state == nil || (protocolNumber != bridgeProtocolTcp && protocolNumber != bridgeProtocolUdp) || port == 0 {
		return blocked
	}
	if settings == nil {
		settings = DefaultBridgeSettings()
	}
	rules, err := ParseBridgeRules(state.GetRules(), settings)
	if err != nil || len(rules.GetAddresses()) == 0 {
		return blocked
	}
	posture := PostureEnforcingDocument
	if !state.GetHasDocument() {
		posture = PostureEnforcingNoDocument
	}
	policyState := newBridgePolicyState(&BridgePolicyInput{
		State:       posture,
		BridgeState: state,
		Rules:       rules,
		NetworkId:   bridgeListenerReachNetworkId[:],
	}, 1, settings)
	listedSet, err := newBridgeListedSet(listed, 0)
	if err != nil {
		return blocked
	}
	ipProtocol := connect.IpProtocolTcp
	if protocolNumber == bridgeProtocolUdp {
		ipProtocol = connect.IpProtocolUdp
	}
	flow := &connect.EgressFlow{
		ProvideMode:   protocol.ProvideMode_Network,
		ContractClass: connect.ContractClassData,
		Principal: &connect.BridgePrincipal{
			Subject: viewer,
			Network: bridgeListenerReachNetworkId,
			// past now, so the evaluation reads the rows alone
			NotAfter: now.Add(settings.PinIdleTimeout),
		},
		Sealed:   true,
		Protocol: ipProtocol,
		To:       netip.AddrPortFrom(bridgeRuleAddr(rules.GetAddresses()[0]), port),
	}
	decision := policyState.resolve(BridgePolicyProfileHost, settings, flow, nil, now, nil, listedSet, true)
	listenerId := bridgeListenerRuleId(protocolNumber, port)
	if decision.Verdict == connect.EgressVerdictDeny {
		// a shared port: what the listeners rule would admit were the port held reads shared, the rest blocked
		if listedSet.shares(protocolNumber, port) {
			held := &bridgeListedSet{ports: []BridgeListedPort{{Protocol: protocolNumber, Port: port}}}
			again := policyState.resolve(BridgePolicyProfileHost, settings, flow, nil, now, nil, held, true)
			if again.Verdict != connect.EgressVerdictDeny && again.RuleTag == BridgeRuleTag(viewer, listenerId[:]) {
				return BridgeListenerReachResult{Verdict: BridgeListenerReachShared}
			}
		}
		return blocked
	}
	if decision.RuleTag == BridgeRuleTag(viewer, listenerId[:]) {
		return BridgeListenerReachResult{Verdict: BridgeListenerReachListenersRule}
	}
	subject := policyState.subjectBySidecarId[viewer]
	if subject == nil {
		return blocked
	}
	// rule 3 admits an untagged source with no document by DESIGN's allow-all, as rule 4 does
	if posture == PostureEnforcingNoDocument && !subject.tagged {
		return BridgeListenerReachResult{Verdict: BridgeListenerReachAllowAll}
	}
	result := BridgeListenerReachResult{Verdict: BridgeListenerReachRule}
	if row := subject.allowDial(protocolNumber, port, now); row != nil && 0 < len(row.grantId) {
		result.GrantId = slices.Clone(row.grantId)
	}
	return result
}
