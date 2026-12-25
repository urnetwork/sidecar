// What a bridge shows (§18.6's Status, §17.11's `ur bridge`, §17.17's waits): plain data, so the sdk can mirror it over
// the device RPC and `ur bridge` can print it. It names states, counts, prefixes of this network's own block and
// classes of fault, never a key, a name or a client's address (I-13). Beside them it carries this host's own maps, each
// with its ports, the target its person chose and its end: an app's sidecar role lists them from here, since its VPN
// component runs them and writes no EVS (DESIGN-COMPUTE §26.5's own state, R-LSTN-9; LSTN-M13-14), and `ur bridge`
// shows the same rules. It also carries the generation of the listed set its hook holds, by which that role sees a hook
// that lost its set and hands it the set again (§26.7).

package device

import (
	"net/netip"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One port range of a map.
type BridgeMapPortRange struct {
	First uint32
	Last  uint32
}

// One map of this host's overlay address in the rules in force (§17.8's BridgeMap, rule 1).
type BridgeMapStatus struct {
	// The IP protocol number: 6, 17 or 1.
	Protocol uint32
	// Its ports, none for an every-port or an ICMP map.
	Ports []BridgeMapPortRange
	// Where it leads, its person's choice: an address of the host's network or the host itself.
	Target netip.Addr
	// 0 keeps the port; with one range, the range maps by offset.
	TargetPort uint32
	// When it ends, zero for none.
	Expires time.Time
}

// The maps of rules as the status shows them; a map whose target does not read is left out.
func bridgeMapStatuses(maps []*bridge.BridgeRuleMap) []BridgeMapStatus {
	statuses := make([]BridgeMapStatus, 0, len(maps))
	for _, ruleMap := range maps {
		target, ok := netip.AddrFromSlice(ruleMap.GetTarget())
		if !ok {
			continue
		}
		status := BridgeMapStatus{
			Protocol:   ruleMap.GetProtocol(),
			Ports:      make([]BridgeMapPortRange, 0, len(ruleMap.GetPorts())),
			Target:     target.Unmap(),
			TargetPort: ruleMap.GetTargetPort(),
		}
		for _, ports := range ruleMap.GetPorts() {
			status.Ports = append(status.Ports, BridgeMapPortRange{First: ports.GetFirst(), Last: ports.GetLast()})
		}
		if expires := ruleMap.GetExpires(); expires != 0 {
			status.Expires = time.UnixMilli(expires)
		}
		statuses = append(statuses, status)
	}
	return statuses
}

// What a bridge waits on, as `ur bridge` shows it (§17.17).
type BridgeWaitKind string

const (
	// No verified state yet: every private destination and exit denies (§17.8's pending).
	BridgeWaitState BridgeWaitKind = "state"
	// A link waits for its sidecar role to sign its window clients' delegations (§17.17's keyless sender).
	BridgeWaitDelegation BridgeWaitKind = "delegation"
	// A link builds: its target's binding is fetched and checked, and its window clients signed for.
	BridgeWaitLink BridgeWaitKind = "link"
)

// One kind of wait, and how many wait on it.
type BridgeWait struct {
	Kind  BridgeWaitKind
	Count int
}

// Why a bridge holds back something its posture has in force. Each names a class of fault, never a value (I-13).
type BridgeAlarmKind string

const (
	// The state in force carries rules that do not parse: the bridge holds none of them, which opens nothing.
	BridgeAlarmRulesRefused BridgeAlarmKind = "rules_refused"
	// Contracts whose sealed subject their delegation's subject does not bind, which the hook refused (§17.9's verify
	// row, plan-BRIDGE-small-readings #17's principal_mismatch). Those of a client a later state bound to that subject,
	// as after a device paired again, leave it (bridge_refused_client.go).
	BridgeAlarmPrincipalMismatch BridgeAlarmKind = "principal_mismatch"
	// A local /32 the physical path needs is a host's overlay address, so this device reaches that host on its LAN
	// instead: an admin should cycle the block (§17.4, D-BRIDGE-16).
	BridgeAlarmCarvedAddress BridgeAlarmKind = "carved_address"
	// A subnet route overlaps a local network, which wins until a remap or a block change; the route is dropped from
	// the table and the export (§17.7's sender conflicts).
	BridgeAlarmRouteConflict BridgeAlarmKind = "route_conflict"
)

// One alarm, with what failed in words that carry no key, id or address.
type BridgeAlarm struct {
	Kind   BridgeAlarmKind
	Reason string
}

// A bridge's state at one moment.
type BridgeStatus struct {
	// §17.8's state in force, and whether its rows hold an ACL document.
	State       PostureState
	HasDocument bool
	// The newest verified pin's position, 0 before the first state.
	PinN uint64
	// The provider hook's table and the generation it has published (§17.6), and the delegations it has checked a
	// signature of, one per contract.
	PolicyProfile          BridgePolicyProfile
	PolicyGeneration       uint64
	PrincipalVerifiedCount uint64
	// The generation of the listed set the hook holds in force (DESIGN-COMPUTE §26.7, SetListedPorts), 0 before the
	// first set, which a rebuilt bridge starts with. An app's sidecar role reads one below the set it last handed this
	// hook as a hook that lost its set, a rebuilt bridge or a restarted VPN component, and hands it the set again
	// (LSTN-M13-14).
	ListedGeneration uint64

	// The network's block, the block a change replaced and when that one stops draining; invalid before a state names
	// one (§17.4).
	Block                   netip.Prefix
	PreviousBlock           netip.Prefix
	PreviousBlockDrainUntil time.Time
	// This host's overlay addresses.
	Addresses []netip.Addr

	// The rows of the rules in force.
	EntryCount   int
	MapCount     int
	ServedCount  int
	SubjectCount int
	// This host's maps in the rules in force, each with its ports, target and end (DESIGN-COMPUTE §26.5).
	Maps []BridgeMapStatus
	// Rows draining at the last check of the clock: links, maps and served prefixes.
	DrainingCount int
	// Rows past their expiry or their drain at the last check of the clock, which stop admitting anything new.
	ExpiredCount int

	// The sender's pin table (§17.5): the pairs it holds now, and the picks since the bridge started that found it full
	// and routed by the hash, unpinned, refusing nothing (owner decision 66). An unpinned pair counts once a packet.
	PinnedPairCount   int
	UnpinnedPickCount uint64

	// The sender's links (§17.5): open now, and building or asked for.
	LinkOpenCount     int
	LinkBuildingCount int
	// Rejects written into the tun since the bridge started, and those its buckets, an unanswerable packet or no
	// receive kept back (§17.5's rejects row).
	RejectSentCount   uint64
	RejectUnsentCount uint64
	// IPv6 packets the default route handed the rejects under the egress spec's exits since the bridge started: no exit
	// carries IPv6, so each goes nowhere, answered at once where its source's bucket holds a token (owner decision 482).
	// Each is among the rejects' own counts too, sent or unsent.
	Ipv6RejectedCount uint64
	// Entries answering with rejects since they lost their last advertiser (§17.8's revocation row), and subnet routes
	// dropped for overlapping a local network (§17.7).
	HeldRejectCount    int
	RouteConflictCount int
	// This device's own default route, from the state in force: unspecified keeps today's, as auto does (§17.9's
	// egress spec). `ur tun` routes the default into the tun only under exits.
	EgressMode bridge.BridgeEgressMode
	// Under exits, the exits the router may hand a new pair now: the egress spec's links less those revoked, a draining
	// one until its drain ends; 0 under any other mode. `ur tun` sends the host's default traffic to the exits only
	// while there is one, the client's egress destination under exits (QD-1052).
	EgressExitCount int
	// Under exits, whether the network's egress spec for this device requires it to keep default egress on, which `ur
	// tun` holds the person's choice to (QD-1053); false under any other mode.
	DefaultEgressRequired bool

	// §12.9's private names the state in force holds, and `ur tun`'s resolver's queries since the bridge started:
	// answered from them, passed to the host's resolver, and dropped as malformed or past its queue.
	NameCount             int
	ResolverAnsweredCount uint64
	ResolverPassedCount   uint64
	ResolverDroppedCount  uint64

	// §16.8's reach events since the bridge started (bridge_reach.go): the flows a granted row admitted that a
	// callback, the sidecar role's, took; the coalesced events waiting for one; and the flows whose report was dropped,
	// by a full ring or a full waiting table.
	ReachNotedCount   uint64
	ReachWaitingCount int
	ReachDroppedCount uint64

	// What the bridge waits on.
	Waits []BridgeWait
	// What the posture's last call refused or found, and what the bridge itself holds back.
	PostureAlarms []PostureAlarm
	Alarms        []BridgeAlarm
	// Set while a narrowing entry the posture could not check has waited past NarrowingOverdueTimeout, as the bridge
	// last read its posture (DecisionNow at each alarm time): the oldest such entry's position and age, a report that
	// enforces nothing (DESIGN-DETAILS 4.2.5, QD-696).
	Overdue *PostureOverdue
}
