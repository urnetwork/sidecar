// The bridge's routing of the devices an island is paired with (STORAGE-814 T51; §17.4's Community addresses, its claim,
// meet and route rows; §17.8's On Community; owner decision 816's answer 19; D-BRIDGE-29, decided; D-BRIDGE-30, adopted
// by the owner 2026-12-02, QD-1681; FS-148's bridge clauses). A device's bridge reaches its own island's sidecars and
// each device the person paired it with, that device alone: at the address and through the subnet routes its reach
// answer gives (BridgeCompileLocal.PairedPeers), each checked here, never another sidecar of its island.
//
//	tier      answers are read on Community alone (BridgeCompileLocal.Community): on Pro and Team nothing changes,
//	          byte for byte, whatever a host hands
//	admitted  an answer counts for a sidecar this island admits with capability bit 5 (AclState.Paired), standing with
//	          no hard deny at t, which the reach pass keeps; any other's compiles nothing
//	block     nothing of a paired device is routed unless the block in force is the network's derived one, which a
//	          Community island takes at its Genesis: a block in force that is not alarms block_conflict once
//	address   it must lie in the derived block and be derivation i of the peer's sidecar_id, i the answer's
//	          (CheckCommunityBridgeClaim, CommunityBridgeAddress): any other refuses the answer whole, which alarms
//	          state_unverified
//	meet      an address this island's ledger holds for another sidecar, live or a tombstone (I-14), stays its
//	          holder's: the peer's /32 is not routed, the meeting alarms block_conflict, and of the two the greater
//	          sidecar_id is the one that moves to its next derivation (BridgePairedMeeting); of two paired devices'
//	          equal addresses the earlier pairing keeps it, as of an identical prefix. One the ledger holds for the
//	          peer itself, an admin's assignment, is no meeting
//	routes    each prefix the answer names, through the peer: one that is no canonical IPv4 prefix, a /0 (exits stay
//	          within their own island) or one past PairedRouteMaxCount is dropped and alarms state_unverified; one in
//	          or around a block, or one overlapping a subnet route this island holds, active or draining, is dropped
//	          and alarms block_conflict, its own island winning; of two paired devices' identical prefixes the earlier
//	          pairing's, by its admission's position, is kept; while a route of this island waits for its body, whose
//	          prefixes nothing can compare, none is taken
//	link      the peer's /32 and each of its routes link its own client, its binding verified under the key this
//	          island admits (bridgeCompiler.link), under this island's policy as any peer is: S may dial it, and may
//	          use a route of it as mayUseRoute reads its via rules; its island's other sidecars this island admits
//	          none of, so nothing links them
//	names     the compile's ledger holds the checked address as §17.4's claim row has a reader hold it, beside its
//	          own store's claims, so §12.9's private name of the peer, which the island's names table gives, answers
//	          its derived address as its /32 entry routes it, in the current block alone
//
// The meeting's move, the greater sidecar_id's next derivation filed as its island's admin assignment with the old
// address draining as a cycled block's, is BridgeFiler.SettleAddressMeeting's (bridge_file.go), and is held: the
// ledger voids a second BridgeAddress for an addressed host, and no statement drains one address. The meeting stays
// reported meanwhile, the island's own keeping the address.
//
// Pure, as the compile is: no clock, network or random source, and no Go map ranged. On every leg, the ios_extension
// legs' included, with no connect import: the forwarding role compiles with these types.

package sidecar

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"fmt"
	"maps"
	"net/netip"
	"slices"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One device this island is paired with, by its reach answer's address, derivation and routes (PairReach) as the
// pairing route verified it: its answering stream's Hello held the key this island admits it under. Nothing else in it
// is trusted: the compile checks each field against the rows and the block.
type BridgePairedPeer struct {
	SidecarId Id
	// The answer's derived address, dotted, and the i it names.
	Address    string
	Derivation int
	// The subnet routes the answer names, each an IPv4 prefix as text.
	Routes []string
	// The forwarding Delegation in force in that device's own island and its key's hash, as it signed them, under which
	// this host takes its VPN component's links; both empty for none. A VPN component's compile is handed none, since no
	// paired device's link ends at one.
	ForwardDelegationId []byte
	ForwardKeySha256    []byte
}

// Why a prefix of a paired device's answer is not routed.
type BridgePairedDropReason string

const (
	// No canonical IPv4 prefix: one that does not parse, an IPv6 one, or one with bits past its length.
	BridgePairedDropMalformed BridgePairedDropReason = "malformed"
	// 0.0.0.0/0: exits stay within their own island.
	BridgePairedDropExit BridgePairedDropReason = "exit"
	// Past BridgeCompileSettings.PairedRouteMaxCount.
	BridgePairedDropCount BridgePairedDropReason = "count"
	// In or around the network's block, whose addresses each island routes itself.
	BridgePairedDropBlock BridgePairedDropReason = "block"
	// Overlapping a subnet route this island holds: its own wins.
	BridgePairedDropOwn BridgePairedDropReason = "own"
	// Identical to an earlier pairing's.
	BridgePairedDropEarlier BridgePairedDropReason = "earlier_pairing"
	// A route of this island waits for its body, so nothing can be compared with its prefixes yet.
	BridgePairedDropWaiting BridgePairedDropReason = "waiting"
	// The block in force is not the network's derived one, so nothing of a paired device is routed.
	BridgePairedDropNoDerivedBlock BridgePairedDropReason = "no_derived_block"
)

// One prefix of a paired device's answer that is not routed, as the answer named it.
type BridgePairedDrop struct {
	Prefix string
	Reason BridgePairedDropReason
}

// A meeting (§17.4's meet row): a paired device's derived address is one this island's ledger holds, or one an earlier
// pairing's device holds here.
type BridgePairedMeeting struct {
	// Who keeps the address: this island's sidecar, live or released, or the earlier pairing's device. Zero where the
	// ledger holds the address under no sidecar it names.
	HolderId Id
	// Whether the holder's address is a tombstone (I-14): its sidecar was released and moves nowhere, so the address
	// frees when the tombstone runs out.
	Released bool
	// Whether the holder is another paired device, which its own island moves as this one's does.
	Paired bool
	// The greater sidecar_id of the two: the one that moves to its next derivation (D-BRIDGE-30), this island's sidecar
	// by this island's admin assignment, or the paired device by its own island's.
	MoverId Id
}

// What the compile makes of one paired device's reach answer.
type BridgePairedRoute struct {
	SidecarId Id
	// The checked derived address its /32 is routed at, and the answer's i; the address is invalid where none is
	// routed: the answer refused, the address meeting another, or no derived block in force.
	Address    netip.Addr
	Derivation int
	// The prefixes routed through it, in the answer's order.
	Routes []netip.Prefix
	// The prefixes not routed, with why, in the answer's order: reported.
	Dropped []*BridgePairedDrop
	// Where its address meets another, nil for none.
	Meeting *BridgePairedMeeting
	// Why its answer was refused whole, nil where it was taken.
	Refused error
}

// One address this island's ledger holds, by its host bits.
type bridgePairedHolder struct {
	hostBits  uint32
	sidecarId Id
	released  bool
}

// What the paired check reads of this island at one state: the network, the blocks, every address the ledger holds,
// and the prefixes of the subnet routes it holds.
type bridgePairedIsland struct {
	networkId Id
	// the block in force and, while it drains, the previous one; none before a head carries one
	blocks []bridgePrefix
	// the derived block, and whether it is the block in force, so anything of a paired device can be routed
	derived  bridgePrefix
	routable bool
	// by host bits
	holders []bridgePairedHolder
	// the prefixes of every subnet route the ledger holds, active or draining, and whether a route waits for its body
	routes        []bridgePrefix
	waiting       bool
	routeMaxCount int
}

// One answer to check, with its admission's position: the earlier pairing is the lower one.
type bridgePairedCandidate struct {
	peer       *BridgePairedPeer
	admittedAt uint64
}

// The island's verified address holders and effective local subnets. A pending local body makes each paired prefix
// wait until its range can be checked.
func newBridgePairedIsland(state *ConfigState, blocks []bridgePrefix, ledger *BridgeLedger, routeMaxCount int,
	ruleInForce func(*BridgeLedgerRule) (bool, int64, int64)) *bridgePairedIsland {
	networkId := state.NetworkId()
	derived, _ := bridgePrefixOf(CommunityBridgeBlock(networkId))
	island := &bridgePairedIsland{
		networkId:     networkId,
		blocks:        blocks,
		derived:       derived,
		routable:      0 < len(blocks) && blocks[0] == derived,
		routeMaxCount: routeMaxCount,
	}
	byHostBits := func(a bridgePairedHolder, b bridgePairedHolder) int {
		return cmp.Or(cmp.Compare(a.hostBits, b.hostBits), a.sidecarId.Cmp(b.sidecarId))
	}
	for _, address := range ledger.Addresses() {
		island.holders = append(island.holders, bridgePairedHolder{hostBits: address.HostBits, sidecarId: address.SidecarId})
	}
	slices.SortFunc(island.holders, byHostBits)
	// a tombstone at host bits a live address holds is that address's: the live one answers
	released := []bridgePairedHolder{}
	for _, tombstone := range ledger.Tombstones() {
		if _, held := island.holder(tombstone.HostBits); !held {
			released = append(released, bridgePairedHolder{hostBits: tombstone.HostBits, sidecarId: tombstone.SidecarId, released: true})
		}
	}
	island.holders = append(island.holders, released...)
	slices.SortFunc(island.holders, byHostBits)
	for _, rule := range ledger.Rules(bridge.SignedType_SIGNED_BRIDGE_ROUTE) {
		switch {
		case configRowPaired(state.SidecarRow(rule.Owner)):
			continue
		case rule.Pending:
			island.waiting = true
			continue
		case rule.Route.GetKind() != bridge.BridgeRouteKind_BRIDGE_ROUTE_KIND_SUBNET:
			continue
		}
		if inForce, _, _ := ruleInForce(rule); !inForce {
			continue
		}
		for _, wirePrefix := range rule.Route.GetPrefixes() {
			if prefix, err := bridgePrefixOf(wirePrefix); err == nil {
				island.routes = append(island.routes, prefix)
			}
		}
	}
	return island
}

// The holder of host bits, false for none.
func (self *bridgePairedIsland) holder(hostBits uint32) (bridgePairedHolder, bool) {
	index, found := slices.BinarySearchFunc(self.holders, hostBits, func(holder bridgePairedHolder, target uint32) int {
		return cmp.Compare(holder.hostBits, target)
	})
	if !found {
		return bridgePairedHolder{}, false
	}
	return self.holders[index], true
}

// Whether two prefixes share an address.
func bridgePairedOverlap(a bridgePrefix, b bridgePrefix) bool {
	return a.contains(b) || b.contains(a)
}

// The greater of two sidecar ids, the one a meeting moves (D-BRIDGE-30).
func bridgePairedMover(a Id, b Id) Id {
	if a.Cmp(b) < 0 {
		return b
	}
	return a
}

// An IPv4 address's 32 bits, as bridge.proto's fixed32 holds them.
func bridgePairedBits(address netip.Addr) uint32 {
	octets := address.As4()
	return uint32(octets[0])<<24 | uint32(octets[1])<<16 | uint32(octets[2])<<8 | uint32(octets[3])
}

// A dotted IPv4 address as its 32 bits, false for any other address.
func bridgePairedIpv4(text string) (uint32, bool) {
	address, err := netip.ParseAddr(text)
	if err != nil || !address.Is4() {
		return 0, false
	}
	return bridgePairedBits(address), true
}

// 32 bits as an IPv4 address.
func bridgePairedAddr(ipv4 uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(ipv4 >> 24), byte(ipv4 >> 16), byte(ipv4 >> 8), byte(ipv4)})
}

// A paired device's address as its answer states it, checked as derivation i of its sidecar_id in the network's derived
// block (§17.4's claim row): ErrBridgeAddressNotDerived for any other.
func bridgePairedAddress(networkId Id, peer *BridgePairedPeer) (uint32, error) {
	ipv4, ok := bridgePairedIpv4(peer.Address)
	if !ok {
		return 0, fmt.Errorf("%w: no IPv4 address", ErrBridgeAddressNotDerived)
	}
	if _, err := CheckCommunityBridgeClaim(networkId, peer.SidecarId, ipv4); err != nil {
		return 0, err
	}
	hostBits, err := CommunityBridgeAddress(networkId, peer.SidecarId, peer.Derivation)
	if err != nil {
		return 0, err
	}
	if hostBits != ipv4&0xffff {
		return 0, fmt.Errorf("%w: not the derivation the answer names", ErrBridgeAddressNotDerived)
	}
	return ipv4, nil
}

// The host bits a Community device with no claim of its own states to the devices it is paired with, and their i: the
// first derivation its ledger leaves free, which a claim would file now (§17.4); a nil ledger holds nothing.
// ErrBridgeAddressNotDerived where the ledger holds the device's address, or a claim of it that waits for its body.
func bridgePairedUnclaimed(networkId Id, sidecarId Id, ledger *BridgeLedger) (uint32, int, error) {
	if ledger != nil {
		if ledger.Address(sidecarId) != nil {
			return 0, 0, fmt.Errorf("%w: the ledger holds the device's address", ErrBridgeAddressNotDerived)
		}
		for _, entry := range ledger.Entries() {
			if entry.Disposition == BridgeDispositionPending && entry.Statement.SignedType == bridge.SignedType_SIGNED_BRIDGE_ADDRESS &&
				entry.Statement.Subject == sidecarId {
				return 0, 0, fmt.Errorf("%w: the device's claim waits for its body", ErrBridgeAddressNotDerived)
			}
		}
	}
	for i := range CommunityBridgeDerivationCount {
		hostBits, err := CommunityBridgeAddress(networkId, sidecarId, i)
		if err != nil {
			return 0, 0, err
		}
		if ledger == nil || !ledger.HostBitsTaken(hostBits) {
			return hostBits, i, nil
		}
	}
	return 0, 0, fmt.Errorf("%w: every derivation of the device is taken", ErrBridgeAddressNotDerived)
}

// A paired route as text, as a prefix: canonical IPv4 alone.
func bridgePairedPrefix(text string) (netip.Prefix, bridgePrefix, bool) {
	prefix, err := netip.ParsePrefix(text)
	if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() {
		return netip.Prefix{}, bridgePrefix{}, false
	}
	return prefix, bridgePairedValue(prefix), true
}

// An IPv4 prefix as a value.
func bridgePairedValue(prefix netip.Prefix) bridgePrefix {
	return bridgePrefix{address: bridgePairedBits(prefix.Addr()), length: uint32(prefix.Bits())}
}

// Whether two reach answers would give the compiler the same input.
func sameBridgePairedPeer(a, b *BridgePairedPeer) bool {
	return a.SidecarId == b.SidecarId && a.Address == b.Address && a.Derivation == b.Derivation && slices.Equal(a.Routes, b.Routes) &&
		bytes.Equal(a.ForwardDelegationId, b.ForwardDelegationId) && bytes.Equal(a.ForwardKeySha256, b.ForwardKeySha256)
}

// The answers a host handed, each once, in sidecar order: an id handed twice with two answers is ambiguous, so its
// answers are left out and it is named among conflicted; nil ones are dropped.
func bridgePairedAnswers(peers []*BridgePairedPeer) (answers []*BridgePairedPeer, conflicted []Id) {
	sorted := slices.DeleteFunc(slices.Clone(peers), func(peer *BridgePairedPeer) bool { return peer == nil })
	slices.SortStableFunc(sorted, func(a *BridgePairedPeer, b *BridgePairedPeer) int { return a.SidecarId.Cmp(b.SidecarId) })
	for i := 0; i < len(sorted); {
		j := i + 1
		agree := true
		for ; j < len(sorted) && sorted[j].SidecarId == sorted[i].SidecarId; j += 1 {
			agree = agree && sameBridgePairedPeer(sorted[i], sorted[j])
		}
		if agree {
			answers = append(answers, sorted[i])
		} else {
			conflicted = append(conflicted, sorted[i].SidecarId)
		}
		i = j
	}
	return answers, conflicted
}

// The answers among peers whose sidecar state admits with bit 5, standing with no hard deny at t, each with its
// admission's position.
func bridgePairedCandidates(state *ConfigState, acl *AclState, peers []*BridgePairedPeer, t int64) []bridgePairedCandidate {
	candidates := []bridgePairedCandidate{}
	for _, peer := range peers {
		row, standing := state.standingSidecar(peer.SidecarId, t)
		if !standing || !acl.Paired(peer.SidecarId) {
			continue
		}
		if sidecarState := acl.sidecarState(peer.SidecarId); sidecarState == nil || sidecarState.hardDeny(t) != 0 {
			continue
		}
		candidates = append(candidates, bridgePairedCandidate{peer: peer, admittedAt: row.GetAdmittedAt()})
	}
	return candidates
}

// The blocks a reader routes at t under block: its prefix and, before its drain_until, the previous one, as the
// compile's step 1 reads them; none for no block.
func bridgePairedBlocks(block *bridge.BridgeBlock, t int64) []bridgePrefix {
	blocks := []bridgePrefix{}
	if block == nil {
		return blocks
	}
	current, err := bridgeCheckBlockPrefix(block.GetIpv4Prefix())
	if err != nil {
		return blocks
	}
	blocks = append(blocks, current)
	if block.GetPreviousPrefix() != nil && t < block.GetDrainUntil() {
		if previous, err := bridgeCheckBlockPrefix(block.GetPreviousPrefix()); err == nil && previous != current {
			blocks = append(blocks, previous)
		}
	}
	return blocks
}

// Each candidate's answer checked (the file's comment), in pairing order: the earlier admission first, then the lower
// sidecar_id.
func (self *bridgePairedIsland) check(candidates []bridgePairedCandidate) []*BridgePairedRoute {
	ordered := slices.Clone(candidates)
	slices.SortFunc(ordered, func(a bridgePairedCandidate, b bridgePairedCandidate) int {
		return cmp.Or(cmp.Compare(a.admittedAt, b.admittedAt), a.peer.SidecarId.Cmp(b.peer.SidecarId))
	})
	// the /32s and the prefixes earlier pairings keep, by value: looked up, never ranged
	addresses := map[uint32]Id{}
	prefixes := map[bridgePrefix]bool{}
	routes := make([]*BridgePairedRoute, 0, len(ordered))
	for _, candidate := range ordered {
		peer := candidate.peer
		route := &BridgePairedRoute{SidecarId: peer.SidecarId, Derivation: peer.Derivation, Routes: []netip.Prefix{}, Dropped: []*BridgePairedDrop{}}
		routes = append(routes, route)
		ipv4, err := bridgePairedAddress(self.networkId, peer)
		if err != nil {
			route.Refused = err
			continue
		}
		if !self.routable {
			for _, text := range peer.Routes {
				route.Dropped = append(route.Dropped, &BridgePairedDrop{Prefix: text, Reason: BridgePairedDropNoDerivedBlock})
			}
			continue
		}
		hostBits := ipv4 & 0xffff
		earlierId, earlier := addresses[hostBits]
		switch holder, held := self.holder(hostBits); {
		case held && holder.sidecarId != peer.SidecarId:
			route.Meeting = &BridgePairedMeeting{HolderId: holder.sidecarId, Released: holder.released, MoverId: bridgePairedMover(holder.sidecarId, peer.SidecarId)}
		case earlier:
			route.Meeting = &BridgePairedMeeting{HolderId: earlierId, Paired: true, MoverId: bridgePairedMover(earlierId, peer.SidecarId)}
		default:
			route.Address = bridgePairedAddr(ipv4)
			addresses[hostBits] = peer.SidecarId
		}
		named := map[bridgePrefix]bool{}
		for j, text := range peer.Routes {
			drop := func(reason BridgePairedDropReason) {
				route.Dropped = append(route.Dropped, &BridgePairedDrop{Prefix: text, Reason: reason})
			}
			if self.routeMaxCount <= j {
				drop(BridgePairedDropCount)
				continue
			}
			prefix, value, ok := bridgePairedPrefix(text)
			switch {
			case !ok:
				drop(BridgePairedDropMalformed)
			case named[value]:
				// the answer named it already
			case value.length == 0:
				drop(BridgePairedDropExit)
			case self.waiting:
				drop(BridgePairedDropWaiting)
			case slices.ContainsFunc(self.blocks, func(block bridgePrefix) bool { return bridgePairedOverlap(block, value) }):
				drop(BridgePairedDropBlock)
			case slices.ContainsFunc(self.routes, func(own bridgePrefix) bool { return bridgePairedOverlap(own, value) }):
				drop(BridgePairedDropOwn)
			case prefixes[value]:
				drop(BridgePairedDropEarlier)
			default:
				route.Routes = append(route.Routes, prefix)
				prefixes[value] = true
			}
			if ok {
				named[value] = true
			}
		}
	}
	return routes
}

// The compiler's ledger projects checked paired /32s into its address lookups for routes and names. Signed local
// claims continue to reserve their slots for the meeting check, and a paired peer's routed address comes from reach.
func (self *BridgeLedger) withPairedAddresses(claims []Id, addresses []*BridgeLedgerAddress) *BridgeLedger {
	held := *self
	held.bySidecar = maps.Clone(self.bySidecar)
	held.byHostBits = maps.Clone(self.byHostBits)
	for _, sidecarId := range claims {
		delete(held.bySidecar, sidecarId)
	}
	for _, address := range addresses {
		if held.byHostBits[address.HostBits] == nil && address.HostBits < bridgeUpperHostBits {
			held.lowerCount += 1
		}
		held.bySidecar[address.SidecarId] = address
		held.byHostBits[address.HostBits] = address
	}
	return &held
}

// What a paired device's checked answer gives the compile beside its reach: the routes routed through it. Its /32,
// where it is routed, the compile's ledger holds.
type bridgeCompilePaired struct {
	routes []bridgePrefix
	// the forwarding key its links' delegations may be signed by, both empty for none (pairedForwardingKey)
	forwardDelegationId []byte
	forwardKeySha256    []byte
}

// The alarms of one paired answer, by reason, each naming the device and no prefix or address (I-13).
var bridgePairedDropAlarms = []struct {
	reason SidecarBridgeAlarm
	drop   BridgePairedDropReason
	detail string
}{
	{reason: SidecarBridgeAlarmStateUnverified, drop: BridgePairedDropMalformed, detail: "a paired device's reach answer names %d routes that are no IPv4 prefix: dropped"},
	{reason: SidecarBridgeAlarmStateUnverified, drop: BridgePairedDropExit, detail: "a paired device's reach answer names %d exits, which stay within their own island: dropped"},
	{reason: SidecarBridgeAlarmStateUnverified, drop: BridgePairedDropCount, detail: "a paired device's reach answer names %d routes past the compile's bound: dropped"},
	{reason: SidecarBridgeAlarmBlockConflict, drop: BridgePairedDropBlock, detail: "%d of a paired device's routes lie in or around the network's block: dropped"},
	{reason: SidecarBridgeAlarmBlockConflict, drop: BridgePairedDropOwn, detail: "%d of a paired device's routes overlap this island's own: dropped, its own winning"},
	{reason: SidecarBridgeAlarmBlockConflict, drop: BridgePairedDropEarlier, detail: "%d of a paired device's routes are an earlier pairing's: dropped, the earlier kept"},
}

// Projects paired addresses and routes. A bit-5 claim is never a route on its own, even when the tier is unknown. On
// Community the check reads the island's signed claims before projecting the peer's checked address.
func (self *bridgeCompiler) pairedPass() {
	if !self.local.Community && !self.local.StorageModeUnverified {
		return
	}
	var claims []Id
	for _, reach := range self.reach {
		if configRowPaired(reach.row) && self.ledger.Address(reach.sidecarId) != nil {
			claims = append(claims, reach.sidecarId)
		}
	}
	self.pairedSshAddress = self.pairedUnclaimedAddress()
	var addresses []*BridgeLedgerAddress
	if self.local.Community && len(self.local.PairedPeers) != 0 && !self.selfDenied {
		addresses = self.checkPairedReach()
	}
	if len(claims) != 0 || len(addresses) != 0 {
		self.ledger = self.ledger.withPairedAddresses(claims, addresses)
	}
}

// The address this device states to the devices it is paired with while it has claimed none, where its hook answers
// device SSH alone (BridgeRules.paired_ssh_address): 0 with an address of its own, with no paired device standing,
// outside the network's derived block, whose addresses are the only ones an answer states, and for a sink that does not
// say it reads the private Harness fields, as an app's VPN component, which serves no session: it would refuse the rules.
func (self *bridgeCompiler) pairedUnclaimedAddress() uint32 {
	derived, _ := bridgePrefixOf(CommunityBridgeBlock(self.state.NetworkId()))
	if !self.local.DedicatedHarness || !self.local.Community || self.selfDenied || len(self.blocks) == 0 || self.blocks[0] != derived ||
		!slices.ContainsFunc(self.reach, func(reach *bridgeCompileReach) bool { return configRowPaired(reach.row) }) {
		return 0
	}
	hostBits, _, err := bridgePairedUnclaimed(self.state.NetworkId(), self.self, self.ledger)
	if err != nil {
		return 0
	}
	return bridgeCompileInBlock(derived, hostBits)
}

// Whether this device must take a bit-5 peer's link information from island reach.
func (self *bridgeCompiler) pairedReachOnly(row *bridge.SidecarRow) bool {
	return (self.local.Community || self.local.StorageModeUnverified) && configRowPaired(row)
}

// Checks the standing paired peers' answers in pairing order, records each accepted subnet and reports refusals,
// drops and meetings. The returned addresses have cleared the derivation and meeting checks.
func (self *bridgeCompiler) checkPairedReach() []*BridgeLedgerAddress {
	answers, conflicted := bridgePairedAnswers(self.local.PairedPeers)
	for _, sidecarId := range conflicted {
		self.alarm(SidecarBridgeAlarmStateUnverified, 0, sidecarId, "a paired device's reach answers disagree: none is taken")
	}
	reached := slices.DeleteFunc(answers, func(peer *BridgePairedPeer) bool {
		return peer.SidecarId == self.self || self.reachOf(peer.SidecarId) == nil
	})
	candidates := bridgePairedCandidates(self.state, self.acl, reached, self.t)
	if len(candidates) == 0 {
		return nil
	}
	island := newBridgePairedIsland(self.state, self.blocks, self.ledger, self.settings.PairedRouteMaxCount, self.ruleInForce)
	if 0 < len(self.blocks) && !island.routable {
		self.alarm(SidecarBridgeAlarmBlockConflict, 0, Id{}, "the island's block is not the network's derived one: no paired device is routed")
	}
	held := []*BridgeLedgerAddress{}
	for _, route := range island.check(candidates) {
		self.pairedAlarms(route)
		if route.Refused != nil {
			continue
		}
		paired := &bridgeCompilePaired{}
		for _, prefix := range route.Routes {
			paired.routes = append(paired.routes, bridgePairedValue(prefix))
		}
		self.reachOf(route.SidecarId).paired = paired
		if route.Address.IsValid() {
			held = append(held, &BridgeLedgerAddress{SidecarId: route.SidecarId, HostBits: bridgePairedBits(route.Address) & 0xffff})
			paired.forwardDelegationId, paired.forwardKeySha256 = self.pairedForwardingKey(route.SidecarId, candidates)
		}
	}
	return held
}

// The forwarding key a routed paired device states, nil for none: one this island's own Delegations name, live or ended,
// by its id or its key, is never taken from a statement, and one that two paired devices state is neither's.
func (self *bridgeCompiler) pairedForwardingKey(sidecarId Id, candidates []bridgePairedCandidate) (delegationId []byte, keySha256 []byte) {
	for _, candidate := range candidates {
		if candidate.peer.SidecarId == sidecarId {
			delegationId, keySha256 = candidate.peer.ForwardDelegationId, candidate.peer.ForwardKeySha256
		}
	}
	if len(delegationId) != sha256.Size || len(keySha256) != bridge.SigningKeyHashSize {
		return nil, nil
	}
	for _, candidate := range candidates {
		if candidate.peer.SidecarId != sidecarId &&
			(bytes.Equal(candidate.peer.ForwardDelegationId, delegationId) || bytes.Equal(candidate.peer.ForwardKeySha256, keySha256)) {
			return nil, nil
		}
	}
	for _, row := range self.state.delegations {
		if bytes.Equal(row.GetDelegationId(), delegationId) || bytes.Equal(row.GetPubkeySha256(), keySha256) {
			return nil, nil
		}
	}
	return bytes.Clone(delegationId), bytes.Clone(keySha256)
}

// The alarms of one paired answer: its refusal, its meeting, and its dropped prefixes by reason, with their count.
func (self *bridgeCompiler) pairedAlarms(route *BridgePairedRoute) {
	if route.Refused != nil {
		self.alarm(SidecarBridgeAlarmStateUnverified, 0, route.SidecarId, "a paired device's reach answer states an address that is no derivation of its id: the answer is refused")
		return
	}
	if meeting := route.Meeting; meeting != nil {
		switch {
		case meeting.Paired:
			self.alarm(SidecarBridgeAlarmBlockConflict, 0, route.SidecarId, "two paired devices' derived addresses meet: the earlier pairing keeps it, and the greater sidecar_id moves to its next derivation")
		case meeting.Released:
			self.alarm(SidecarBridgeAlarmBlockConflict, 0, route.SidecarId, "a paired device's derived address meets one this island released: it is not routed until the tombstone runs out or the device moves")
		default:
			self.alarm(SidecarBridgeAlarmBlockConflict, 0, route.SidecarId, "a paired device's derived address meets a sidecar of this island: the island's own keeps it, and the greater sidecar_id moves to its next derivation")
		}
	}
	for _, drop := range bridgePairedDropAlarms {
		count := 0
		for _, dropped := range route.Dropped {
			if dropped.Reason == drop.drop {
				count += 1
			}
		}
		if 0 < count {
			self.alarm(drop.reason, 0, route.SidecarId, fmt.Sprintf(drop.detail, count))
		}
	}
}

// The paired devices' routes S may use (the file's comment): an entry of each prefix a device routes, linked to its own
// client, which the paired check held clear of this island's own entries and of every earlier pairing's. An entry
// whose device has no binding yet keeps its range with no link, and rejects, as any entry whose links all wait does.
func (self *bridgeCompiler) pairedEntries(find func(prefix bridgePrefix) *bridgeCompileEntry, add func(entry *bridgeCompileEntry)) {
	for _, reach := range self.reach {
		if reach.paired == nil || len(reach.paired.routes) == 0 {
			continue
		}
		var link *bridge.BridgeRuleLink
		linked := false
		for _, prefix := range reach.paired.routes {
			if !self.mayUseRoute(reach, []bridgePrefix{prefix}) || find(prefix) != nil || !self.linkEntryFits(prefix) {
				continue
			}
			if !linked {
				link, linked = self.link(reach.sidecarId), true
			}
			entry := &bridgeCompileEntry{prefix: prefix, kind: bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_LINK}
			if link != nil {
				entry.links = append(entry.links, link)
			}
			add(entry)
		}
	}
}
