// A BridgeAddress that names the address it replaces, at every reader (§17.4's Role ranges; owner decisions 909, 911):
// what moves and what is void, who may sign it, the tombstone it leaves, the base that turns moves on, and that readers
// who read one log in every way hold one ledger. Synthetic values only.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A BridgeAddress of device at ipv4 in place of replaces, sealed to generation 1.
func (self *testConfigNet) bridgeMove(device testConfigDevice, ipv4 uint32, replaces uint32) *bridge.BridgeAddress {
	header := self.header()
	return &bridge.BridgeAddress{
		Header: header, SidecarId: device.sidecarId.Bytes(),
		SealedBody: self.bridgeSeal(bridge.SignedType_SIGNED_BRIDGE_ADDRESS, header, &bridge.BridgeAddressBody{Ipv4: ipv4, Replaces: replaces}, 1),
	}
}

// Posts a move by signer and answers its position.
func (self *testConfigNet) move(signer testConfigDevice, device testConfigDevice, ipv4 uint32, replaces uint32) uint64 {
	self.t.Helper()
	return self.mustPost(signer, bridge.SignedType_SIGNED_BRIDGE_ADDRESS, self.bridgeMove(device, ipv4, replaces)).Pin.GetVersion()
}

// The settings of the base after the tip's, which turn features on.
func (self *testConfigNet) nextBaseFeatures(features AuthFeature) {
	next := self.log.State().Base().GetConfigVersion() + 1
	self.source.settings[[sha256.Size]byte(testConfigHeadSha256(next))] = &protocol.ServiceSettings{AuthFeatures: uint32(features)}
}

// A base at the tip that folds through foldedThrough and turns moves on, or keeps them on.
func (self *testBridgeLedgerNet) movesOn(foldedThrough uint64) {
	self.t.Helper()
	self.nextBaseFeatures(AuthFeatureAddressMoves)
	self.foldLedger(foldedThrough, nil)
	if !self.log.State().AuthFeatureOn(AuthFeatureAddressMoves) {
		self.t.Fatal("moves are not on")
	}
}

// Every reader of the net's log holds one ledger: the one present throughout, a new device's and one that applied each
// entry from the start.
func (self *testBridgeLedgerNet) readersHoldOneLedger() []byte {
	self.t.Helper()
	want := testBridgeLedgerBytes(self.t, self.ledgerOf(self.log))
	for name, reader := range map[string]*ConfigLog{"a present": self.presentReader(), "a new": self.restoredReader()} {
		if got := testBridgeLedgerBytes(self.t, self.ledgerOf(reader)); !bytes.Equal(got, want) {
			self.t.Fatalf("%s reader at %d holds another ledger", name, self.n)
		}
	}
	return want
}

// The host bits sidecarId holds, 0 for none, and those of its tombstones.
func testBridgeHeld(ledger *BridgeLedger, sidecarId Id) (uint32, []uint32) {
	left := []uint32{}
	for _, tombstone := range ledger.Tombstones() {
		if tombstone.SidecarId == sidecarId {
			left = append(left, tombstone.HostBits)
		}
	}
	if held := ledger.Address(sidecarId); held != nil {
		return held.HostBits, left
	}
	return 0, left
}

// Before the base that turns moves on, a move is void and changes nothing, whoever signs it, as it is for a build that
// cannot name the field; past it the same statement moves the host, signed by the host or an admin and by nobody else;
// and what names no address the host holds, an address a claim could not take, or a first claim that names one, is void.
func TestABridgeAddressMovesFromTheOneItsHostHolds(t *testing.T) {
	net := newTestBridgeLedgerNet(t)
	member, laptop, desktop := testBridgeCast(net.testConfigNet)
	_, other := net.consentedMember("other")
	phone := net.device("m phone", member)
	net.admitDevice(laptop, phone, 0)
	address := bridge.SignedType_SIGNED_BRIDGE_ADDRESS
	at := func(last byte) uint32 { return testBridgeIpv4(100, 80, 3, last) }
	net.mustPost(laptop, address, net.bridgeAddress(laptop, at(7)))
	net.mustPost(other, address, net.bridgeAddress(other, at(8)))
	before := testBridgeLedgerBytes(t, net.ledgerOf(net.log))
	early := net.move(laptop, laptop, at(9), at(7))
	entry := testBridgeDisposition(t, net.ledgerOf(net.log), early, BridgeDispositionVoid)
	if errors.Is(entry.Reason, ErrConfigSealInvalid) || !bytes.Equal(testBridgeLedgerBytes(t, net.ledgerOf(net.log)), before) {
		t.Fatalf("a move before the feature: %v", entry.Reason)
	}
	net.movesOn(net.n)
	if held, left := testBridgeHeld(net.ledgerOf(net.log), laptop.sidecarId); held != 0x307 || len(left) != 0 {
		t.Fatalf("a move frozen void before the feature moved the host to %#x, leaving %#x", held, left)
	}

	// a member's device moves none of another member's, and a member's own other device neither
	for _, signer := range []testConfigDevice{other, desktop} {
		net.mustRefuse(signer, address, net.bridgeMove(laptop, at(9), at(7)), ErrConfigAuthority)
	}
	for _, void := range []struct {
		name     string
		device   testConfigDevice
		ipv4     uint32
		replaces uint32
	}{
		{name: "from an address it never held", device: laptop, ipv4: at(9), replaces: at(11)},
		{name: "from another host's", device: laptop, ipv4: at(9), replaces: at(8)},
		{name: "to the one it holds", device: laptop, ipv4: at(7), replaces: at(7)},
		{name: "to another host's", device: laptop, ipv4: at(8), replaces: at(7)},
		{name: "to the block's services", device: laptop, ipv4: testBridgeIpv4(100, 80, 0, 9), replaces: at(7)},
		{name: "to no host's address", device: laptop, ipv4: at(255), replaces: at(7)},
		{name: "to the upper /17 while the lower has room", device: laptop, ipv4: testBridgeIpv4(100, 80, 200, 9), replaces: at(7)},
		{name: "of a host with no address", device: phone, ipv4: at(9), replaces: at(7)},
		{name: "as a second first claim", device: laptop, ipv4: at(9)},
	} {
		n := net.move(net.owner, void.device, void.ipv4, void.replaces)
		ledger := net.ledgerOf(net.log)
		testBridgeDisposition(t, ledger, n, BridgeDispositionVoid)
		if held, left := testBridgeHeld(ledger, laptop.sidecarId); held != 0x307 || len(left) != 0 {
			t.Fatalf("a move %s left the host at %#x and %#x", void.name, held, left)
		}
	}

	// the host moves itself, by the address's host bits, whatever block they were written in
	moved := net.move(laptop, laptop, at(9), testBridgeIpv4(100, 99, 3, 7))
	movedMs := net.timeMs
	ledger := net.ledgerOf(net.log)
	testBridgeDisposition(t, ledger, moved, BridgeDispositionActive)
	held := ledger.Address(laptop.sidecarId)
	tombstones := ledger.Tombstones()
	if held == nil || held.HostBits != 0x309 || held.ClaimedAt != moved || len(tombstones) != 1 || tombstones[0].HostBits != 0x307 ||
		tombstones[0].SidecarId != laptop.sidecarId || tombstones[0].ReleasedAt != moved || tombstones[0].ReleasedMs != movedMs || !tombstones[0].ReleasedMsKnown {
		t.Fatalf("after the move: %+v, tombstones %+v", held, tombstones)
	}
	// the same move once more, then two admins' moves at once: each names what the one before it took
	again := net.move(laptop, laptop, at(9), at(7))
	first, second := net.move(net.owner, laptop, at(20), at(9)), net.move(net.owner, laptop, at(21), at(9))
	ledger = net.ledgerOf(net.log)
	testBridgeDisposition(t, ledger, again, BridgeDispositionVoid)
	testBridgeDisposition(t, ledger, first, BridgeDispositionActive)
	testBridgeDisposition(t, ledger, second, BridgeDispositionVoid)
	if held, left := testBridgeHeld(ledger, laptop.sidecarId); held != 20|0x300 || !slices.Equal(left, []uint32{0x307, 0x309}) || ledger.HostBitsTaken(21|0x300) {
		t.Fatalf("after two moves of one address the host holds %#x and left %#x", held, left)
	}
	net.readersHoldOneLedger()
	net.movesOn(net.n)
	net.readersHoldOneLedger()
	if held := net.ledgerOf(net.log).Address(laptop.sidecarId); held == nil || held.Statement != nil || held.HostBits != 20|0x300 {
		t.Fatalf("the fold holds %+v", held)
	}
}

// A moved address is held 30 days, as a released one is: nobody else takes it before, and its own host may, on moving
// back, so a device that goes to and fro between two ranges holds two addresses however often it goes. Its sidecar's
// revocation releases the one it holds then and leaves the other's time as it was.
func TestAMovedBridgeAddressIsHeldForItsHostAlone(t *testing.T) {
	net := newTestBridgeLedgerNet(t)
	member, laptop, _ := testBridgeCast(net.testConfigNet)
	_, other := net.consentedMember("other")
	phone := net.device("m phone", member)
	net.admitDevice(laptop, phone, 0)
	address := bridge.SignedType_SIGNED_BRIDGE_ADDRESS
	old, new := testBridgeIpv4(100, 80, 32, 7), testBridgeIpv4(100, 80, 33, 7)
	net.mustPost(laptop, address, net.bridgeAddress(laptop, old))
	net.movesOn(net.n)
	net.move(laptop, laptop, new, old)
	taken := net.mustPost(other, address, net.bridgeAddress(other, old)).Pin.GetVersion()
	testBridgeDisposition(t, net.ledgerOf(net.log), taken, BridgeDispositionVoid)
	from, to := new, old
	for i := range 40 {
		n := net.move(laptop, laptop, to, from)
		testBridgeDisposition(t, net.ledgerOf(net.log), n, BridgeDispositionActive)
		from, to = to, from
		if i%9 == 8 {
			net.movesOn(net.n - 3)
		}
	}
	ledger := net.ledgerOf(net.log)
	held, left := testBridgeHeld(ledger, laptop.sidecarId)
	if held != from&0xffff || !slices.Equal(left, []uint32{to & 0xffff}) || ledger.LowerTakenCount() != 2 {
		t.Fatalf("after 40 moves the host holds %#x and left %#x, %d taken", held, left, ledger.LowerTakenCount())
	}
	leftMs := net.timeMs

	// a device cannot fill a range by moving through it: past the most addresses one may leave it only moves back
	for i := range uint32(2) {
		roamer := net.device(fmt.Sprintf("roamer %d", i), member)
		net.admitDevice(laptop, roamer, 0)
		at := func(place uint32) uint32 { return testBridgeIpv4(100, 80, 40+byte(i), 1) + place }
		net.mustPost(roamer, address, net.bridgeAddress(roamer, at(0)))
		most := uint32(net.settings.AddressMoveHoldMaxCount)
		for place := range most {
			n := net.move(roamer, roamer, at(place+1), at(place))
			testBridgeDisposition(t, net.ledgerOf(net.log), n, BridgeDispositionActive)
			if i == 1 && place == 3 {
				net.movesOn(net.n)
			}
		}
		if ledger := net.ledgerOf(net.log); !ledger.MovesHeld(roamer.sidecarId) || ledger.MovesHeld(laptop.sidecarId) {
			t.Fatal("the ledger does not say which device moved as often as one may")
		}
		past, back := net.move(roamer, roamer, at(most+1), at(most)), net.move(roamer, roamer, at(2), at(most))
		ledger := net.ledgerOf(net.log)
		testBridgeDisposition(t, ledger, past, BridgeDispositionVoid)
		testBridgeDisposition(t, ledger, back, BridgeDispositionActive)
	}

	net.timeMs += 10 * testBridgeDayMs
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(laptop, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	revokedMs := net.timeMs
	times := map[uint32]int64{}
	for _, tombstone := range net.ledgerOf(net.log).Tombstones() {
		if tombstone.SidecarId == laptop.sidecarId {
			times[tombstone.HostBits] = tombstone.ReleasedMs
		}
	}
	if !maps.Equal(times, map[uint32]int64{held: revokedMs, left[0]: leftMs}) {
		t.Fatalf("a revoked device's addresses were released at %v, moved at %d and revoked at %d", times, leftMs, revokedMs)
	}
	net.readersHoldOneLedger()
	// 30 days after the move, but not after the revocation, the first is anybody's
	net.timeMs = leftMs + testBridgeTombstoneMs - 1000
	free := net.mustPost(other, address, net.bridgeAddress(other, to)).Pin.GetVersion()
	early := net.mustPost(phone, address, net.bridgeAddress(phone, from)).Pin.GetVersion()
	ledger = net.ledgerOf(net.log)
	testBridgeDisposition(t, ledger, free, BridgeDispositionActive)
	testBridgeDisposition(t, ledger, early, BridgeDispositionVoid)
	net.movesOn(net.n)
	net.readersHoldOneLedger()
}

// A build from before moves cannot read one: it holds at the base that turns them on, below every move, with an update
// asked and no fork, so it never judges a head the moved addresses are folded into. Every reader of this build, one that
// was off meanwhile included, holds the ledger the log gives.
func TestABuildFromBeforeMovesHoldsBelowThem(t *testing.T) {
	net := newTestBridgeLedgerNet(t)
	_, laptop, _ := testBridgeCast(net.testConfigNet)
	from, to := testBridgeIpv4(100, 80, 3, 7), testBridgeIpv4(100, 80, 3, 9)
	net.mustPost(laptop, bridge.SignedType_SIGNED_BRIDGE_ADDRESS, net.bridgeAddress(laptop, from))
	older, err := NewConfigLog(net.readerSettings(), net.signedGenesis)
	if err != nil {
		t.Fatal(err)
	}
	older.authFeatures = AuthFeaturesImplemented() &^ AuthFeatureAddressMoves
	net.movesOn(net.n)
	on := net.n
	net.move(laptop, laptop, to, from)
	net.movesOn(net.n)
	var stopped error
	for _, entryBytes := range net.entries {
		if _, stopped = older.Apply(entryBytes, net.ledgerSource()); stopped != nil {
			break
		}
	}
	if fork := older.Fork(); !errors.Is(stopped, ErrConfigUpgradeRequired) || errors.Is(stopped, ErrConfigFork) || fork == nil ||
		fork.UpgradeRequired != AuthFeatureAddressMoves || fork.N != on || older.State().n != on-1 {
		t.Fatalf("the older reader stands at %d of %d with %v", older.State().n, net.n, stopped)
	}
	net.readersHoldOneLedger()
}

// The rule as one page says it, for the property below: who holds what, who left what when.
type testBridgeMoveModel struct {
	held map[Id]uint32
	left map[uint32]testBridgeMoveLeft
}

// An address given up: whose it was, and when.
type testBridgeMoveLeft struct {
	sidecarId Id
	timeMs    int64
}

// Whether anybody may take hostBits at timeMs: no device holds them and none left them within 30 days.
func (self *testBridgeMoveModel) free(hostBits uint32, timeMs int64) bool {
	for _, held := range self.held {
		if held == hostBits {
			return false
		}
	}
	left, tombstone := self.left[hostBits]
	return !tombstone || left.timeMs+testBridgeTombstoneMs <= timeMs
}

// Whether sidecarId, which holds other bits, may move to hostBits at timeMs: back to ones it left within 30 days, or to
// free ones while it left fewer than two.
func (self *testBridgeMoveModel) mayMove(sidecarId Id, hostBits uint32, timeMs int64) bool {
	leftCount := 0
	for leftBits, left := range self.left {
		if left.sidecarId == sidecarId && timeMs < left.timeMs+testBridgeTombstoneMs {
			if leftBits == hostBits {
				return true
			}
			leftCount += 1
		}
	}
	return leftCount < 2 && self.free(hostBits, timeMs)
}

// Readers agree: over random logs of claims, moves true and stale, by the hosts and an admin, revocations, days passing
// and bases that fold through any earlier entry, each base's ledger is the one every reader present folds, or it would
// fork there; a new device and one that replays everything hold the same rows; and what they hold is the rule's.
// Moves filed before the base that turns them on are in half of the logs, where readers must agree all the same.
func TestReadersAgreeOnBridgeMovesInEveryOrder(t *testing.T) {
	address := bridge.SignedType_SIGNED_BRIDGE_ADDRESS
	for seed := range uint64(24) {
		random := rand.New(rand.NewPCG(seed, 17))
		net := newTestBridgeLedgerNet(t)
		// few enough that the logs reach it
		net.settings.AddressMoveHoldMaxCount = 2
		devices, gone := []testConfigDevice{}, map[Id]bool{}
		for i := range 5 {
			_, device := net.consentedMember(fmt.Sprintf("member %d", i))
			devices = append(devices, device)
		}
		on := seed%2 == 0
		if on {
			net.movesOn(net.n)
		}
		model := &testBridgeMoveModel{held: map[Id]uint32{}, left: map[uint32]testBridgeMoveLeft{}}
		moved := 0
		for range 70 {
			device := devices[random.IntN(len(devices))]
			if gone[device.sidecarId] {
				continue
			}
			// few addresses, so claims and moves meet
			hostBits := 0x2001 + uint32(random.IntN(7))
			ipv4, held := testBridgeIpv4(100, 80, 0, 0)|hostBits, model.held[device.sidecarId]
			switch action := random.IntN(20); {
			case action < 5:
				net.mustPost(device, address, net.bridgeAddress(device, ipv4))
				if held == 0 && model.free(hostBits, net.timeMs) {
					model.held[device.sidecarId] = hostBits
					delete(model.left, hostBits)
				}
			case action < 14:
				signer, replaces := device, held
				if random.IntN(3) == 0 {
					signer = net.owner
				}
				if random.IntN(4) == 0 || held == 0 {
					// a stale move, or one from nowhere
					replaces = 0x2001 + uint32(random.IntN(7))
				}
				net.move(signer, device, ipv4, testBridgeIpv4(100, 80, 0, 0)|replaces)
				if on && held != 0 && replaces == held && hostBits != held && model.mayMove(device.sidecarId, hostBits, net.timeMs) {
					delete(model.left, hostBits)
					model.held[device.sidecarId], model.left[held] = hostBits, testBridgeMoveLeft{sidecarId: device.sidecarId, timeMs: net.timeMs}
					moved += 1
				}
			case action < 16:
				net.timeMs += int64(random.IntN(12)) * testBridgeDayMs
			case action < 17 && len(gone) < 2:
				net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(device, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
				gone[device.sidecarId] = true
				if held != 0 {
					delete(model.held, device.sidecarId)
					model.left[held] = testBridgeMoveLeft{sidecarId: device.sidecarId, timeMs: net.timeMs}
				}
			default:
				// a base folds at least through the one before it
				base := net.log.State().Base().GetVersion()
				through := base + random.Uint64N(net.n-base+1)
				if on = on || random.IntN(2) == 0; on {
					net.movesOn(through)
				} else {
					net.foldLedger(through, nil)
				}
			}
			if random.IntN(6) == 0 {
				net.readersHoldOneLedger()
			}
		}
		net.readersHoldOneLedger()
		if seed%2 != 0 {
			continue
		}
		ledger, heldNow, leftNow := net.ledgerOf(net.log), map[Id]uint32{}, map[uint32]testBridgeMoveLeft{}
		for _, held := range ledger.Addresses() {
			heldNow[held.SidecarId] = held.HostBits
		}
		for _, tombstone := range ledger.Tombstones() {
			leftNow[tombstone.HostBits] = testBridgeMoveLeft{sidecarId: tombstone.SidecarId, timeMs: tombstone.ReleasedMs}
		}
		maps.DeleteFunc(model.left, func(hostBits uint32, left testBridgeMoveLeft) bool {
			return left.timeMs+testBridgeTombstoneMs <= ledger.TimeMs()
		})
		if !maps.Equal(heldNow, model.held) || !maps.Equal(leftNow, model.left) {
			t.Fatalf("log %d: the ledger holds %v and %v, the rule %v and %v", seed, heldNow, leftNow, model.held, model.left)
		}
		if moved == 0 {
			t.Fatalf("log %d moved nobody", seed)
		}
	}
}
