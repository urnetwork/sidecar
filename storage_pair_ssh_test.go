//go:build !ios_extension && !sidecar_http

// The SSH key each device states to the one it is paired with (storage_pair_ssh.go; D-ACL-29; BOT-5): exchanged by the
// confirmation and by each reach form, kept only once the pairing is filed and across a restart, for no longer than
// its age, dropped by an unpairing on both sides, and never taken from a statement that does not check.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An island of the world whose device holds an SSH key registered: public, which a test may change, nil for none.
type testPairedSshIsland struct {
	*islandPairTestIsland
	public []byte
	// what this device states in place of its own signed key, nil for its own
	forge func(peerId Id, peerKeySha256 [bridge.SigningKeyHashSize]byte) []byte
	// what a write of a peer's statement answers, nil for one that is kept
	keepErr error
}

// A device of a person's own with an ssh key, which signs and takes keys as it pairs.
func newTestPairedSshIsland(world *islandPairTestWorld, label string) *testPairedSshIsland {
	island := &testPairedSshIsland{islandPairTestIsland: world.island(label), public: testPairedSshPublic(label)}
	island.onDeps = func(deps *islandPairingDeps) {
		deps.signSshKey = func(peerId Id, peerKeySha256 [bridge.SigningKeyHashSize]byte) ([]byte, error) {
			if island.forge != nil {
				return island.forge(peerId, peerKeySha256), nil
			}
			return island.state(peerId, peerKeySha256), nil
		}
		name := func(peerId Id) string { return sidecarPairedSshPrefix + peerId.String() }
		deps.keepSshKey = func(peerId Id, record []byte) error {
			island.stateLock.Lock()
			defer island.stateLock.Unlock()
			if island.keepErr != nil {
				return island.keepErr
			}
			island.records[name(peerId)] = bytes.Clone(record)
			return nil
		}
		deps.dropSshKey = func(peerId Id) error {
			island.stateLock.Lock()
			defer island.stateLock.Unlock()
			delete(island.records, name(peerId))
			return nil
		}
		deps.loadSshKey = func(peerId Id) ([]byte, error) {
			island.stateLock.Lock()
			defer island.stateLock.Unlock()
			if record, found := island.records[name(peerId)]; found {
				return bytes.Clone(record), nil
			}
			return nil, ErrSidecarStoreAbsent
		}
		deps.admitted = func() []PairedPeer {
			island.stateLock.Lock()
			defer island.stateLock.Unlock()
			peers := []PairedPeer{}
			for peerId, admission := range island.admissions {
				if admission.standing {
					peers = append(peers, PairedPeer{SidecarId: peerId, IdentityKeySha256: admission.identityKeySha256})
				}
			}
			return peers
		}
	}
	island.start()
	return island
}

// A synthetic SSH public key.
func testPairedSshPublic(label string) []byte {
	return testConfigDeviceKey("paired ssh " + label).Public().(ed25519.PublicKey)
}

// A Signed PairedSshKey of signerId's for peerId in networkId, under key.
func testPairedSshSigned(t testing.TB, key *bridge.SigningSeamKey, networkId Id, signerId Id, peerId Id, peerKeySha256 [bridge.SigningKeyHashSize]byte, public []byte, issuedMs int64) []byte {
	t.Helper()
	pairing, err := sidecarPairingDigest(networkId, bridge.SigningKeyHash(key.PublicKey()), peerKeySha256)
	if err != nil {
		t.Fatal(err)
	}
	const signedType = bridge.SignedType_SIGNED_PAIRED_SSH_KEY
	body, err := proto.Marshal(&bridge.PairedSshKey{
		NetworkId: networkId.Bytes(), PairingSha256: pairing[:], SidecarId: signerId.Bytes(), PeerSidecarId: peerId.Bytes(),
		SshPublicKey: public, IssuedMs: issuedMs,
	})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := proto.Marshal(&bridge.Signed{
		Body: body, SignerId: signerId.Bytes(), Type: uint32(signedType),
		Signature: key.Sign(pairedSshKeyPurpose, signedType, body), PublicKey: key.PublicKey(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// The island's own statement of its key for a peer.
func (self *testPairedSshIsland) state(peerId Id, peerKeySha256 [bridge.SigningKeyHashSize]byte) []byte {
	return testPairedSshSigned(self.world.t, self.key, self.world.networkId, self.sidecarId, peerId, peerKeySha256, self.public, self.world.clock.Now().UnixMilli())
}

// The key held of peer, nil for none.
func (self *testPairedSshIsland) held(peer *testPairedSshIsland) []byte {
	self.world.t.Helper()
	for _, key := range self.engine.pairedSshKeys() {
		if key.SidecarId == peer.sidecarId {
			if key.IdentityKeySha256 != bridge.SigningKeyHash(peer.key.PublicKey()) {
				self.world.t.Fatal("a key is held under another identity than its device's")
			}
			return key.PublicKey
		}
	}
	return nil
}

// The reach peer answered last, nil for none held.
func (self *testPairedSshIsland) reach(peer *testPairedSshIsland) *PairReach {
	self.engine.stateLock.Lock()
	defer self.engine.stateLock.Unlock()
	return self.engine.reaches[peer.sidecarId]
}

// Asks peer its reach, which carries both keys.
func (self *testPairedSshIsland) ask(peer *testPairedSshIsland) {
	self.world.t.Helper()
	if _, err := islandPairReach(context.Background(), self.engine, peer.sidecarId); err != nil {
		self.world.t.Fatal(err)
	}
}

// Both devices hold the other's key once both persons confirmed, and neither before; a restart keeps it, and the next
// reach exchange carries a key replaced or revoked since, in both directions.
func TestStoragePairExchangesEachDevicesSshKey(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b := newTestPairedSshIsland(world, "a"), newTestPairedSshIsland(world, "b")
	ctx := context.Background()
	a.open()
	b.open()
	if _, err := a.engine.start(ctx, b.sidecarId, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, err := b.engine.start(ctx, a.sidecarId, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, err := a.engine.confirm(ctx, b.sidecarId, true, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if a.held(b) != nil || b.held(a) != nil || a.unpairRecord(sidecarPairedSshPrefix, b.islandPairTestIsland) != nil || b.unpairRecord(sidecarPairedSshPrefix, a.islandPairTestIsland) != nil {
		t.Fatal("a key was kept on one confirmation")
	}
	if _, err := b.engine.confirm(ctx, a.sidecarId, true, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.held(b), b.public) || !bytes.Equal(b.held(a), a.public) {
		t.Fatalf("after both confirmed: %x and %x", a.held(b), b.held(a))
	}
	a.start()
	b.start()
	if !bytes.Equal(a.held(b), b.public) || !bytes.Equal(b.held(a), a.public) {
		t.Fatal("a restart lost a key")
	}

	a.public, b.public = testPairedSshPublic("a replaced"), testPairedSshPublic("b replaced")
	a.ask(b)
	if !bytes.Equal(a.held(b), b.public) || !bytes.Equal(b.held(a), a.public) {
		t.Fatal("a reach exchange did not carry the replaced keys")
	}
	b.public = nil
	a.ask(b)
	if a.held(b) != nil || !bytes.Equal(b.held(a), a.public) {
		t.Fatal("a key its device no longer holds is still taken")
	}
}

// A key not stated again is taken no longer than its age, a restart included, and the next statement is taken anew.
func TestStoragePairSshKeyEndsAtItsAge(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b := newTestPairedSshIsland(world, "a"), newTestPairedSshIsland(world, "b")
	islandPairTestPair(t, a.islandPairTestIsland, b.islandPairTestIsland)
	maxAge := DefaultSidecarStorageSettings().Pairing.PairedSshKeyMaxAge
	world.clock.advance(maxAge - time.Second)
	if a.held(b) == nil {
		t.Fatal("a key ended before its age")
	}
	world.clock.advance(time.Second)
	if a.held(b) != nil {
		t.Fatal("a key outlived its age")
	}
	a.start()
	if a.held(b) != nil {
		t.Fatal("a restart renewed an old key")
	}
	a.ask(b)
	if !bytes.Equal(a.held(b), b.public) {
		t.Fatal("a key stated again was not taken")
	}
}

// Of two statements of one device the later issued stands, whichever came last: one that another exchange overtook
// brings no key back, and one from a clock far ahead is passed over, so it stands over none.
func TestStoragePairSshKeyIssuedLastStands(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b := newTestPairedSshIsland(world, "a"), newTestPairedSshIsland(world, "b")
	islandPairTestPair(t, a.islandPairTestIsland, b.islandPairTestIsland)
	first := b.state(a.sidecarId, bridge.SigningKeyHash(a.key.PublicKey()))
	stated := func(signed []byte) {
		t.Helper()
		b.forge = func(Id, [bridge.SigningKeyHashSize]byte) []byte { return signed }
		a.ask(b)
		b.forge = nil
	}
	world.clock.advance(time.Second)
	b.public = nil
	a.ask(b)
	stated(first)
	if a.held(b) != nil {
		t.Fatal("a statement from before the revocation brought the key back")
	}

	ahead := func(d time.Duration, label string) []byte {
		return testPairedSshSigned(t, b.key, world.networkId, b.sidecarId, a.sidecarId, bridge.SigningKeyHash(a.key.PublicKey()),
			testPairedSshPublic(label), world.clock.Now().Add(d).UnixMilli())
	}
	skew := DefaultSidecarStorageSettings().Pairing.PairedIssuedSkew
	stated(ahead(skew+time.Millisecond, "far ahead"))
	if a.held(b) != nil {
		t.Fatal("a statement from a clock far ahead was taken")
	}
	stated(ahead(skew, "ahead"))
	if !bytes.Equal(a.held(b), testPairedSshPublic("ahead")) {
		t.Fatal("a statement within the skew was not taken")
	}
	world.clock.advance(skew)
	b.public = testPairedSshPublic("b, replaced")
	a.ask(b)
	if !bytes.Equal(a.held(b), b.public) {
		t.Fatal("the later statement was not taken")
	}
}

// A statement that cannot be written stands all the same: a key the peer revoked names it no more, not after a restart
// either, and what it states is written at the next exchange that can.
func TestStoragePairSshKeyRevokedWhileTheStoreFails(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b := newTestPairedSshIsland(world, "a"), newTestPairedSshIsland(world, "b")
	islandPairTestPair(t, a.islandPairTestIsland, b.islandPairTestIsland)
	if a.held(b) == nil || a.unpairRecord(sidecarPairedSshPrefix, b.islandPairTestIsland) == nil {
		t.Fatal("the pairing gave no key")
	}
	fail := func(err error) {
		a.stateLock.Lock()
		defer a.stateLock.Unlock()
		a.keepErr = err
	}
	fail(ErrSidecarStoreFailed)
	b.public = nil
	a.ask(b)
	if a.held(b) != nil {
		t.Fatal("a key its device revoked still names it")
	}
	a.start()
	if a.held(b) != nil {
		t.Fatal("a restart brought the revoked key back")
	}
	b.public = testPairedSshPublic("b, replaced")
	a.ask(b)
	if !bytes.Equal(a.held(b), b.public) {
		t.Fatal("a key that could not be written was not taken")
	}
	fail(nil)
	a.ask(b)
	if a.unpairRecord(sidecarPairedSshPrefix, b.islandPairTestIsland) == nil {
		t.Fatal("the next exchange did not write the key")
	}
}

// An unpairing on either side drops the other's key at once on both, its record with it.
func TestStoragePairUnpairDropsTheSshKeys(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b := newTestPairedSshIsland(world, "a"), newTestPairedSshIsland(world, "b")
	islandPairTestPair(t, a.islandPairTestIsland, b.islandPairTestIsland)
	a.ask(b)
	if a.reach(b) == nil {
		t.Fatal("the answered reach is not held")
	}
	if err := a.engine.unpair(context.Background(), b.sidecarId, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if a.held(b) != nil || a.unpairRecord(sidecarPairedSshPrefix, b.islandPairTestIsland) != nil {
		t.Fatal("the unpairing device still holds the other's key")
	}
	if a.reach(b) != nil {
		t.Fatal("the unpairing device still holds the other's last reach")
	}
	if a.engine.keepReach(b.sidecarId, &PairReach{Address: "192.0.2.1"}) || a.reach(b) != nil {
		t.Fatal("an answer that came after the unpairing was kept")
	}
	b.await("the unpaired device's own drop", func() bool {
		return b.engine.peerRefused(a.sidecarId) && b.unpairRecord(sidecarPairedSshPrefix, a.islandPairTestIsland) == nil
	})
	if b.held(a) != nil {
		t.Fatal("the unpaired device still holds the other's key")
	}
}

// A statement that does not check pairs the devices all the same and gives no key, and a later one leaves the key held.
func TestStoragePairTakesNoSshKeyItCannotCheck(t *testing.T) {
	forgeries := map[string]func(world *islandPairTestWorld, island *testPairedSshIsland, peerId Id, peerKeySha256 [bridge.SigningKeyHashSize]byte) []byte{
		"no statement": func(world *islandPairTestWorld, island *testPairedSshIsland, peerId Id, peerKeySha256 [bridge.SigningKeyHashSize]byte) []byte {
			return island.public
		},
		"another key's signature": func(world *islandPairTestWorld, island *testPairedSshIsland, peerId Id, peerKeySha256 [bridge.SigningKeyHashSize]byte) []byte {
			return testPairedSshSigned(world.t, bridge.TestSigningKey("pair-test-stranger"), world.networkId, island.sidecarId, peerId, peerKeySha256, island.public, 1000)
		},
		"made for another device": func(world *islandPairTestWorld, island *testPairedSshIsland, peerId Id, peerKeySha256 [bridge.SigningKeyHashSize]byte) []byte {
			stranger := bridge.SigningKeyHash(bridge.TestSigningKey("pair-test-stranger").PublicKey())
			return testPairedSshSigned(world.t, island.key, world.networkId, island.sidecarId, peerId, stranger, island.public, 1000)
		},
		"of another network": func(world *islandPairTestWorld, island *testPairedSshIsland, peerId Id, peerKeySha256 [bridge.SigningKeyHashSize]byte) []byte {
			return testPairedSshSigned(world.t, island.key, NewId(), island.sidecarId, peerId, peerKeySha256, island.public, 1000)
		},
	}
	for what, forge := range forgeries {
		world := newIslandPairTestWorld(t)
		a, b := newTestPairedSshIsland(world, "a"), newTestPairedSshIsland(world, "b")
		b.forge = func(peerId Id, peerKeySha256 [bridge.SigningKeyHashSize]byte) []byte {
			return forge(world, b, peerId, peerKeySha256)
		}
		islandPairTestPair(t, a.islandPairTestIsland, b.islandPairTestIsland)
		if a.held(b) != nil || !bytes.Equal(b.held(a), a.public) {
			t.Errorf("%s: a holds %x", what, a.held(b))
		}
		forged := b.forge
		b.forge = nil
		a.ask(b)
		b.forge = forged
		a.ask(b)
		if !bytes.Equal(a.held(b), b.public) {
			t.Errorf("%s took the place of the key held", what)
		}
	}
}
