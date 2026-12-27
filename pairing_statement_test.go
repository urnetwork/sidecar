//go:build !ios_extension && !sidecar_http

// What a paired device signs of itself for the other (pairing_statement.go; §7.9's pair row; HOME-2, BOT-5): a reach
// and an SSH key check under the hash the verifier's own row holds, for the one pairing, network and peer they were
// made for, and nowhere else.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Two devices of one network, and a third.
type testPairedStatementWorld struct {
	networkId Id
	laptop    testConfigDevice
	phone     testConfigDevice
	other     testConfigDevice
}

// One network's three devices, each with a key of its own.
func newTestPairedStatementWorld() *testPairedStatementWorld {
	device := func(label string) testConfigDevice {
		return testConfigDevice{sidecarId: testConfigId("paired statement " + label), key: testConfigDeviceKey("paired statement " + label)}
	}
	return &testPairedStatementWorld{
		networkId: testConfigId("paired statement network"), laptop: device("laptop"), phone: device("phone"), other: device("other"),
	}
}

// What the phone's rows name of a statement of signer's.
func (self *testPairedStatementWorld) parties(signer testConfigDevice) *pairedStatementParties {
	return testPairedParties(self.networkId, signer, self.phone)
}

// The parties of a statement signer makes for peer.
func testPairedParties(networkId Id, signer testConfigDevice, peer testConfigDevice) *pairedStatementParties {
	return &pairedStatementParties{
		networkId: networkId,
		signerId:  signer.sidecarId, signerKeySha256: bridge.SigningKeyHash(signer.publicKey()),
		peerId: peer.sidecarId, peerKeySha256: bridge.SigningKeyHash(peer.publicKey()),
	}
}

// signer's reach for peer, over network networkId, issued at issuedMs.
func testPairedReach(t testing.TB, networkId Id, signer testConfigDevice, peer testConfigDevice, issuedMs int64, answer *BridgePairedPeer) *bridge.PairedReach {
	t.Helper()
	pairing, err := sidecarPairingDigest(networkId, bridge.SigningKeyHash(signer.publicKey()), bridge.SigningKeyHash(peer.publicKey()))
	if err != nil {
		t.Fatal(err)
	}
	return &bridge.PairedReach{
		NetworkId: networkId.Bytes(), PairingSha256: pairing[:], SidecarId: signer.sidecarId.Bytes(), PeerSidecarId: peer.sidecarId.Bytes(),
		Address: answer.Address, Derivation: uint32(answer.Derivation), Routes: answer.Routes, IssuedMs: issuedMs,
		ForwardDelegationId: answer.ForwardDelegationId, ForwardKeySha256: answer.ForwardKeySha256,
	}
}

// statement as signer's Signed of signedType, which carries its key.
func testPairedSigned(t testing.TB, signer testConfigDevice, signedType bridge.SignedType, statement proto.Message) []byte {
	t.Helper()
	body, err := proto.Marshal(statement)
	if err != nil {
		t.Fatal(err)
	}
	purpose, ok := sidecarIdentitySignedPurpose(signedType)
	if !ok || !SignedCarriesSignerKey(signedType) {
		t.Fatalf("type %#x is signed under %q", int32(signedType), purpose)
	}
	signed, err := proto.Marshal(&bridge.Signed{
		Body: body, SignerId: signer.sidecarId.Bytes(), Type: uint32(signedType),
		Signature: signer.signingKey().Sign(purpose, signedType, body), PublicKey: signer.publicKey(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// The digest a statement names is the one the pairing number's digits are of, in either order of the two keys.
func TestPairedStatementNamesTheComparedNumbersDigest(t *testing.T) {
	world := newTestPairedStatementWorld()
	laptop, phone := bridge.SigningKeyHash(world.laptop.publicKey()), bridge.SigningKeyHash(world.phone.publicKey())
	digest, err := sidecarPairingDigest(world.networkId, laptop, phone)
	if err != nil {
		t.Fatal(err)
	}
	swapped, err := sidecarPairingDigest(world.networkId, phone, laptop)
	number, numberErr := PairingNumber(world.networkId, phone, laptop)
	if err != nil || numberErr != nil || swapped != digest || sidecarNumberDigits(digest[:]) != number {
		t.Fatalf("the digest %x, swapped %x, the number %q", digest, swapped, number)
	}
	if _, err := sidecarPairingDigest(world.networkId, laptop, laptop); !errors.Is(err, ErrSidecarPairingNumber) {
		t.Fatalf("one device paired with itself: %v", err)
	}
}

// A reach checks for the pair it was made for. Another signer, a key whose hash is not the row's, another peer, network
// or pairing, half a signature, another statement's type and a body past its bounds are each refused.
func TestPairedReachChecksOnlyForItsPairing(t *testing.T) {
	world := newTestPairedStatementWorld()
	answer := &BridgePairedPeer{Address: "10.64.0.9", Derivation: 2, Routes: []string{"192.0.2.0/24"}}
	reach := func() *bridge.PairedReach {
		return testPairedReach(t, world.networkId, world.laptop, world.phone, 1000, answer)
	}
	const signedType = bridge.SignedType_SIGNED_PAIRED_REACH
	signed := testPairedSigned(t, world.laptop, signedType, reach())
	checked, err := world.parties(world.laptop).reach(signed)
	if err != nil || checked.GetAddress() != "10.64.0.9" || checked.GetDerivation() != 2 || len(checked.GetRoutes()) != 1 {
		t.Fatalf("a good reach: %v, %v", checked, err)
	}

	changed := func(change func(reach *bridge.PairedReach)) []byte {
		statement := reach()
		change(statement)
		return testPairedSigned(t, world.laptop, signedType, statement)
	}
	resigned := func(change func(signed *bridge.Signed)) []byte {
		envelope := &bridge.Signed{}
		if err := proto.Unmarshal(signed, envelope); err != nil {
			t.Fatal(err)
		}
		change(envelope)
		data, err := proto.Marshal(envelope)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	otherPairing, err := sidecarPairingDigest(world.networkId, bridge.SigningKeyHash(world.laptop.publicKey()), bridge.SigningKeyHash(world.other.publicKey()))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{
		"nothing":                       nil,
		"no Signed":                     []byte("an answer in the clear"),
		"another device's, in its name": testPairedSigned(t, world.other, signedType, reach()),
		"another key carried":           resigned(func(envelope *bridge.Signed) { envelope.PublicKey = world.other.publicKey() }),
		"no key carried":                resigned(func(envelope *bridge.Signed) { envelope.PublicKey = nil }),
		"half a signature":              resigned(func(envelope *bridge.Signed) { envelope.Signature = envelope.Signature[:64] }),
		"the other half broken":         resigned(func(envelope *bridge.Signed) { envelope.Signature[len(envelope.Signature)-1] ^= 1 }),
		"a changed body":                resigned(func(envelope *bridge.Signed) { envelope.Body = append(envelope.Body, 0x4a, 0x01, 0x30) }),
		"another network":               changed(func(reach *bridge.PairedReach) { reach.NetworkId = world.other.sidecarId.Bytes() }),
		"another pairing":               changed(func(reach *bridge.PairedReach) { reach.PairingSha256 = otherPairing[:] }),
		"made for another peer":         changed(func(reach *bridge.PairedReach) { reach.PeerSidecarId = world.other.sidecarId.Bytes() }),
		"of another device":             changed(func(reach *bridge.PairedReach) { reach.SidecarId = world.other.sidecarId.Bytes() }),
		"no time":                       changed(func(reach *bridge.PairedReach) { reach.IssuedMs = 0 }),
		"no address":                    changed(func(reach *bridge.PairedReach) { reach.Address = "" }),
		"no IPv4 address":               changed(func(reach *bridge.PairedReach) { reach.Address = "2001:db8::9" }),
		"no derivation of the block":    changed(func(reach *bridge.PairedReach) { reach.Derivation = CommunityBridgeDerivationCount }),
		"a route that names nothing":    changed(func(reach *bridge.PairedReach) { reach.Routes = []string{"192.0.2.0/24", ""} }),
		"a forwarding key of no id":     changed(func(reach *bridge.PairedReach) { reach.ForwardKeySha256 = make([]byte, 32) }),
		"a forwarding id of no key":     changed(func(reach *bridge.PairedReach) { reach.ForwardDelegationId = make([]byte, 32) }),
		"half a forwarding key's hash": changed(func(reach *bridge.PairedReach) {
			reach.ForwardDelegationId, reach.ForwardKeySha256 = make([]byte, 32), make([]byte, 16)
		}),
		"an SSH key's statement": testPairedSigned(t, world.laptop, bridge.SignedType_SIGNED_PAIRED_SSH_KEY, reach()),
	}
	for what, data := range cases {
		if checked, err := world.parties(world.laptop).reach(data); !errors.Is(err, ErrPairedStatementRefused) || checked != nil {
			t.Errorf("%s: %v, %v", what, checked, err)
		}
	}
	// the peer's own copy of the pairing, turned round, is no statement to it
	if _, err := testPairedParties(world.networkId, world.phone, world.laptop).reach(signed); !errors.Is(err, ErrPairedStatementRefused) {
		t.Errorf("read by the device that made it: %v", err)
	}
}

// An SSH key statement holds one Ed25519 key or says that none stands.
func TestPairedSshKeyHoldsOneKeyOrNone(t *testing.T) {
	world := newTestPairedStatementWorld()
	parties := world.parties(world.laptop)
	pairing, err := sidecarPairingDigest(world.networkId, parties.signerKeySha256, parties.peerKeySha256)
	if err != nil {
		t.Fatal(err)
	}
	public := sha256.Sum256([]byte("a synthetic ssh public key"))
	for count, good := range map[int]bool{0: true, 31: false, 32: true} {
		signed := testPairedSigned(t, world.laptop, bridge.SignedType_SIGNED_PAIRED_SSH_KEY, &bridge.PairedSshKey{
			NetworkId: world.networkId.Bytes(), PairingSha256: pairing[:], SidecarId: world.laptop.sidecarId.Bytes(),
			PeerSidecarId: world.phone.sidecarId.Bytes(), SshPublicKey: public[:count], IssuedMs: 1000,
		})
		key, err := parties.sshKey(signed)
		if good != (err == nil) || good && !bytes.Equal(key.GetSshPublicKey(), public[:count]) {
			t.Errorf("a key of %d bytes: %v, %v", count, key, err)
		}
	}
}
