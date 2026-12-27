//go:build !ios_extension

// A share of another network as an app's own VPN component links to it (bridge_forward_share.go).

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	mathrand "math/rand/v2"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The world's sink as a device role that signs a share's links again.
type testForwarderResignSink struct {
	*testForwarderSink
	resigned chan []Id
}

func (self *testForwarderResignSink) ResignShares(shareIds []Id) error {
	self.resigned <- shareIds
	return nil
}

// A device whose app runs no sidecar role uses a share: its Forwarder finds the share's host by the key the alias pins,
// links to it, and signs the link by the share's own signer, which the host's rules admit. A new signer has the links
// signed again, no older one signs, a restart signs once it compiled again, and a share that ended signs nothing.
func TestAnAppsOwnCoreUsesAShare(t *testing.T) {
	world := newTestForwarderWorld(t)
	net := world.net
	world.rotate(world.recipient())
	ctx := context.Background()
	keyStore, err := NewBridgeShareKeyLocalStore(newTestBridgeFileStore())
	if err != nil {
		t.Fatal(err)
	}
	keyring, err := NewBridgeShareKeyring(&BridgeShareKeyringArgs{Store: keyStore, Random: mathrand.NewChaCha8([32]byte{0x5e}), Clock: world.clock})
	if err != nil {
		t.Fatal(err)
	}
	shareId, sharing, far := testConfigId("a share an app uses"), testConfigId("sharing network"), testConfigDevice{sidecarId: testConfigId("far host"), key: testConfigDeviceKey("far host")}
	farKey, err := bridge.NewSigningKey(far.key.Seed())
	if err != nil {
		t.Fatal(err)
	}
	sharePublicKey, err := keyring.Create(ctx, shareId)
	if err != nil {
		t.Fatal(err)
	}
	signerAt := func(generation uint64) {
		t.Helper()
		file, err := keyring.Certify(ctx, shareId, generation)
		if err != nil {
			t.Fatal(err)
		}
		data, err := proto.Marshal(file)
		if err != nil {
			t.Fatal(err)
		}
		world.forwardHeads.files = map[string][]byte{ConfigHeadBridgeSharePath(shareId): data}
	}
	signerAt(8)
	sink := &testForwarderResignSink{testForwarderSink: world.sink, resigned: make(chan []Id, 16)}
	world.forwardSink = sink

	// the network takes the share: its alias, and a rule that lets its members' devices dial the sharing network
	clientSeed := bytes.Repeat([]byte{0x61}, 32)
	signedBinding, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{
		NetworkId: sharing, SidecarId: far.sidecarId, ClientId: testConfigId("far host's client"), Generation: 1, IssuedAt: world.clock.Now(),
	}, far.key.Seed(), clientSeed)
	if err != nil {
		t.Fatal(err)
	}
	world.bindings[far.sidecarId] = signedBinding
	alias := net.mustPost(net.owner, bridge.SignedType_SIGNED_BRIDGE_ALIAS, net.bridgeAliasAt(&bridge.BridgeAliasBody{
		ShareId: shareId.Bytes(), AliasPrefix: testBridgePrefix(100, 80, 128, 1, 32), Host: far.sidecarId.Bytes(),
		SharingNetworkId: sharing.Bytes(), HostIdentityPublicKey: farKey.PublicKey(),
	}, 1))
	if !alias.Accepted() {
		t.Fatal(alias.Refusal)
	}
	world.ledger.foldLedger(net.n, func(rows *protocol.AclRows) {
		rows.Rules = append(rows.Rules, &protocol.AclRule{
			RuleId:   testConfigId("dial the sharing network").Bytes(),
			SrcAtoms: [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER).Bytes()},
			Targets:  []*protocol.AclTarget{{NetworkId: sharing.Bytes()}},
			Actions:  []uint32{uint32(protocol.AclAction_ACL_ACTION_DIAL)},
		})
	})
	world.publish()

	link := BridgeCompiledShareLink{ShareId: shareId, TargetSidecarId: far.sidecarId}
	windowPublicKey := bytes.Repeat([]byte{9}, ed25519.PublicKeySize)
	request := func() *ForwardingSignRequest {
		return &ForwardingSignRequest{
			NetworkId: net.networkId, SubjectSidecarId: world.host.sidecarId, WindowClientId: Id{1, 2, 3}, WindowClientPublicKey: windowPublicKey,
			TargetSidecarId: far.sidecarId, NotAfter: world.clock.Now().Add(time.Hour), ShareId: shareId,
		}
	}
	signerOf := func(forwarder *Forwarder) *ForwardingSigner {
		t.Helper()
		if status := forwarder.Status(); status.CompiledPin.GetVersion() != net.n {
			t.Fatalf("not compiled at the tip %d: %+v", net.n, status)
		}
		signer, err := forwarder.NewSigner(nil)
		if err != nil {
			t.Fatal(err)
		}
		return signer
	}
	// what the share's host makes of a delegation at its ratchet
	admitted := func(signed []byte, ratchet uint64) error {
		_, err := bridge.VerifyWindowDelegationAdmission(signed, &bridge.WindowDelegationCheck{
			NetworkId: net.networkId.Bytes(), WindowClientId: Id{1, 2, 3}.Bytes(), WindowClientPublicKey: windowPublicKey,
			TargetSidecarId: far.sidecarId.Bytes(), NowMs: world.clock.Now().UnixMilli(),
			IdentityKey: func(sidecarId []byte) ([]byte, bool) { return nil, false },
			Share: func(got []byte) (*bridge.WindowDelegationShare, bool) {
				return &bridge.WindowDelegationShare{ShareKeySha256: testSigningKeyHash(sharePublicKey), Generation: ratchet}, bytes.Equal(got, shareId.Bytes())
			},
		})
		return err
	}

	forwarder := world.forwarder()
	signer := signerOf(forwarder)
	if !slices.Contains(forwarder.compiled.ShareLinks, link) || slices.Contains(forwarder.compiled.LinkTargets, far.sidecarId) {
		t.Fatalf("the state's links: %+v", forwarder.compiled)
	}
	signed, err := signer.SignWindowDelegation(request())
	if err != nil {
		t.Fatal(err)
	}
	if err := admitted(signed, 8); err != nil {
		t.Fatalf("the share's host refuses it: %v", err)
	}
	for name, edit := range map[string]func(request *ForwardingSignRequest){
		"the host with no share":       func(request *ForwardingSignRequest) { request.ShareId = Id{} },
		"another share":                func(request *ForwardingSignRequest) { request.ShareId = NewId() },
		"another host over the share":  func(request *ForwardingSignRequest) { request.TargetSidecarId = NewId() },
		"a device of one's own by it":  func(request *ForwardingSignRequest) { request.TargetSidecarId = world.peer.sidecarId },
		"a not_after in the past here": func(request *ForwardingSignRequest) { request.NotAfter = world.clock.Now() },
	} {
		refused := request()
		edit(refused)
		if _, err := signer.SignWindowDelegation(refused); !errors.Is(err, ErrForwardingDelegationRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for 0 < len(sink.resigned) {
		<-sink.resigned
	}

	// the holder renews at the next generation
	signerAt(9)
	world.ledger.foldLedger(net.n, nil)
	world.hint(forwarder)
	if len(sink.resigned) != 1 || !slices.Equal(<-sink.resigned, []Id{shareId}) {
		t.Error("a new signer did not have the share's links signed again once")
	}
	if signed, err = signerOf(forwarder).SignWindowDelegation(request()); err != nil || admitted(signed, 9) != nil {
		t.Fatalf("by the renewed signer: %v", err)
	}

	// a restart holds no signer until its compile, which asks for the far host's binding again, and then signs with none
	// older than it did
	forwarder.Close()
	restarted := world.forwarder()
	if status := restarted.Status(); status.CompileCount == 0 || 2 < status.CompileCount {
		t.Fatalf("a restart with a share's link in force compiled %d times", status.CompileCount)
	}
	if signed, err = signerOf(restarted).SignWindowDelegation(request()); err != nil || admitted(signed, 9) != nil {
		t.Fatalf("after a restart: %v", err)
	}
	signerAt(8)
	world.ledger.foldLedger(net.n, nil)
	world.hint(restarted)
	if _, err := signerOf(restarted).SignWindowDelegation(request()); !errors.Is(err, ErrBridgeShareSignerRefused) {
		t.Errorf("a signer older than the one used before the restart: %v", err)
	}

	// the share ends here: its file leaves the head
	world.forwardHeads.files = nil
	world.ledger.foldLedger(net.n, nil)
	world.hint(restarted)
	if _, err := signerOf(restarted).SignWindowDelegation(request()); !errors.Is(err, ErrForwardingDelegationRefused) {
		t.Errorf("a share that ended: %v", err)
	}
}
