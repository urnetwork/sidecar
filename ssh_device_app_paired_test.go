//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// An app's private window toward a device its island is paired with (sidecar_new_connect_page_overlay.go; D-ACL-29;
// BOT-5): the app compiles the paired half its VPN component does, so the two agree on the paired device's one link, and
// a compile without that device's answer, or with the pairing refused, agrees on none.

package sidecar

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
	"google.golang.org/protobuf/proto"
)

// The storage half an app's compile asks: a mode, and the peers whose unpairing waits.
type testAppPairedSource struct {
	BridgePairingSource
	mode    StorageMode
	refused map[Id]bool
}

// The mode set.
func (self *testAppPairedSource) PairedBridgeStorageMode() StorageMode {
	return self.mode
}

// Whether peerId's unpairing waits.
func (self *testAppPairedSource) IslandPairingPeerRefused(peerId Id) bool {
	return self.refused[peerId]
}

// The app and its VPN component route to a paired device by its own answer. One that gave none, one whose unpairing
// waits and every other device have no route.
func TestAppSshRouteToAPairedDeviceNeedsItsAnswer(t *testing.T) {
	net := newTestBridgePairedNet(t)
	paired := net.paired("paired laptop")
	answer := testBridgePairedAnswer(t, net.networkId, paired.sidecarId, 0)
	state := net.log.State()
	source := &testAppPairedSource{mode: StorageModeIsland, refused: map[Id]bool{}}
	compile := func(answers ...*BridgePairedPeer) (*BridgeCompiled, *BridgeCompileLocal) {
		t.Helper()
		local := net.local()
		bridgePairedLocal(source, func() []*BridgePairedPeer { return answers }, state, local)
		compiled, _ := testBridgeCompile(t, net.view(), local)
		return compiled, local
	}
	component, componentLocal := compile(answer)
	address := netip.MustParseAddr(answer.Address)
	link, err := pageOverlayLink(component, paired.sidecarId, address)
	if err != nil {
		t.Fatal(err)
	}
	window := &appSshNetwork{target: paired.sidecarId, route: &AppSshRoute{
		Sender: net.host.sidecarId, Address: netip.AddrPortFrom(address, 22), Link: proto.CloneOf(link), Current: func() bool { return true },
	}}
	app, appLocal := compile(testBridgePairedAnswer(t, net.networkId, paired.sidecarId, 0))
	if !window.matches(app) || !samePageOverlayPaired(componentLocal, appLocal) {
		t.Fatal("the app and its VPN component read one answer apart")
	}
	silent, silentLocal := compile()
	if window.matches(silent) || samePageOverlayPaired(componentLocal, silentLocal) {
		t.Error("a paired device that gave no answer has a route")
	}
	source.refused[paired.sidecarId] = true
	refused, refusedLocal := compile(answer)
	if window.matches(refused) || samePageOverlayPaired(componentLocal, refusedLocal) {
		t.Error("a device whose unpairing waits has a route")
	}
	source.refused = map[Id]bool{}
	source.mode = StorageModeNetwork
	if retired, _ := compile(answer); window.matches(retired) {
		t.Error("a network store left a pairing's route")
	}
	source.mode = StorageModeIsland
	other := net.paired("paired tablet")
	state = net.log.State()
	both, _ := compile(answer, testBridgePairedAnswer(t, net.networkId, other.sidecarId, 0))
	window.target = other.sidecarId
	if window.matches(both) {
		t.Error("one paired device's address answers for another")
	}
}

// The window's network compiles a paired device's link over the answer that the Sidecar holds of it: a compile toward
// one that gave none asks it, and refuses when nothing answers, and a newer answer ends the compile that was held.
func TestAppWindowNetworkCompilesAPairedDevicesAnswer(t *testing.T) {
	net := newTestBridgePairedNet(t)
	peer := net.admitPaired("paired laptop")
	net.testConfigNet.fold(net.owner, net.n, 2)
	client := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}, callbacks: NewCallbackList[SidecarAuthorityEntryFunction]()}
	client.configLog.Store(net.log)
	heads := &testBridgeFileHeads{net: net.testConfigNet, reader: newTestConfigHeadReader(net.testConfigNet), block: net.blockFile}
	running := newTestBridgeFileSidecar(t, net.networkId, net.host.sidecarId)
	running.configFollower.Store(&SidecarConfigFollower{
		sidecar: running, client: client, state: NewMonitorValue(SidecarConfigFollowerStanding), args: &SidecarConfigFollowerArgs{Heads: heads},
	})
	t.Cleanup(running.InstallAuthority(client.Authority()))
	running.storage.limits.limits = &QuotaLimits{Tier: storageTierCommunity}

	fields := testBindingFields()
	fields.NetworkId, fields.SidecarId = net.networkId, peer.sidecarId
	identitySeed, clientKeySeed := sha256.Sum256([]byte("config test key paired laptop")), sha256.Sum256([]byte("paired laptop client"))
	signedBinding, err := NewSidecarIdentityBinding(fields, identitySeed[:], clientKeySeed[:])
	if err != nil {
		t.Fatal(err)
	}
	record, err := json.Marshal(&sidecarIdentityReply{
		SidecarId: &peer.sidecarId, IdentityPublicKey: peer.publicKey(), IdentityAlg: configIdentityAlgDouble, Status: "active", Binding: signedBinding,
	})
	if err != nil {
		t.Fatal(err)
	}
	if running.sidecarApi, err = newSidecarApi(running.settings, answerWith(http.StatusOK, string(record)), running.clock.Now); err != nil {
		t.Fatal(err)
	}
	running.sidecarApi.SetByJwt("a-synthetic-client-token-for-the-window-tests")
	running.sidecarApi.setDpopSigner(func(method string, url string, ath string) (string, error) { return "a-synthetic-proof", nil })

	network := newPageOverlaySidecarNetwork(running, DefaultPageOverlaySettings())
	if _, err := network.Compile(t.Context(), peer.sidecarId); !errors.Is(err, ErrPageOverlayRefused) {
		t.Fatalf("a paired device that nothing reaches compiles: %v", err)
	}
	// the second as another device's compile meets it, no binding fetched
	for i, device := range []Id{peer.sidecarId, {}} {
		answer := testBridgePairedAnswer(t, net.networkId, peer.sidecarId, i)
		if !running.islandPairings().keepReach(peer.sidecarId, &PairReach{Address: answer.Address, Derivation: answer.Derivation}) {
			t.Fatal("the paired device's answer is not kept")
		}
		compiled, err := network.Compile(t.Context(), device)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pageOverlayLink(compiled, peer.sidecarId, netip.MustParseAddr(answer.Address)); err != nil {
			t.Errorf("answer %d has no route: %v", i, err)
		}
	}
}

// The app's private window opens toward a paired device under the member its admission names, as its attach is.
func TestAppWindowIsAuthorizedTowardAPairedDevice(t *testing.T) {
	paired := newTestSshPaired(t)
	local := paired.identity(t, paired.net.owner, "owner ssh")
	keySha256 := bridge.SigningKeyHash(paired.laptop.publicKey())
	link := &bridge.BridgeRuleLink{TargetMemberId: paired.net.ownerMemberId.Bytes(), TargetIdentityKeySha256: keySha256[:]}
	route := &AppSshRoute{Sender: local.device, Link: link, Current: func() bool { return true }}
	if !local.appSshAuthorized(paired.laptop.sidecarId, route) {
		t.Error("no window opens toward a paired device")
	}
	link.TargetMemberId = paired.net.member.Bytes()
	if local.appSshAuthorized(paired.laptop.sidecarId, route) {
		t.Error("a paired device's window opens under another member")
	}
}
