//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// An app's private window toward a device its island is paired with (sidecar_new_connect_page_overlay.go; D-ACL-29;
// BOT-5): the app compiles the paired half its VPN component does, so the two agree on the paired device's one link, and
// a compile without that device's answer, or with the pairing refused, agrees on none.

package sidecar

import (
	"net/netip"
	"testing"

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
