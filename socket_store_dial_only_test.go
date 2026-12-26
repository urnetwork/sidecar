//go:build !sidecar_http && !ios_extension && !js

package sidecar

// The one socket a page Worker's store connection has.

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// ur.io's page Worker reaches its Community network's store over evs/store and has no other socket (D-SOCK-18): its
// component answers every other dial and every listen unavailable before it reads anything of them, where a device's own
// component judges each, and leaves the store's dial to its own checks.
func TestSocketStoreDialOnlyRefusesEveryOtherSocket(t *testing.T) {
	for _, storeDialOnly := range []bool{false, true} {
		signer := newTestSocketSigner("a")
		component, err := NewSocketComponent(t.Context(), &SocketComponentArgs{
			NetworkId: testRegistrarNetworkId, Settings: DefaultSidecarSocketSettings(), StoreDialOnly: storeDialOnly,
			Sign: signer.sign, Clock: newTestSocketClock(), Log: NewNoopLogger(),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer component.Close()
		_, dialErr := component.dial(t.Context(), &SocketAddress{Name: "//"}, nil, false)
		_, pinnedErr := component.dialPinned(t.Context(), &SocketAddress{Name: "tls/443/blog"}, NewId(), nil)
		_, listenErr := component.listen(t.Context(), &SocketAddress{Name: SocketStoreName}, nil, false)
		_, publishErr := component.listenSystemPublish(t.Context(), &SocketListenSettings{Weight: 1 << 30})
		for what, err := range map[string]error{"dial": dialErr, "pinned dial": pinnedErr, "listen": listenErr} {
			if err == nil || errors.Is(err, ErrSocketUnavailable) != storeDialOnly {
				t.Errorf("store dial only %t: %s: %v", storeDialOnly, what, err)
			}
		}
		if storeDialOnly && !errors.Is(publishErr, ErrSocketUnavailable) {
			t.Errorf("a system publish on a page's component: %v", publishErr)
		}
		if _, err := component.dialStore(t.Context(), &StorageHolder{}, protocol.StoreOpenKind_STORE_OPEN_HTTP, nil); err == nil || errors.Is(err, ErrSocketUnavailable) {
			t.Errorf("store dial only %t: a store dial with no holder: %v", storeDialOnly, err)
		}
	}
	// a share's dial is told from an unavailable one only on a component that is connected
	fixture := newTestListenFixture(t)
	fixture.generation.subprotocol, fixture.generation.sidecarApi = newTestSubprotocol(t, nil).subprotocol, &SidecarApi{}
	connected := fixture.component
	for _, storeDialOnly := range []bool{false, true} {
		connected.storeDialOnly = storeDialOnly
		if _, err := connected.dialShare(t.Context(), &SocketAddress{Name: "//"}, NewId()); err == nil || errors.Is(err, ErrSocketUnavailable) != storeDialOnly {
			t.Errorf("store dial only %t: a share's dial: %v", storeDialOnly, err)
		}
	}
}
