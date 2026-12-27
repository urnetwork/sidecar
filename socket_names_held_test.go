//go:build !sidecar_http && !js && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A page's names, as its build's settings give them (TestDefaultsAreTheLegs holds them to the same).
func testPageSocketNames() *SidecarSocketNamesSettings {
	return &SidecarSocketNamesSettings{Listen: []string{aclMailReceiverName}, Dial: []string{SmtpEdgeAddress, SocketStoreName}}
}

// A page's component registers its mail's name and nothing else, by none of its ways to listen: each is refused before the
// gate is asked and before the service hears of it.
func TestAPageListensForMailAlone(t *testing.T) {
	fixture := newTestListenFixture(t)
	component := fixture.component
	component.settings.Names = testPageSocketNames()
	asked := 0
	component.listenAction = func(ctx context.Context, generation *socketGeneration, name string, settings *SocketListenSettings) (*SidecarAction, error) {
		asked += 1
		return &SidecarAction{Kind: SidecarActionListen, Canonical: []byte(name), Risk: SidecarRiskNormal}, nil
	}
	for _, address := range []string{"db/primary", "tls/443/blog", "smtp/25/mx.sales", "share/abcdefghijklmnopqrstuvwxyz"} {
		parsed, err := ParseSocketAddress(address)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := component.listen(t.Context(), parsed, nil, true); !errors.Is(err, ErrSocketDenied) {
			t.Errorf("%s: %v", address, err)
		}
	}
	if _, err := component.listenStore(t.Context(), &socketStoreListen{
		mark: SocketStoreAppModeIsland, storeGenesis: make([]byte, 32), maxStreams: 1,
		classifier: func(networkId Id, clientId Id, sidecarId Id, identityPublicKey []byte) error {
			return nil
		},
	}); !errors.Is(err, ErrSocketDenied) {
		t.Errorf("the store: %v", err)
	}
	if _, err := component.listenSystemPublish(t.Context(), nil); !errors.Is(err, ErrSocketDenied) {
		t.Errorf("the system publish: %v", err)
	}
	select {
	case page := <-fixture.service.pages:
		t.Errorf("registered %+v", page.Registrations)
	default:
	}
	if asked != 0 {
		t.Errorf("a person was asked %d times", asked)
	}
	listener := fixture.listen(t, aclMailReceiverName, nil)
	defer listener.Close()
	if page := testSocketAwait(t, fixture.service.pages, "the page"); len(page.Registrations) != 1 || page.Registrations[0].Name != aclMailReceiverName {
		t.Errorf("registered %+v", page.Registrations)
	}
}

// A page dials the platform's way out for mail and its own network's store, and nothing else is looked for.
func TestAPageDialsItsMailAndItsStoreAlone(t *testing.T) {
	listener := newTestDialListener("primary")
	fixture := newTestDialFixture(t, listener)
	fixture.service.answers = [][]*testDialListener{{listener}}
	names := testPageSocketNames()
	fixture.dialer.settings.Names = names
	if _, err := fixture.dial(testDialName); !errors.Is(err, ErrSocketDenied) {
		t.Errorf("%s: %v", testDialName, err)
	}
	if finds := fixture.service.findArgs(); len(finds) != 0 {
		t.Errorf("%d finds for a name a page doesn't dial", len(finds))
	}
	for _, c := range []struct {
		address *SocketAddress
		dials   bool
	}{
		{address: &SocketAddress{Name: SmtpEdgeAddress}, dials: true},
		{address: &SocketAddress{Name: SocketStoreName}, dials: true},
		{address: &SocketAddress{NetworkLabel: "othernetwk", Name: SocketStoreName}},
		{address: &SocketAddress{Name: "ur/connect"}},
		{address: &SocketAddress{Name: "tls/443/blog"}},
		{address: &SocketAddress{Name: "smtp/25/mx"}},
	} {
		if err := names.checkDial(c.address); (err == nil) != c.dials {
			t.Errorf("%+v: %v", c.address, err)
		}
	}
	fixture.dialer.settings.Names = nil
	if _, err := fixture.dial(testDialName); err != nil {
		t.Errorf("a device held to no names: %v", err)
	}
}

// A page's component refuses every dial but its two names', and every listen but its mail's, before it looks at its
// connection or asks another device where a socket is, where a device's own component goes on to look; and it leaves the
// store's dial to that dial's own checks.
func TestAPageIsRefusedBeforeAnythingIsLookedFor(t *testing.T) {
	for _, page := range []bool{false, true} {
		settings := DefaultSidecarSocketSettings()
		if page {
			settings.Names = testPageSocketNames()
		}
		component, err := NewSocketComponent(t.Context(), &SocketComponentArgs{
			NetworkId: testRegistrarNetworkId, Settings: settings, Sign: newTestSocketSigner("a").sign, Clock: newTestSocketClock(), Log: NewNoopLogger(),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer component.Close()
		_, dialErr := component.dial(t.Context(), &SocketAddress{Name: "db/primary"}, nil, false)
		_, pinnedErr := component.dialPinned(t.Context(), &SocketAddress{Name: "db/primary"}, NewId(), nil)
		_, shareErr := component.dialShare(t.Context(), &SocketAddress{Name: "share/abcdefghijklmnopqrstuvwxyz"}, NewId())
		for what, err := range map[string]error{"dial": dialErr, "pinned dial": pinnedErr, "a share's dial": shareErr} {
			if err == nil || errors.Is(err, ErrSocketDenied) != page {
				t.Errorf("page %t: %s: %v", page, what, err)
			}
		}
		if _, err := component.listen(t.Context(), &SocketAddress{Name: SocketStoreName}, nil, false); !errors.Is(err, ErrSocketDenied) {
			t.Errorf("page %t: a listen on the store's name: %v", page, err)
		}
		if _, err := component.listenSystemPublish(t.Context(), &SocketListenSettings{Weight: 1 << 30}); err == nil || page && !errors.Is(err, ErrSocketDenied) {
			t.Errorf("page %t: a system publish: %v", page, err)
		}
		if _, err := component.dialStore(t.Context(), &StorageHolder{}, protocol.StoreOpenKind_STORE_OPEN_HTTP, nil); err == nil || errors.Is(err, ErrSocketDenied) {
			t.Errorf("page %t: a store dial with no holder: %v", page, err)
		}
	}
}
