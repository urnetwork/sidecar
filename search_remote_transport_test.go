//go:build !sidecar_http && !ios_extension && !js

// Remote search's transport over two dispatchers (search_remote_transport.go): the Hello before a request.

package sidecar

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A device that said Hello to its laptop before the laptop served search asks it as soon as it does. The standing Hello
// lacks bit 0, for HelloCacheTimeout: the call runs a fresh one, once, and asks under it. Of a device that serves
// nothing, each call runs one fresh Hello and sends no query.
func TestASearchRunsAFreshHelloWhereTheStandingOneLacksBitZero(t *testing.T) {
	app, laptop, runs := newTestSearchPair(t, func(request *SubprotocolRequest) ([]byte, error) {
		return testSearchReply(t, request)
	})
	serve := func(features uint64) {
		t.Helper()
		if err := laptop.subprotocol.SetFeatures(features, nil); err != nil {
			t.Fatal(err)
		}
	}
	transport := newSearchRemoteSubprotocolTransport(app.subprotocol, nil, nil, app.subprotocol.clock)
	body := testSearchRequestBody(t, 7, 0, 1)
	allowed := func() bool { return true }
	hellos := func() int {
		count := 0
		for _, messageType := range testEnvelopeTypes(app.sent()) {
			if messageType == protocol.MessageType_HELLO.String() {
				count += 1
			}
		}
		return count
	}

	serve(0)
	if err := app.subprotocol.EnsureHello(t.Context(), Id(laptop.clientId)); err != nil {
		t.Fatal(err)
	}
	peer, ok := app.subprotocol.PeerIdentity(Id(laptop.clientId))
	// every Hello carries bit 2, which says that this device reads hosted storage (DESIGN.md §6.11); it serves nothing by it
	if !ok || peer.Features != SubprotocolFeatureReadsHostedStorage {
		t.Fatalf("the Hello before the designation shows %+v, %t", peer, ok)
	}
	transport.remember(peer.SidecarId, laptop.clientId)
	if _, err := transport.Call(t.Context(), peer.SidecarId, body, allowed); !errors.Is(err, errSearchRemoteNotServed) {
		t.Fatalf("a device that serves nothing answered %v", err)
	}
	if count := hellos(); count != 2 || len(runs) != 0 {
		t.Fatalf("a device that serves nothing took %d Hellos and %d searches", count, len(runs))
	}

	serve(SubprotocolFeatureServesSearch)
	for range 2 {
		if _, err := transport.Call(t.Context(), peer.SidecarId, body, allowed); err != nil {
			t.Fatalf("the laptop serves now: %v", err)
		}
	}
	// the second call asked under the first one's Hello
	if count := hellos(); count != 3 || len(runs) != 2 {
		t.Fatalf("the laptop took %d Hellos and %d searches", count, len(runs))
	}
}
