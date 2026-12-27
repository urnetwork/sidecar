//go:build !sidecar_http && !ios_extension && !js

package sidecar

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A bare address takes its label from the authenticated API of the attached
// network. A reply for another network cannot seed the component's stream targets.
func TestHostedSocketLabelsAreBoundToTheEnrolledNetwork(t *testing.T) {
	signer := newTestSocketSigner("hosted-label")
	component, err := NewSocketComponent(t.Context(), &SocketComponentArgs{
		NetworkId: testRegistrarNetworkId, Settings: DefaultSidecarSocketSettings(),
		Sign: signer.sign, Clock: newTestSocketClock(), Log: NewNoopLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer component.Close()
	component.host = &Sidecar{}
	answer := SidecarLabel{NetworkId: testSocketId("another enrolled network"), Label: "abcdefghij"}
	transport := &scriptedApiTransport{answer: func(r *http.Request, _ []byte) (*http.Response, error) {
		if r.Method != http.MethodGet || r.URL.Path != "/sidecar/label" || r.Header.Get("Authorization") == "" {
			t.Error("expected an authenticated request for the current network label")
		}
		body, err := json.Marshal(answer)
		return syntheticResponse(r, http.StatusOK, string(body), nil), err
	}}
	api := newTestSidecarApi(t, transport)
	identity := &SidecarIdentity{NetworkId: testRegistrarNetworkId, IdentityPublicKey: signer.publicKey()}
	if err := component.Attach(&SidecarEnv{Ctx: t.Context(), SidecarApi: api, Identity: identity}); err != nil {
		t.Fatal(err)
	}
	if err := component.prepareSocketNetwork(t.Context(), ""); !errors.Is(err, ErrSocketUnavailable) {
		t.Fatalf("another network's label: %v", err)
	}
	if _, _, labels := component.current(); labels != nil {
		t.Fatal("another network installed a socket label")
	}
	answer.NetworkId = testRegistrarNetworkId
	for range 2 {
		if err := component.prepareSocketNetwork(t.Context(), ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, labels := component.current(); labels == nil || labels.Label != answer.Label || transport.requestCount() != 2 {
		t.Fatal("the immutable label from this network was not reused")
	}
}

// A new device's first dial is its store's, so that dial reads the network's label itself: without it no Find leaves,
// and a store on the list cannot be joined (START-2 store).
func TestStoreDialReadsTheNetworksLabelFirst(t *testing.T) {
	signer := newTestSocketSigner("first store dial")
	component, err := NewSocketComponent(t.Context(), &SocketComponentArgs{
		NetworkId: testRegistrarNetworkId, Settings: DefaultSidecarSocketSettings(),
		Sign: signer.sign, Clock: newTestSocketClock(), Log: NewNoopLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer component.Close()
	component.host = &Sidecar{}
	labels := 0
	transport := &scriptedApiTransport{answer: func(r *http.Request, _ []byte) (*http.Response, error) {
		if r.URL.Path != "/sidecar/label" {
			return syntheticResponse(r, http.StatusServiceUnavailable, "{}", nil), nil
		}
		labels += 1
		body, err := json.Marshal(SidecarLabel{NetworkId: testRegistrarNetworkId, Label: "abcdefghij"})
		return syntheticResponse(r, http.StatusOK, string(body), nil), err
	}}
	identity := &SidecarIdentity{NetworkId: testRegistrarNetworkId, IdentityPublicKey: signer.publicKey()}
	if err := component.Attach(&SidecarEnv{Ctx: t.Context(), SidecarApi: newTestSidecarApi(t, transport), Identity: identity}); err != nil {
		t.Fatal(err)
	}
	holder := &StorageHolder{SidecarId: testSocketId("store holder"), Mark: SocketStoreAppModeNetwork, StoreGenesis: make([]byte, 32)}
	// no stream stands under this component, so the dial ends unavailable, its label read
	if _, err := component.dialStore(t.Context(), holder, protocol.StoreOpenKind_STORE_OPEN_HTTP, nil); !errors.Is(err, ErrSocketUnavailable) {
		t.Fatalf("a dial with no stream answered %v", err)
	}
	if _, _, current := component.current(); current == nil || current.Label != "abcdefghij" || labels != 1 {
		t.Fatalf("the store's dial read the label %d times and holds %v", labels, current)
	}
}

// A new device's first socket call may be ur share add, whose link names the network: its backend reads the label
// itself, once, where the daemon's sockets hold none yet (WEB-5).
func TestShareReadsTheNetworksLabelFirst(t *testing.T) {
	signer := newTestSocketSigner("first share")
	component, err := NewSocketComponent(t.Context(), &SocketComponentArgs{
		NetworkId: testRegistrarNetworkId, Settings: DefaultSidecarSocketSettings(),
		Sign: signer.sign, Clock: newTestSocketClock(), Log: NewNoopLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer component.Close()
	running := &Sidecar{}
	running.leg = &sidecarConnectLeg{sidecar: running, components: []SidecarComponent{component}}
	component.host = running
	status := http.StatusServiceUnavailable
	transport := &scriptedApiTransport{answer: func(r *http.Request, _ []byte) (*http.Response, error) {
		if r.Method != http.MethodGet || r.URL.Path != "/sidecar/label" {
			t.Errorf("the backend asked %s %s", r.Method, r.URL.Path)
		}
		body, err := json.Marshal(SidecarLabel{NetworkId: testRegistrarNetworkId, Label: "abcdefghij"})
		return syntheticResponse(r, status, string(body), nil), err
	}}
	identity := &SidecarIdentity{NetworkId: testRegistrarNetworkId, IdentityPublicKey: signer.publicKey()}
	if err := component.Attach(&SidecarEnv{Ctx: t.Context(), SidecarApi: newTestSidecarApi(t, transport), Identity: identity}); err != nil {
		t.Fatal(err)
	}
	backend := &sidecarSocketBackend{sidecar: running}
	if label, err := backend.readLabel(t.Context()); label != "" || !errors.Is(err, ErrSocketUnavailable) {
		t.Fatalf("while api answers no label, the backend reads %q: %v", label, err)
	}
	status = http.StatusOK
	if label := backend.label(); label != "" {
		t.Fatalf("the sockets hold label %q before anything read it", label)
	}
	asked := transport.requestCount()
	for range 2 {
		if label, err := backend.readLabel(t.Context()); label != "abcdefghij" || err != nil {
			t.Fatalf("the backend reads %q: %v", label, err)
		}
	}
	if count := transport.requestCount() - asked; count != 1 || backend.label() != "abcdefghij" {
		t.Fatalf("the label was read %d times and is %q", count, backend.label())
	}
}
