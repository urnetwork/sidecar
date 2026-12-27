// The address of a person's computer for outside assistants goes to that computer alone.
package socketsservice

import (
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
)

// A listener without a grant, at the caller's own derived host and at nothing else.
func TestAssistantsAddressIsItsComputersAlone(t *testing.T) {
	now := time.Unix(1800000000, 0)
	network, device, other := connect.NewId(), connect.NewId(), connect.NewId()
	view := NewSocketCommunityView(network, nil)
	host := sidecar.AssistantHost(sidecar.Id(network), sidecar.Id(device), "")
	request := func(change func(request *SocketGateRequest)) *SocketGateRequest {
		request := &SocketGateRequest{NetworkId: network, CallerNetworkId: network, SidecarId: &device, Name: "tls/443/" + host}
		change(request)
		return request
	}
	for _, test := range []struct {
		name    string
		request *SocketGateRequest
		appMode string
		allowed bool
	}{
		{"its own", request(func(*SocketGateRequest) {}), socketDefaultTlsAppMode, true},
		{"another computer's", request(func(request *SocketGateRequest) { request.SidecarId = &other }), socketDefaultTlsAppMode, false},
		{"one of no computer", request(func(request *SocketGateRequest) { request.SidecarId = nil }), socketDefaultTlsAppMode, false},
		{"from another network", request(func(request *SocketGateRequest) { request.CallerNetworkId = other }), socketDefaultTlsAppMode, false},
		{"in another network", request(func(request *SocketGateRequest) { request.NetworkId, request.CallerNetworkId = other, other }), socketDefaultTlsAppMode, false},
		{"at another port", request(func(request *SocketGateRequest) { request.Name = "tls/8443/" + host }), socketDefaultTlsAppMode, false},
		{"with a token of a name", request(func(request *SocketGateRequest) { request.NameToken = []byte{1} }), socketDefaultTlsAppMode, false},
		{"in a Team's scope that the network has no log of", request(func(request *SocketGateRequest) { request.Name += ".design" }), socketDefaultTlsAppMode, false},
		{"in another mode", request(func(*SocketGateRequest) {}), "raw", false},
	} {
		if verdict := socketAssistantListen(view, test.request, test.appMode, now); verdict.Allowed != test.allowed || len(verdict.GrantId) != 0 {
			t.Errorf("%s: %+v", test.name, verdict)
		}
	}
	if socketAssistantListen(nil, request(func(*SocketGateRequest) {}), socketDefaultTlsAppMode, now).Allowed {
		t.Error("a gate without a view allows it")
	}

	// no malformed name of this kind, and none at another port, reaches the ordinary admission with a grant
	for name, reserved := range map[string]bool{"443/" + host: true, "8443/" + host: true, "443/assistant-x": true, "443/www": false} {
		if socketAssistantReserved(&socketParsedName{name: "tls/" + name, namespace: sidecar.SocketNamespaceTls}) != reserved {
			t.Errorf("tls/%s is reserved: %t", name, !reserved)
		}
	}
}
