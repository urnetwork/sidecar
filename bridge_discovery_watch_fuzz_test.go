//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// FuzzBridgeDiscoveryWatch checks decoding at the watch client's dispatcher
// boundary after the requested host's peer identity has been verified.
func FuzzBridgeDiscoveryWatch(f *testing.F) {
	serving := &protocol.DnsSdWatchResult{
		Version: 1,
		Serving: true,
		Instances: []*protocol.DnsSdInstance{{
			Name: "Synthetic Print.2", Service: "_ipp._tcp", Port: 631,
			Txt: []byte("\x06rp=ipp"), HostLabel: "printer", Ipv4: 0xC000020A, Ttl: 10,
		}},
	}
	for _, result := range []*protocol.DnsSdWatchResult{serving, {Version: 2}} {
		encoded, err := proto.Marshal(result)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(encoded, uint64(0))
	}

	f.Fuzz(func(t *testing.T, response []byte, since uint64) {
		if 128*1024 < len(response) {
			return
		}
		component := &BridgeDiscoveryComponent{settings: DefaultBridgeDiscoverySettings()}
		host := BridgeDiscoveryHost{SidecarId: Id{1}, ClientId: Id{2}}
		network := newDiscoveryTestNet()
		dispatcher := network.dispatcher(Id{3}, Id{4})
		target := network.dispatcher(host.SidecarId, host.ClientId)
		remove, err := target.Handle(protocol.MessageType_DNS_SD_WATCH, func(_ context.Context, request *SubprotocolRequest) ([]byte, error) {
			var watch protocol.DnsSdWatch
			if request.MessageType != protocol.MessageType_DNS_SD_WATCH ||
				proto.Unmarshal(request.Body, &watch) != nil || watch.GetSince() != since {
				t.Fatal("the dispatcher did not receive the expected watch request")
			}
			return response, nil
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer remove()

		result, err := component.callWatch(t.Context(), dispatcher, host, since)
		var want protocol.DnsSdWatchResult
		if proto.Unmarshal(response, &want) != nil {
			if err == nil || result != nil {
				t.Fatal("the watch returned a result for an invalid body")
			}
			return
		}
		if err != nil || !proto.Equal(result, &want) {
			t.Fatalf("the watch did not return the decoded result: %v", err)
		}
		response, err = proto.MarshalOptions{Deterministic: true}.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		again, err := component.callWatch(t.Context(), dispatcher, host, since)
		if err != nil || !proto.Equal(result, again) {
			t.Fatalf("the watch changed after a round trip: %v", err)
		}
	})
}
