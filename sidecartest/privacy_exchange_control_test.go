// The messages that a resident sends in ControlId's name (privacy_exchange_control.go): each as server builds it passes,
// and each that carries anything else is found.

package sidecartest

import (
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/protocol"
)

func TestPrivacyExchangeHoldsEachControlMessageToItsFields(t *testing.T) {
	const words = "Dana moves on Friday"
	id := func() []byte { return connect.NewId().Bytes() }
	own, other := netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("2001:db8::7")
	hop := &protocol.StreamOpen{
		StreamId: id(), SourceId: id(), DestinationId: id(), AuthorizationGeneration: id(),
		AuthorizationLeaseMillis: 30_000, AuthorizationDeadlineUnixMillis: 1_800_000_000_000, PathHasIntermediaries: proto.Bool(true),
	}
	type planted struct {
		message proto.Message
		want    string
	}
	checks := map[protocol.MessageType]struct {
		sent    []proto.Message
		planted []planted
	}{
		protocol.MessageType_TransferStreamReset: {
			sent:    []proto.Message{&protocol.StreamReset{}, &protocol.StreamReset{Streams: []*protocol.StreamOpen{hop, {StreamId: id()}}}},
			planted: []planted{{message: &protocol.StreamReset{Streams: []*protocol.StreamOpen{hop, {StreamId: []byte(words)}}}, want: "StreamOpen.stream_id holds 20 bytes"}},
		},
		protocol.MessageType_TransferStreamOpen: {
			sent: []proto.Message{hop},
			planted: []planted{
				{message: &protocol.StreamOpen{StreamId: id(), SourceId: []byte(words)}, want: "StreamOpen.source_id holds"},
				{message: &protocol.StreamOpen{StreamId: id(), AuthorizationGeneration: []byte(words)}, want: "StreamOpen.authorization_generation holds"},
			},
		},
		protocol.MessageType_TransferStreamClose: {
			sent:    []proto.Message{&protocol.StreamClose{StreamId: id(), AuthorizationGeneration: id()}},
			planted: []planted{{message: &protocol.StreamClose{StreamId: id(), AuthorizationGeneration: []byte(words)}, want: "StreamClose.authorization_generation holds"}},
		},
		protocol.MessageType_TransferStreamAuthorization: {
			sent: []proto.Message{
				&protocol.StreamAuthorization{StreamId: id(), AuthorizationGeneration: id(), Retired: true},
				&protocol.StreamAuthorization{StreamId: id(), AuthorizationGeneration: id(), LeaseMillis: 30_000, ClockId: id(), ClockUnixMillis: 1, DeadlineUnixMillis: 2},
			},
			planted: []planted{{message: &protocol.StreamAuthorization{StreamId: id(), ClockId: []byte(words)}, want: "StreamAuthorization.clock_id holds"}},
		},
		protocol.MessageType_TransferObservedAddresses: {
			sent: []proto.Message{&protocol.ObservedAddresses{Addresses: [][]byte{own.AsSlice()}}},
			planted: []planted{
				{message: &protocol.ObservedAddresses{Addresses: [][]byte{own.AsSlice(), other.AsSlice()}}, want: "the address 2001:db8::7, which no connection of the client's comes from"},
				{message: &protocol.ObservedAddresses{Addresses: [][]byte{[]byte(words)}}, want: "which are no address"},
			},
		},
		protocol.MessageType_TransferNetworkSessionsChanged: {
			sent:    []proto.Message{&protocol.NetworkSessionsChanged{Generation: connect.NewId().String(), EventId: 7}},
			planted: []planted{{message: &protocol.NetworkSessionsChanged{Generation: words, EventId: 7}, want: "words where a generation's id stands"}},
		},
		protocol.MessageType_TransferNetworkPeersReset: {sent: []proto.Message{&protocol.NetworkPeersReset{}}},
		protocol.MessageType_TransferNetworkPeersUpdate: {
			sent: []proto.Message{&protocol.NetworkPeersUpdate{Peers: []*protocol.NetworkPeer{
				{ClientId: id(), ProvideModes: []protocol.ProvideMode{protocol.ProvideMode_Network}, Principal: "dana", Roles: []string{"member"}, DeviceName: "Dana's laptop", DeviceSpec: "linux arm64", DisconnectTime: proto.Uint64(1)},
			}}},
			planted: []planted{
				{message: &protocol.NetworkPeersUpdate{Peers: []*protocol.NetworkPeer{{ClientId: id(), DeviceName: words + "\n" + words}}}, want: "NetworkPeer.device_name holds text that is not one printed line"},
				{message: &protocol.NetworkPeersUpdate{Peers: []*protocol.NetworkPeer{{ClientId: id(), DeviceSpec: strings.Repeat("x", 4097)}}}, want: "NetworkPeer.device_spec holds 4097 bytes of text"},
				{message: &protocol.NetworkPeersUpdate{Peers: []*protocol.NetworkPeer{{ClientId: id(), ProvideModes: []protocol.ProvideMode{99}}}}, want: "NetworkPeer.provide_modes holds the value 99"},
			},
		},
		protocol.MessageType_TransferResidentMigrate: {
			sent: []proto.Message{
				&protocol.ResidentMigrate{MigrateTime: 1},
				&protocol.ResidentMigrate{MigrateTime: 1, MoveId: id(), Kind: protocol.ResidentMoveKind_ResidentMoveKindCompulsory, Targets: []*protocol.ResidentMoveTarget{{Ip: other.AsSlice()}}, CloseTime: 2, PreferDuration: 3},
			},
			planted: []planted{{message: &protocol.ResidentMigrate{MigrateTime: 1, Targets: []*protocol.ResidentMoveTarget{{Ip: []byte(words)}}}, want: "ResidentMoveTarget.ip holds"}},
		},
		protocol.MessageType_TransferCloseSequences: {
			sent:    []proto.Message{&protocol.CloseSequences{ContractIds: [][]byte{id()}, PeerIds: [][]byte{id()}}},
			planted: []planted{{message: &protocol.CloseSequences{ContractIds: [][]byte{id(), []byte(words)}}, want: "CloseSequences.contract_ids holds"}},
		},
	}
	// what a frame of messageType with these bytes gives
	reasonOf := func(messageType protocol.MessageType, messageBytes []byte) string {
		return NewPrivacyCapture().exchangeControlReason(&protocol.Frame{MessageType: messageType, MessageBytes: messageBytes},
			func(address netip.Addr) bool { return address == own })
	}
	marshal := func(message proto.Message) []byte {
		messageBytes, err := proto.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		return messageBytes
	}
	for messageType := range exchangeControlMessages() {
		check, ok := checks[messageType]
		if !ok {
			t.Errorf("%s has no case here", messageType)
			continue
		}
		for _, message := range check.sent {
			if frame, err := connect.ToFrame(message, connect.DefaultProtocolVersion); err != nil || frame.MessageType != messageType {
				t.Errorf("%s: connect frames the message as %v: %v", messageType, frame, err)
			}
			if reason := reasonOf(messageType, marshal(message)); reason != "" {
				t.Errorf("%s, as a resident sends it: %s", messageType, reason)
			}
			extra := protowire.AppendString(protowire.AppendTag(marshal(message), 1000, protowire.BytesType), words)
			if reason := reasonOf(messageType, extra); !strings.Contains(reason, "carrying fields its message does not define") {
				t.Errorf("%s with a field of nobody's: %q", messageType, reason)
			}
		}
		for _, fault := range check.planted {
			if reason := reasonOf(messageType, marshal(fault.message)); !strings.Contains(reason, fault.want) {
				t.Errorf("%s: %q, want %q", messageType, reason, fault.want)
			}
		}
		if reason := reasonOf(messageType, []byte(words)); reason == "" {
			t.Errorf("%s of words alone passes", messageType)
		}
	}
	// a field one level down that nobody defines, and a message a resident does not send
	nested := marshal(hop)
	nested = protowire.AppendString(protowire.AppendTag(nested, 1000, protowire.BytesType), words)
	streams := protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), nested)
	if reason := reasonOf(protocol.MessageType_TransferStreamReset, streams); !strings.Contains(reason, "does not define") {
		t.Errorf("a stream with a field of nobody's: %q", reason)
	}
	for _, messageType := range []protocol.MessageType{protocol.MessageType_TestSimpleMessage, protocol.MessageType_TransferCreateContractResult, protocol.MessageType_IpIpPacketFromProvider} {
		if reason := reasonOf(messageType, nil); !strings.Contains(reason, messageType.String()) {
			t.Errorf("%s, which no resident sends: %q", messageType, reason)
		}
	}
	// the harness's own exchange sends a push's hints alone, as before
	if reason := pushFrameReason(&protocol.Frame{MessageType: protocol.MessageType_TransferNetworkPeersReset}); reason == "" {
		t.Error("a transport message passes on the harness's exchange")
	}
}

// Every field the forms name is one connect defines, so that a renamed one is not judged by a form nobody reads.
func TestPrivacyExchangeControlFormsNameRealFields(t *testing.T) {
	fields := []string{}
	for _, message := range []proto.Message{
		&protocol.StreamOpen{}, &protocol.StreamClose{}, &protocol.StreamAuthorization{}, &protocol.ObservedAddresses{}, &protocol.NetworkSessionsChanged{},
		&protocol.NetworkPeer{}, &protocol.ResidentMigrate{}, &protocol.ResidentMoveTarget{}, &protocol.CloseSequences{},
	} {
		descriptor := message.ProtoReflect().Descriptor()
		for index := range descriptor.Fields().Len() {
			if field := descriptor.Fields().Get(index); field.Message() == nil {
				fields = append(fields, string(descriptor.Name())+"."+string(field.Name()))
			}
		}
	}
	for name := range NewPrivacyCapture().exchangeControlForms(func(address netip.Addr) bool { return true }) {
		if !slices.Contains(fields, name) {
			t.Errorf("connect defines no field %s", name)
		}
	}
}

// Where a client connects from is what its ingress names, once, or the peer's address.
func TestPrivacyExchangeClientAddress(t *testing.T) {
	for _, check := range []struct {
		forwarded []string
		want      string
	}{
		{forwarded: nil, want: "192.0.2.1"},
		{forwarded: []string{" 203.0.113.7:4000 "}, want: "203.0.113.7"},
		{forwarded: []string{"[2001:db8::7]:4000"}, want: "2001:db8::7"},
		{forwarded: []string{"[::ffff:203.0.113.7]:4000"}, want: "203.0.113.7"},
		{forwarded: []string{"nowhere"}, want: "192.0.2.1"},
		{forwarded: []string{"203.0.113.7:1", "203.0.113.8:1"}, want: "192.0.2.1"},
	} {
		request := httptest.NewRequest("GET", "/", nil)
		request.RemoteAddr = "192.0.2.1:1234"
		for _, forwarded := range check.forwarded {
			request.Header.Add(exchangeForwardedForHeader, forwarded)
		}
		if address := exchangeClientAddress(request); address != netip.MustParseAddr(check.want) {
			t.Errorf("%q: %s, want %s", check.forwarded, address, check.want)
		}
	}
}
