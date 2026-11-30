// The front's charge bind on the wire (tls.proto, types.proto; §13.7, §6.11; owner decision 812): the RPC's two numbers
// at §13's service byte, locked, and both messages through a round trip, the result with each status §13.7 lists.
// Nothing sends or reads them yet: the front's sender and tlsedge's handler are tls-signin-front-charge's and
// tls-signin-tlsedge's.

package protocol

import (
	"bytes"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// TLS_CHARGE_BIND is 0x1503 and its result the request's value + 1, each its number's only name, and wire_lock.json
// holds both.
func TestTlsChargeBindWireNumbers(t *testing.T) {
	if MessageType_TLS_CHARGE_BIND != 0x1503 || MessageType_TLS_CHARGE_BIND_RESULT != MessageType_TLS_CHARGE_BIND+1 {
		t.Errorf("the bind's numbers are %#x and %#x", MessageType_TLS_CHARGE_BIND, MessageType_TLS_CHARGE_BIND_RESULT)
	}
	for _, messageType := range []MessageType{MessageType_TLS_CHARGE_BIND, MessageType_TLS_CHARGE_BIND_RESULT} {
		if name := MessageType_name[int32(messageType)]; name != messageType.String() {
			t.Errorf("%#x is named %q", int32(messageType), name)
		}
	}
	locked := map[int32]string{}
	for _, enum := range testReadWireLock(t).Enums {
		if enum.Name != "urnetwork.sidecar.MessageType" {
			continue
		}
		for _, value := range enum.Values {
			locked[value.Number] = value.Name
		}
	}
	if locked[0x1503] != "TLS_CHARGE_BIND" || locked[0x1504] != "TLS_CHARGE_BIND_RESULT" {
		t.Errorf("wire_lock.json holds %q and %q", locked[0x1503], locked[0x1504])
	}
}

// A bind at §13.7's numbers, through a round trip: the connection id TlsEdgeOpen named and the grant as api signed
// it, each carried byte for byte, and nothing else on the wire.
func TestTlsChargeBindRoundTrip(t *testing.T) {
	connectionId := []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	// a compact JWS's shape, synthetic throughout: the wire carries the grant's text and never reads it
	grant := "synthetic-header.synthetic-claims.synthetic-signature"
	bind := &TlsChargeBind{ConnectionId: connectionId, Grant: grant}
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(bind)
	if err != nil {
		t.Fatal(err)
	}
	want := protowire.AppendTag(nil, 1, protowire.BytesType)
	want = protowire.AppendBytes(want, connectionId)
	want = protowire.AppendTag(want, 2, protowire.BytesType)
	want = protowire.AppendString(want, grant)
	if !bytes.Equal(data, want) {
		t.Errorf("the bind encodes as %x, want %x", data, want)
	}
	decoded := &TlsChargeBind{}
	if err := proto.Unmarshal(data, decoded); err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(decoded, bind) {
		t.Errorf("the bind decodes as %v, want %v", decoded, bind)
	}
	if !bytes.Equal(decoded.GetConnectionId(), connectionId) || decoded.GetGrant() != grant {
		t.Errorf("the bind's fields decode as %x and %q", decoded.GetConnectionId(), decoded.GetGrant())
	}
}

// The result through a round trip with each status §13.7 lists, at its number and by its name, and the enum exactly
// those seven. A status a later release adds arrives as its own number, which is none of these, so it never reads as
// bound.
func TestTlsChargeBindResultRoundTripsEveryStatus(t *testing.T) {
	statuses := []struct {
		status TlsChargeBindStatus
		number int32
		name   string
	}{
		{status: TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_UNSPECIFIED, number: 0, name: "TLS_CHARGE_BIND_STATUS_UNSPECIFIED"},
		{status: TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND, number: 1, name: "TLS_CHARGE_BIND_STATUS_BOUND"},
		{status: TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BAD_GRANT, number: 2, name: "TLS_CHARGE_BIND_STATUS_BAD_GRANT"},
		{status: TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_OTHER_ENDPOINT, number: 3, name: "TLS_CHARGE_BIND_STATUS_OTHER_ENDPOINT"},
		{status: TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_OUTSIDE_PREFIX, number: 4, name: "TLS_CHARGE_BIND_STATUS_OUTSIDE_PREFIX"},
		{status: TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_REVOKED, number: 5, name: "TLS_CHARGE_BIND_STATUS_REVOKED"},
		{status: TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BALANCE_EMPTY, number: 6, name: "TLS_CHARGE_BIND_STATUS_BALANCE_EMPTY"},
	}
	if len(TlsChargeBindStatus_name) != len(statuses) || len(TlsChargeBindStatus_value) != len(statuses) {
		t.Errorf("the enum has %d names and %d values, want %d", len(TlsChargeBindStatus_name), len(TlsChargeBindStatus_value), len(statuses))
	}
	for _, c := range statuses {
		if int32(c.status) != c.number || c.status.String() != c.name || TlsChargeBindStatus_value[c.name] != c.number {
			t.Errorf("%s is %d named %q, want %d", c.name, int32(c.status), c.status.String(), c.number)
		}
		result := &TlsChargeBindResult{Status: c.status}
		data, err := proto.MarshalOptions{Deterministic: true}.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		// proto3 leaves the zero value off the wire, so an unspecified status is an empty body
		want := []byte{}
		if c.number != 0 {
			want = protowire.AppendTag(want, 1, protowire.VarintType)
			want = protowire.AppendVarint(want, uint64(c.number))
		}
		if !bytes.Equal(data, want) {
			t.Errorf("%s encodes as %x, want %x", c.name, data, want)
		}
		decoded := &TlsChargeBindResult{}
		if err := proto.Unmarshal(data, decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.GetStatus() != c.status || !proto.Equal(decoded, result) {
			t.Errorf("%s decodes as %v", c.name, decoded.GetStatus())
		}
	}
	later := protowire.AppendTag(nil, 1, protowire.VarintType)
	later = protowire.AppendVarint(later, 7)
	decoded := &TlsChargeBindResult{}
	if err := proto.Unmarshal(later, decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.GetStatus() == TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND || int32(decoded.GetStatus()) != 7 {
		t.Errorf("a later status decodes as %v", decoded.GetStatus())
	}
}
