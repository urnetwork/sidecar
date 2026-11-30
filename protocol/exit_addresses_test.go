//go:build !ios_extension

// The exit's own addresses on the wire (exit_addresses.proto, exit_addresses.go; DESIGN-COMPUTE §22.4, QD-1467): the
// RPC's two numbers at §17's service byte, locked, and the rule both ends hold an answer to, each refusal beside the
// answer that passes.

package protocol

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
)

// EXIT_ADDRESSES is 0x1903 and its result the request's value + 1, each its number's only name, and wire_lock.json
// holds both.
func TestExitAddressesWireNumbers(t *testing.T) {
	if MessageType_EXIT_ADDRESSES != 0x1903 || MessageType_EXIT_ADDRESSES_RESULT != MessageType_EXIT_ADDRESSES+1 {
		t.Errorf("the ask's numbers are %#x and %#x", MessageType_EXIT_ADDRESSES, MessageType_EXIT_ADDRESSES_RESULT)
	}
	for _, messageType := range []MessageType{MessageType_EXIT_ADDRESSES, MessageType_EXIT_ADDRESSES_RESULT} {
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
	if locked[0x1903] != "EXIT_ADDRESSES" || locked[0x1904] != "EXIT_ADDRESSES_RESULT" {
		t.Errorf("wire_lock.json holds %q and %q", locked[0x1903], locked[0x1904])
	}
}

// An address as an answer carries it: IPv4 in 4 bytes, a v4-mapped address as its IPv4 address, IPv6 in 16, and none
// for an invalid or zoned address.
func TestExitAddressBytes(t *testing.T) {
	cases := []struct {
		addr netip.Addr
		want []byte
	}{
		{addr: netip.MustParseAddr("203.0.113.7"), want: []byte{203, 0, 113, 7}},
		{addr: netip.MustParseAddr("::ffff:198.51.100.23"), want: []byte{198, 51, 100, 23}},
		{addr: netip.MustParseAddr("2001:db8::23"), want: netip.MustParseAddr("2001:db8::23").AsSlice()},
		{addr: netip.MustParseAddr("fe80::1%en0"), want: nil},
		{addr: netip.Addr{}, want: nil},
	}
	for _, c := range cases {
		if got := ExitAddressBytes(c.addr); !slices.Equal(got, c.want) {
			t.Errorf("%v: %x, want %x", c.addr, got, c.want)
		}
	}
}

// The answer that passes, then each break of the rule alone: a list past its bound, no public address, an address of
// another length, no answer and no limits.
func TestExitAddressesAnswerRule(t *testing.T) {
	settings := &ExitAddressesWireSettings{InterfaceAddressMaxCount: 3, PublicAddressMaxCount: 1}
	answer := func() *ExitAddressesResult {
		return &ExitAddressesResult{
			InterfaceAddresses: [][]byte{
				{198, 51, 100, 23},
				netip.MustParseAddr("::ffff:192.0.2.10").AsSlice(),
				netip.MustParseAddr("2001:db8::23").AsSlice(),
			},
			PublicAddresses: [][]byte{{203, 0, 113, 7}},
		}
	}
	interfaces, public, err := ExitAddressesOf(answer(), settings)
	if err != nil {
		t.Fatal(err)
	}
	wantInterfaces := []netip.Addr{
		netip.MustParseAddr("198.51.100.23"), netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8::23"),
	}
	if !slices.Equal(interfaces, wantInterfaces) || !slices.Equal(public, []netip.Addr{netip.MustParseAddr("203.0.113.7")}) {
		t.Errorf("read %v and %v", interfaces, public)
	}
	if _, _, err := ExitAddressesOf(&ExitAddressesResult{PublicAddresses: [][]byte{{203, 0, 113, 7}}}, settings); err != nil {
		t.Errorf("an exit holding no interface address but its public one: %v", err)
	}

	breaks := []struct {
		name    string
		planted func(result *ExitAddressesResult)
	}{
		{name: "an interface list past its bound", planted: func(result *ExitAddressesResult) {
			result.InterfaceAddresses = append(result.InterfaceAddresses, []byte{192, 0, 2, 11})
		}},
		{name: "no public address", planted: func(result *ExitAddressesResult) {
			result.PublicAddresses = nil
		}},
		{name: "a public list past its bound", planted: func(result *ExitAddressesResult) {
			result.PublicAddresses = append(result.PublicAddresses, []byte{203, 0, 113, 8})
		}},
		{name: "an interface address of five bytes", planted: func(result *ExitAddressesResult) {
			result.InterfaceAddresses[0] = []byte{198, 51, 100, 23, 1}
		}},
		{name: "an empty public address", planted: func(result *ExitAddressesResult) {
			result.PublicAddresses[0] = nil
		}},
	}
	for _, c := range breaks {
		result := answer()
		c.planted(result)
		if _, _, err := ExitAddressesOf(result, settings); !errors.Is(err, ErrExitAddressesInvalid) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if _, _, err := ExitAddressesOf(nil, settings); !errors.Is(err, ErrExitAddressesInvalid) {
		t.Errorf("no answer: %v", err)
	}
	for _, limits := range []*ExitAddressesWireSettings{nil, {InterfaceAddressMaxCount: 3}, {PublicAddressMaxCount: 1}} {
		if _, _, err := ExitAddressesOf(answer(), limits); !errors.Is(err, ErrExitAddressesInvalid) {
			t.Errorf("limits %+v: %v", limits, err)
		}
	}
	if !DefaultExitAddressesWireSettings().Valid() {
		t.Error("the protocol's values do not validate")
	}
}
