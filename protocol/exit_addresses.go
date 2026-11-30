//go:build !ios_extension

// The exit's own addresses' format limits and their rule (DESIGN-COMPUTE §22.4; QD-1467), which an exit's answer and a
// device's check share, so each side's settings carry one ExitAddressesWireSettings and its defaults stay here. A device
// holds every answer to ExitAddressesOf before its egress checks against it, so an answer past a bound, or naming no
// public address, is no answer, and the session it was asked for stays refused.

package protocol

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
)

// The answer's limits that both ends hold alike. Changing one is a protocol change, so a deployment never changes it on
// one side alone.
type ExitAddressesWireSettings struct {
	// The most interface addresses one answer carries: 64, past the addresses of a host with a few dozen interfaces,
	// container bridges and tunnels among them. An exit holding more answers none, since a list it cut would leave
	// some of its own addresses open, and a device takes no answer past it. Positive.
	InterfaceAddressMaxCount int
	// The most public addresses one answer carries: 4, a family's or two. Positive.
	PublicAddressMaxCount int
}

// The protocol's values.
func DefaultExitAddressesWireSettings() *ExitAddressesWireSettings {
	return &ExitAddressesWireSettings{
		InterfaceAddressMaxCount: 64,
		PublicAddressMaxCount:    4,
	}
}

// Whether both limits are positive.
func (self *ExitAddressesWireSettings) Valid() bool {
	return self != nil && 0 < self.InterfaceAddressMaxCount && 0 < self.PublicAddressMaxCount
}

// An answer a device must not take, or an exit must not send.
var ErrExitAddressesInvalid = errors.New("exit addresses invalid")

// An address as an answer carries it: 4 bytes for IPv4, a v4-mapped address as its IPv4 address, or 16 for IPv6; nil
// for an address that is not valid, or carries a zone, which no answer can say.
func ExitAddressBytes(addr netip.Addr) []byte {
	if !addr.IsValid() || addr.Zone() != "" {
		return nil
	}
	return addr.Unmap().AsSlice()
}

// The addresses result carries, held to the rule: each one 4 or 16 bytes, neither list past its bound, and at least one
// public address; a v4-mapped address reads as its IPv4 address. The error says which part, never an address.
func ExitAddressesOf(result *ExitAddressesResult, settings *ExitAddressesWireSettings) (interfaces []netip.Addr, public []netip.Addr, err error) {
	if !settings.Valid() {
		return nil, nil, fmt.Errorf("%w: no limits to hold it to", ErrExitAddressesInvalid)
	}
	if result == nil {
		return nil, nil, fmt.Errorf("%w: none", ErrExitAddressesInvalid)
	}
	if settings.InterfaceAddressMaxCount < len(result.GetInterfaceAddresses()) {
		return nil, nil, fmt.Errorf("%w: %d interface addresses, past %d", ErrExitAddressesInvalid, len(result.GetInterfaceAddresses()), settings.InterfaceAddressMaxCount)
	}
	if len(result.GetPublicAddresses()) == 0 {
		return nil, nil, fmt.Errorf("%w: no public address", ErrExitAddressesInvalid)
	}
	if settings.PublicAddressMaxCount < len(result.GetPublicAddresses()) {
		return nil, nil, fmt.Errorf("%w: %d public addresses, past %d", ErrExitAddressesInvalid, len(result.GetPublicAddresses()), settings.PublicAddressMaxCount)
	}
	read := func(part string, wires [][]byte) ([]netip.Addr, error) {
		addrs := make([]netip.Addr, 0, len(wires))
		for _, wire := range wires {
			if len(wire) != net.IPv4len && len(wire) != net.IPv6len {
				return nil, fmt.Errorf("%w: a %s address of %d bytes", ErrExitAddressesInvalid, part, len(wire))
			}
			addr, ok := netip.AddrFromSlice(wire)
			if !ok {
				return nil, fmt.Errorf("%w: a %s address that does not read", ErrExitAddressesInvalid, part)
			}
			addrs = append(addrs, addr.Unmap())
		}
		return addrs, nil
	}
	if interfaces, err = read("interface", result.GetInterfaceAddresses()); err != nil {
		return nil, nil, err
	}
	if public, err = read("public", result.GetPublicAddresses()); err != nil {
		return nil, nil, err
	}
	return interfaces, public, nil
}
