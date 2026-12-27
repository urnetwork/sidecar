//go:build !ios_extension && !sidecar_http

// §22.4's Address checks and Ports rows (DESIGN-COMPUTE; R-FETCH-5, D-FETCH-4, IC-16; FETCH-M13-01): what the sidecar's
// egress lets a lookup answer and a dial reach, and the codes its refusals name.
//
//	addresses  an address passes only if connect's public check passes it as an auto egress enforces it
//	           (connect.SidecarEgressPublic over the sidecar branch's isPublicUnicast and egressPrivateAddress, the
//	           check an exit applies, not the release line's isPublicUnicastAddr the design cites), so a fetch never
//	           trips an egress's incident report against the person; and beyond it, the network's overlay blocks and
//	           the subnets it routes, and under exits the exit's own addresses. A v4-mapped v6 address is judged as its
//	           v4 address, and so is every prefix and exit address it is compared with. This-network 0.0.0.0/8 and the
//	           reserved 240.0.0.0/4, which connect's list passes and no public host holds, are refused too
//	answers    every answer of one lookup is checked, and one refused address refuses the whole answer: a lookup that
//	           names a private address beside public ones is a rebinding's shape, never a partial pass
//	ports      80, 443, and 1024 and up less the Fetch standard's bad ports, in every mode, and only where a public
//	           exit's static port policy passes TCP to the port (connect.SidecarEgressPortAllowed: its bittorrent ports)
//	names      a name under the network's private suffixes (§12.9's <net>.<root> and its alias zone) is refused before
//	           any lookup leaves
//
// Nothing here reads a clock, dials or resolves. Package functions are safe for concurrent use; an EgressAddressCheck
// is fixed once made.

package sidecar

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/urnetwork/connect"
)

// The codes the egress's refusals name (§22's errors, the callers' tool errors): identifiers.
type SidecarEgressCode string

const (
	// No window can leave this device for the mode asked: no client generation, direct asked, exits with no host dialer,
	// or a window that did not open.
	SidecarEgressCodeUnavailable SidecarEgressCode = "egress_unavailable"
	// Under exits, the exit's own addresses are not known, so its check cannot be made.
	SidecarEgressCodeExitUnknown SidecarEgressCode = "egress_exit_unknown"
	// The network's overlay blocks and routed subnets, or its private names, are not known, so their checks cannot be
	// made.
	SidecarEgressCodeNetworkUnknown SidecarEgressCode = "egress_network_unknown"
	// The egress holds all the sessions it may.
	SidecarEgressCodeBusy SidecarEgressCode = "egress_busy"
	// An address the checks refuse, or a lookup with one among its answers.
	SidecarEgressCodeAddressRefused SidecarEgressCode = "address_refused"
	// A port the port rule refuses.
	SidecarEgressCodePortRefused SidecarEgressCode = "port_refused"
	// A name under the network's private suffixes, or one that is no name.
	SidecarEgressCodeNameRefused SidecarEgressCode = "name_refused"
	// A lookup every resolver answered with no address.
	SidecarEgressCodeNoSuchHost SidecarEgressCode = "no_such_host"
	// A step that did not finish within its bound.
	SidecarEgressCodeTimeout SidecarEgressCode = "timeout"
	// A lookup or dial that failed through the window.
	SidecarEgressCodeUnreachable SidecarEgressCode = "unreachable"
)

// Every refusal the egress answers wraps this, so a caller tells the egress's refusals from its own.
var ErrSidecarEgress = errors.New("sidecar egress")

// Wrapped by the refusal of a lookup in whose time nothing from beyond the exit came: the exit carries nothing, where a
// refusal without it is of an exit that answered and a name that did not resolve.
var ErrSidecarEgressExitSilent = errors.New("nothing beyond the exit answered")

// A refusal of the egress, by its code. Its message names no host, path or address (I-13).
type SidecarEgressError struct {
	Code    SidecarEgressCode
	Message string
	// What caused it, nil for none.
	Err error
}

// The code and the message.
func (self *SidecarEgressError) Error() string {
	if self.Err != nil {
		return fmt.Sprintf("%s: %s: %s: %s", ErrSidecarEgress, self.Code, self.Message, self.Err)
	}
	return fmt.Sprintf("%s: %s: %s", ErrSidecarEgress, self.Code, self.Message)
}

// ErrSidecarEgress, then the cause.
func (self *SidecarEgressError) Unwrap() []error {
	if self.Err != nil {
		return []error{ErrSidecarEgress, self.Err}
	}
	return []error{ErrSidecarEgress}
}

// A refusal of code.
func sidecarEgressRefusal(code SidecarEgressCode, err error, format string, args ...any) *SidecarEgressError {
	return &SidecarEgressError{Code: code, Message: fmt.Sprintf(format, args...), Err: err}
}

// The code of err's egress refusal, empty for an error that is none.
func SidecarEgressCodeOf(err error) SidecarEgressCode {
	if refusal := (*SidecarEgressError)(nil); errors.As(err, &refusal) {
		return refusal.Code
	}
	return ""
}

// The ranges connect's public check passes, or may, that no public host holds, refused beside it: RFC 1122's
// this-network block; RFC 1112's reserved 240.0.0.0/4 with the broadcast address; and what a provider's network answers
// itself, its two anycast services inside 192.0.0.0/24 and Azure's platform address, where a virtual machine finds the
// provider's own services. Facts of the address registry and of Azure's documentation, not tunables.
var egressNoHostPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// §22.4's address checks for one session: connect's public check, and beyond it the network's addresses and, under
// exits, the exit's own. Fixed once made.
type EgressAddressCheck struct {
	// The network's overlay blocks, the one in force and one draining, and the subnets its devices route: the config's
	// bridge ledger, as the sidecar's newest bridge compile holds it.
	NetworkPrefixes []netip.Prefix
	// Under exits, the exit's own addresses; none under auto.
	ExitAddresses []netip.Addr
}

// Nil where addr may be reached, else an address_refused SidecarEgressError saying which rule refused it.
func (self *EgressAddressCheck) Check(addr netip.Addr) error {
	if !addr.IsValid() || addr.Zone() != "" {
		return sidecarEgressRefusal(SidecarEgressCodeAddressRefused, nil, "an invalid or scoped address")
	}
	// a v4-mapped v6 address is its v4 address, for connect's check and every comparison below
	unmapped := addr.Unmap()
	if !connect.SidecarEgressPublic(unmapped) {
		return sidecarEgressRefusal(SidecarEgressCodeAddressRefused, nil, "an address a public exit judges non-public")
	}
	for _, prefix := range egressNoHostPrefixes {
		if prefix.Contains(unmapped) {
			return sidecarEgressRefusal(SidecarEgressCodeAddressRefused, nil, "an address no public host holds")
		}
	}
	if self != nil {
		for _, prefix := range self.NetworkPrefixes {
			if prefix.IsValid() && prefix.Masked().Contains(unmapped) {
				return sidecarEgressRefusal(SidecarEgressCodeAddressRefused, nil, "an address of the network's overlay or a subnet it routes")
			}
			// a prefix written as a v4-mapped v6 prefix still holds its v4 addresses
			if mapped := prefix.Addr(); mapped.Is4In6() && 96 <= prefix.Bits() {
				if netip.PrefixFrom(mapped.Unmap(), prefix.Bits()-96).Masked().Contains(unmapped) {
					return sidecarEgressRefusal(SidecarEgressCodeAddressRefused, nil, "an address of the network's overlay or a subnet it routes")
				}
			}
		}
		for _, exitAddr := range self.ExitAddresses {
			if exitAddr.Unmap() == unmapped {
				return sidecarEgressRefusal(SidecarEgressCodeAddressRefused, nil, "an address of the exit's own")
			}
		}
	}
	return nil
}

// Every answer of one lookup checked, in order with duplicates dropped: all of them, or none and the refusal of the
// first refused. No answer at all is an address_refused refusal too, since there is nothing to dial.
func (self *EgressAddressCheck) CheckAll(addrs []netip.Addr) ([]netip.Addr, error) {
	if len(addrs) == 0 {
		return nil, sidecarEgressRefusal(SidecarEgressCodeAddressRefused, nil, "no address to check")
	}
	checked := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		if err := self.Check(addr); err != nil {
			return nil, err
		}
		if !slices.Contains(checked, addr) {
			checked = append(checked, addr)
		}
	}
	return checked, nil
}

// Whether a dial may take port (§22.4's Ports row): one of settings' EgressLowPorts, or at least EgressPortMin and none
// of EgressBadPorts; and in either case a port a public exit's static policy passes TCP to.
func EgressPortAllowed(port uint16, settings *FetchSettings) bool {
	if settings == nil || port == 0 {
		return false
	}
	allowed := slices.Contains(settings.EgressLowPorts, port) ||
		(settings.EgressPortMin <= port && !slices.Contains(settings.EgressBadPorts, port))
	return allowed && connect.SidecarEgressPortAllowed(int(port))
}

// host as the egress names it: lowercase with no trailing dot, its labels letters, digits, hyphens or underscores of
// one to settings' EgressLabelMaxByteCount bytes, at most EgressNameMaxByteCount in all (RFC 1035 2.3.4, RFC 1123
// 2.1); false for anything else, an address among them. A name a URL carries in Unicode reaches here as its punycode,
// which the fetcher makes.
func egressHostName(host string, settings *FetchSettings) (string, bool) {
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	if name == "" || settings.EgressNameMaxByteCount < len(name) {
		return "", false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return "", false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || settings.EgressLabelMaxByteCount < len(label) || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for _, c := range []byte(label) {
			if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_') {
				return "", false
			}
		}
	}
	return name, true
}

// Whether host, as egressHostName gives it, is one of suffixes or lies under one: the network's private names (§12.9),
// which no lookup through an exit may carry. suffixes are compared lowercase with no trailing dot; an empty one names
// nothing.
func EgressPrivateName(host string, suffixes []string) bool {
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	for _, suffix := range suffixes {
		suffix = strings.ToLower(strings.TrimSuffix(suffix, "."))
		if suffix == "" {
			continue
		}
		if name == suffix || strings.HasSuffix(name, "."+suffix) {
			return true
		}
	}
	return false
}
