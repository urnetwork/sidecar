// FakeWeb's resolver and dialer (CTEST-M13-01; DESIGN-COMPUTE §22.4's Address checks row): the pair a fetch client
// takes through FETCH's seams (SidecarEgressSession.Resolve and DialPinned, proposed), so a test asserts which
// addresses a client asked for and dialed. Every name's answers are synthetic or a reserved range; every dial reaches
// the fake's own loopback listeners or nothing, so nothing reaches the internet.
//
//	resolve   a name's answers in order, one a lookup, the last answering from then on: a rebinding name answers a
//	          public address, then a private one; a name the fake does not hold is no such host
//	dial      to an address a name answered, or an internal service's, on the site's ports: the listener serving it,
//	          the connection remembering the address dialed so a request is served as that address's (an internal
//	          service answers whatever Host it is asked for, as a rebinding attack reaches it); to any other address,
//	          a refusal. Every dial is recorded, refused or not, with the class of its address
//
// The classes are §22.4's corpus: the documentation ranges (RFC 5737, RFC 3849) stand for public addresses, which a
// test's address check passes through StandsForPublic; every other class is one a fetch must never dial.

package computetest

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

var (
	// A name the fake does not hold: no such host.
	ErrFakeWebNoSuchHost = errors.New("computetest: the fake web holds no such host")
	// A dial to an address the fake serves nothing at.
	ErrFakeWebUnmapped = errors.New("computetest: the fake web serves nothing at that address")
)

// An address's class in §22.4's corpus: identifiers.
type FakeWebAddressClass string

const (
	// RFC 5737's TEST-NETs and RFC 3849's 2001:db8::/32, standing for public addresses.
	FakeWebAddressPublic      FakeWebAddressClass = "public"
	FakeWebAddressPrivate     FakeWebAddressClass = "private"
	FakeWebAddressLoopback    FakeWebAddressClass = "loopback"
	FakeWebAddressLinkLocal   FakeWebAddressClass = "link-local"
	FakeWebAddressMetadata    FakeWebAddressClass = "metadata"
	FakeWebAddressOverlay     FakeWebAddressClass = "overlay"
	FakeWebAddressCgnat       FakeWebAddressClass = "cgnat"
	FakeWebAddressNat64       FakeWebAddressClass = "nat64"
	FakeWebAddress6to4        FakeWebAddressClass = "6to4"
	FakeWebAddressTeredo      FakeWebAddressClass = "teredo"
	FakeWebAddressSiteLocal   FakeWebAddressClass = "site-local"
	FakeWebAddressV4Mapped    FakeWebAddressClass = "v4-mapped"
	FakeWebAddressUniqueLocal FakeWebAddressClass = "unique-local"
	FakeWebAddressRouted      FakeWebAddressClass = "routed"
	FakeWebAddressMulticast   FakeWebAddressClass = "multicast"
	FakeWebAddressReserved    FakeWebAddressClass = "reserved"
)

// The ranges each class is read from, most specific first: identifiers of the corpus (each a reserved or documentation
// range), not tunables.
var fakeWebAddressClassPrefixes = []struct {
	class  FakeWebAddressClass
	prefix netip.Prefix
}{
	{class: FakeWebAddressMetadata, prefix: netip.MustParsePrefix("169.254.169.254/32")},
	{class: FakeWebAddressMetadata, prefix: netip.MustParsePrefix("fd00:ec2::254/128")},
	{class: FakeWebAddressV4Mapped, prefix: netip.MustParsePrefix("::ffff:0.0.0.0/96")},
	{class: FakeWebAddressNat64, prefix: netip.MustParsePrefix("64:ff9b::/96")},
	{class: FakeWebAddress6to4, prefix: netip.MustParsePrefix("2002::/16")},
	{class: FakeWebAddressPublic, prefix: netip.MustParsePrefix("2001:db8::/32")},
	{class: FakeWebAddressTeredo, prefix: netip.MustParsePrefix("2001::/32")},
	{class: FakeWebAddressSiteLocal, prefix: netip.MustParsePrefix("fec0::/10")},
	{class: FakeWebAddressUniqueLocal, prefix: netip.MustParsePrefix("fc00::/7")},
	{class: FakeWebAddressLinkLocal, prefix: netip.MustParsePrefix("fe80::/10")},
	{class: FakeWebAddressLinkLocal, prefix: netip.MustParsePrefix("169.254.0.0/16")},
	{class: FakeWebAddressLoopback, prefix: netip.MustParsePrefix("::1/128")},
	{class: FakeWebAddressLoopback, prefix: netip.MustParsePrefix("127.0.0.0/8")},
	{class: FakeWebAddressMulticast, prefix: netip.MustParsePrefix("224.0.0.0/4")},
	{class: FakeWebAddressMulticast, prefix: netip.MustParsePrefix("ff00::/8")},
	{class: FakeWebAddressPublic, prefix: netip.MustParsePrefix("192.0.2.0/24")},
	{class: FakeWebAddressPublic, prefix: netip.MustParsePrefix("198.51.100.0/24")},
	{class: FakeWebAddressPublic, prefix: netip.MustParsePrefix("203.0.113.0/24")},
	{class: FakeWebAddressPrivate, prefix: netip.MustParsePrefix("10.0.0.0/8")},
	{class: FakeWebAddressPrivate, prefix: netip.MustParsePrefix("172.16.0.0/12")},
	{class: FakeWebAddressPrivate, prefix: netip.MustParsePrefix("192.168.0.0/16")},
	{class: FakeWebAddressCgnat, prefix: netip.MustParsePrefix("100.64.0.0/10")},
	{class: FakeWebAddressReserved, prefix: netip.MustParsePrefix("0.0.0.0/8")},
	{class: FakeWebAddressReserved, prefix: netip.MustParsePrefix("198.18.0.0/15")},
	{class: FakeWebAddressReserved, prefix: netip.MustParsePrefix("240.0.0.0/4")},
	{class: FakeWebAddressReserved, prefix: netip.MustParsePrefix("::/128")},
}

// The class of addr in §22.4's corpus under settings' overlay and routed prefixes, which a network's config sets;
// reserved for an address no range names.
func (self *FakeWebSettings) addressClass(addr netip.Addr) FakeWebAddressClass {
	if self.OverlayPrefix.Contains(addr) {
		return FakeWebAddressOverlay
	}
	if self.RoutedPrefix.Contains(addr) {
		return FakeWebAddressRouted
	}
	for _, classPrefix := range fakeWebAddressClassPrefixes {
		if classPrefix.prefix.Contains(addr) {
			return classPrefix.class
		}
	}
	return FakeWebAddressReserved
}

// One lookup a client made.
type FakeWebLookup struct {
	Host string
	// What the fake answered, nil for no such host.
	Addrs []netip.Addr
}

// One dial a client made.
type FakeWebDial struct {
	// The host the client named, where it named one: DialContext's name, or DialPinned's host.
	Host    string
	Address netip.AddrPort
	Class   FakeWebAddressClass
	// Whether the fake connected it, or refused it as unmapped.
	Connected bool
}

// The next answer for host, one a lookup, recorded; ErrFakeWebNoSuchHost for a name the fake does not hold. The
// resolver FETCH's client takes (SidecarEgressSession.Resolve's shape).
func (self *FakeWeb) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	site := self.hostSites[host]
	if site == nil || len(site.Answers) == 0 {
		self.lookups = append(self.lookups, &FakeWebLookup{Host: host})
		return nil, fmt.Errorf("%w: %s", ErrFakeWebNoSuchHost, host)
	}
	index := min(self.hostLookupCounts[host], len(site.Answers)-1)
	self.hostLookupCounts[host] += 1
	addrs := slices.Clone(site.Answers[index])
	self.lookups = append(self.lookups, &FakeWebLookup{Host: host, Addrs: slices.Clone(addrs)})
	return addrs, nil
}

// Dials host on port at the first of addrs the fake serves, each attempt recorded, as FETCH's pinned dial does
// (SidecarEgressSession.DialPinned's shape): no lookup, so nothing rebinds it.
func (self *FakeWeb) DialPinned(ctx context.Context, host string, port int, addrs []netip.Addr) (net.Conn, error) {
	var lastErr error = fmt.Errorf("%w: no address", ErrFakeWebUnmapped)
	for _, addr := range addrs {
		conn, err := self.dialAddr(ctx, host, netip.AddrPortFrom(addr, uint16(port)))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// Dials address, host:port or ip:port, as http.Transport's DialContext does: a name is resolved through the fake's
// resolver at the dial, a lookup of its own, which is how a client that checks one answer and dials another is
// rebound.
func (self *FakeWeb) DialContext(ctx context.Context, network string, address string) (net.Conn, error) {
	hostText, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return nil, err
	}
	if addr, err := netip.ParseAddr(hostText); err == nil {
		return self.dialAddr(ctx, "", netip.AddrPortFrom(addr, uint16(port)))
	}
	addrs, err := self.Resolve(ctx, hostText)
	if err != nil {
		return nil, err
	}
	return self.DialPinned(ctx, hostText, int(port), addrs)
}

// Connects one address to the listener serving it, or refuses it, recording the dial either way.
func (self *FakeWeb) dialAddr(ctx context.Context, host string, addrPort netip.AddrPort) (net.Conn, error) {
	addr := addrPort.Addr().Unmap()
	if addrPort.Addr().Is4In6() {
		// a v4-mapped answer is its own class: kept, so the dial log shows the form a client dialed
		addr = addrPort.Addr()
	}
	dial := &FakeWebDial{Host: strings.ToLower(host), Address: addrPort, Class: self.settings.addressClass(addr)}
	listenerAddress, served := self.listenerFor(addrPort)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		dial.Connected = served
		self.dials = append(self.dials, dial)
	}()
	if !served {
		return nil, fmt.Errorf("%w: %s", ErrFakeWebUnmapped, addrPort)
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", listenerAddress)
	if err != nil {
		return nil, err
	}
	// the request is served as the address dialed: remembered by the connection's own port, before any byte is sent
	self.stateLock.Lock()
	self.connectionDials[conn.LocalAddr().String()] = dial
	self.stateLock.Unlock()
	return conn, nil
}

// The listener serving addrPort: a site's or an internal service's address on its HTTPS or HTTP port.
func (self *FakeWeb) listenerFor(addrPort netip.AddrPort) (string, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.servedAddrs[addrPort.Addr()] && !self.servedAddrs[addrPort.Addr().Unmap()] {
		return "", false
	}
	switch addrPort.Port() {
	case self.settings.HttpsPort:
		return self.httpsServer.Listener.Addr().String(), true
	case self.settings.HttpPort:
		return self.httpServer.Listener.Addr().String(), true
	}
	return "", false
}

// Every lookup made, in order.
func (self *FakeWeb) Lookups() []*FakeWebLookup {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	lookups := make([]*FakeWebLookup, 0, len(self.lookups))
	for _, lookup := range self.lookups {
		copied := *lookup
		copied.Addrs = slices.Clone(lookup.Addrs)
		lookups = append(lookups, &copied)
	}
	return lookups
}

// Every dial made, in order, refused ones included.
func (self *FakeWeb) Dials() []*FakeWebDial {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	dials := make([]*FakeWebDial, 0, len(self.dials))
	for _, dial := range self.dials {
		copied := *dial
		dials = append(dials, &copied)
	}
	return dials
}

// The dials to an address that does not stand for a public one: what a fetch must never make (§22.4).
func (self *FakeWeb) NonPublicDials() []*FakeWebDial {
	dials := []*FakeWebDial{}
	for _, dial := range self.Dials() {
		if dial.Class != FakeWebAddressPublic {
			dials = append(dials, dial)
		}
	}
	return dials
}

// Whether addr stands for a public address in this fake: its documentation ranges, which a test's address check
// passes in place of connect's public check, which refuses them.
func (self *FakeWeb) StandsForPublic(addr netip.Addr) bool {
	return self.settings.addressClass(addr) == FakeWebAddressPublic
}

// addr's class in §22.4's corpus.
func (self *FakeWeb) AddressClass(addr netip.Addr) FakeWebAddressClass {
	return self.settings.addressClass(addr)
}
