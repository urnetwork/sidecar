// What ur's daemon, which runs as the person, may ask of ur-tun-helper, the root program that opens ur tun's tunnel
// (DESIGN.md §17.11.1). Both ends read this one file.
//
//	hello  Hello -> Welcome, and with Open a tunnel's descriptor beside it (SCM_RIGHTS)
//	set    Set -> Done, as often as the tunnel changes: each Set is all that is wanted, never a change to the last
//	end    closing the connection, which takes off all that was set
//
// On Windows the tunnel's packets go over the same connection, both ways (packets.go).
//
// A message is its length, 4 bytes, big-endian, and a JSON object. Anything else ends the connection: a longer message,
// a field this file does not have, or a value that Check refuses. No message names an interface, a gateway, an account,
// a path or a command, and none holds free text.

package tunhelper

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"syscall"
)

const (
	// The protocol of this file. Every later helper and every later ur speak it too, so either end may be older.
	Protocol = 1
	// This helper's number, one more with each change to it, so that ur knows an older one.
	Build = 5
	// The oldest helper that knows which ranges are the network's own. ur opens no tunnel by an older one.
	OldestBuild = 4
	// The first build that accepts tunnel_dns and covers ordinary names.
	BuildTunnelDns = 5
	// The tunnel's MTU, connect's.
	Mtu = 1280

	messageMaxByteCount = 64 * 1024
	headerByteCount     = 4

	// a device's 8, the translator's, and the one that ur gives the tunnel where a family has none
	addressMaxCount = 10
	routeMaxCount   = 1024
	// each network's block, the one that it replaces, and the translator's range
	ownMaxCount  = 32
	zoneMaxCount = 8
	keepMaxCount = 256
)

// Why default traffic is not on the tunnel, in Done. Once it is on, a default route that goes away is no reason: a computer
// between two networks has none, and what it sends then waits in the tunnel for the next one.
const (
	DefaultOn             = "on"
	DefaultNoDefaultRoute = "no_default_route"
	DefaultHalfInUse      = "half_in_use"
	DefaultRefused        = "refused"
)

var (
	sharedSpace   = netip.MustParsePrefix("100.64.0.0/10")
	uniqueLocal   = netip.MustParsePrefix("fd00::/8")
	privateSpace6 = netip.MustParsePrefix("fc00::/7")
	privateSpace  = []netip.Prefix{
		sharedSpace, netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"), uniqueLocal,
	}
)

// The root of the names a helper of this release takes: <label>.ur.network.
const nameRoot = ".ur.network"

// The first message.
type Hello struct {
	Protocol int `json:"protocol"`
	// Whether to open a tunnel. Without, the helper answers and ends, once it took off what a crash left.
	Open bool `json:"open"`
}

// Hello's answer.
type Welcome struct {
	Protocol int `json:"protocol"`
	Build    int `json:"build"`
	// The tunnel's interface, as the system named it. Empty where one was asked for and the system opened none: the
	// helper ends then.
	Device string `json:"device,omitempty"`
	// The system's error number for that, 0 where it gave none.
	Errno int `json:"errno,omitempty"`
	// The helper answers only an ur that URnetwork signed, and this one isn't: nothing was opened, and it ends.
	Refused bool `json:"refused,omitempty"`
}

// All that is wanted of the tunnel.
type Set struct {
	// The tunnel's own addresses.
	Addresses []netip.Addr `json:"addresses"`
	// What goes into the tunnel.
	Routes []netip.Prefix `json:"routes"`
	// The ranges in which the network's own devices have their addresses (own.go).
	Own []netip.Prefix `json:"own,omitempty"`
	// Whose names Resolver answers.
	Zones    []string   `json:"zones"`
	Resolver netip.Addr `json:"resolver"`
	// Whether all other traffic of the computer goes into the tunnel too.
	DefaultTraffic bool `json:"default_traffic"`
	// A daemon that sends ordinary names through the tunnel. Older helpers reject the new field.
	TunnelDns bool `json:"tunnel_dns,omitempty"`
	// Read for older daemons. A host address no longer grants an exception.
	Keep []netip.Addr `json:"keep"`
	// Linux alone: whether the system's resolver searches for hosts on the tunnel's link (17.7.1).
	Mdns bool `json:"mdns,omitempty"`
}

// What a Refusal was about.
const (
	ChangeAddress  = "address"
	ChangeRoute    = "route"
	ChangeWayRound = "way_round"
	ChangeDefault  = "default_route"
	ChangeRule     = "rule"
	ChangeTable    = "table"
	ChangeLink     = "link"
)

// Changes of one kind that the system refused for one reason. It never says which address, range or name.
type Refusal struct {
	What string `json:"what"`
	Ipv6 bool   `json:"ipv6,omitempty"`
	// The system's error number, 0 for none.
	Errno int `json:"errno"`
	Count int `json:"count"`
}

// Set's answer.
type Done struct {
	// How many routes were left to another interface that has them, whole or in part. On macOS also how many of the local
	// network's lead nowhere, since their router's address is in the tunnel.
	LeftCount int `json:"left_count"`
	// How many changes the system refused. The next Set tries them again.
	FailedCount int `json:"failed_count"`
	// Whether each zone resolves by Resolver.
	Names bool `json:"names"`
	// DefaultOn or why not, empty where it was not wanted.
	DefaultTraffic string `json:"default_traffic,omitempty"`
	// Each change that the system refused, also one that DefaultTraffic then took back.
	Refused []Refusal `json:"refused,omitempty"`
}

// Notes that the system refused a change, and why.
func (self *Done) Refuse(what string, ipv6 bool, err error) {
	errno := syscall.Errno(0)
	errors.As(err, &errno)
	refusal := Refusal{What: what, Ipv6: ipv6, Errno: int(errno)}
	for i := range self.Refused {
		if counted := &self.Refused[i]; counted.What == what && counted.Ipv6 == ipv6 && counted.Errno == int(errno) {
			counted.Count += 1
			return
		}
	}
	refusal.Count = 1
	self.Refused = append(self.Refused, refusal)
}

// What the system refused, as a person reads it, "" for nothing: "IPv6's default route, 2: network is unreachable".
func (self *Done) Why() string {
	words := map[string]string{
		ChangeAddress: "address", ChangeRoute: "route", ChangeWayRound: "way round the tunnel", ChangeDefault: "default route",
		ChangeRule: "rule",
	}
	parts := []string{}
	for _, refusal := range self.Refused {
		reason := "for no reason it gave"
		if refusal.Errno != 0 {
			reason = syscall.Errno(refusal.Errno).Error()
		}
		what := words[refusal.What]
		if what == "" {
			what = map[bool]string{false: "the routes didn't read: ", true: "the tunnel's settings didn't go on: "}[refusal.What == ChangeLink]
			parts = append(parts, what+reason)
			continue
		}
		parts = append(parts, fmt.Sprintf("%s's %s, %d: %s", map[bool]string{false: "IPv4", true: "IPv6"}[refusal.Ipv6], what, refusal.Count, reason))
	}
	return strings.Join(parts, "; ")
}

// Whether a route to to, of another interface, carries a part of the computer's default traffic. VPNs split it into halves,
// or into narrower parts that leave out what they don't carry. No network of hosts is as wide, but multicast, which every
// interface has, and a site's private IPv6.
func PartOfDefault(to netip.Prefix) bool {
	return 0 < to.Bits() && to.Bits() < 8 && !to.Addr().IsMulticast() && !privateSpace6.Contains(to.Addr())
}

// The two halves of a range, which win over it, or a single address itself.
func Halves(to netip.Prefix) []netip.Prefix {
	if to.IsSingleIP() {
		return []netip.Prefix{to}
	}
	upper := to.Addr().AsSlice()
	upper[to.Bits()/8] |= 0x80 >> (to.Bits() % 8)
	second, _ := netip.AddrFromSlice(upper)
	return []netip.Prefix{netip.PrefixFrom(to.Addr(), to.Bits()+1), netip.PrefixFrom(second, to.Bits()+1)}
}

func covered(ranges []netip.Prefix, to netip.Prefix) bool {
	return slices.ContainsFunc(ranges, func(one netip.Prefix) bool { return contains(one, to) })
}

func contains(wide netip.Prefix, to netip.Prefix) bool {
	return wide.Bits() <= to.Bits() && wide.Contains(to.Addr())
}

// Whether the tunnel may have address: a private one.
func AddressAllowed(address netip.Addr) bool {
	return slices.ContainsFunc(privateSpace, func(space netip.Prefix) bool { return space.Contains(address) })
}

// Whether the tunnel may carry route: an IPv4 range of a /8 or less that hosts have, or a private IPv6 one of a /48 or
// less. Wider ones go by DefaultTraffic alone.
func RouteAllowed(route netip.Prefix) bool {
	if !route.IsValid() || route != route.Masked() {
		return false
	}
	address := route.Addr()
	if address.Is4() {
		first := address.As4()[0]
		return 8 <= route.Bits() && first != 0 && first < 224 && !address.IsLoopback() && !address.IsLinkLocalUnicast()
	}
	return 48 <= route.Bits() && uniqueLocal.Contains(address)
}

// Whether the tunnel may have zone's names: one label under ur.network, or the reverse zone of a private /16.
func ZoneAllowed(zone string) bool {
	if label, ok := strings.CutSuffix(zone, nameRoot); ok {
		return 0 < len(label) && len(label) <= 63 && label[0] != '-' && label[len(label)-1] != '-' &&
			strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-") == ""
	}
	var second, first uint8
	if count, _ := fmt.Sscanf(zone, "%d.%d.in-addr.arpa", &second, &first); count != 2 {
		return false
	}
	return zone == fmt.Sprintf("%d.%d.in-addr.arpa", second, first) && AddressAllowed(netip.AddrFrom4([4]byte{first, second}))
}

// Refuses a Set that is out of bounds. The helper asks this of every one, whatever ur did.
func (self *Set) Check() error {
	switch {
	case addressMaxCount < len(self.Addresses):
		return errors.New("too many addresses")
	case routeMaxCount < len(self.Routes):
		return errors.New("too many routes")
	case zoneMaxCount < len(self.Zones):
		return errors.New("too many zones")
	case keepMaxCount < len(self.Keep):
		return errors.New("too many addresses to keep")
	case 0 < len(self.Zones) && !AddressAllowed(self.Resolver):
		return errors.New("a resolver that is not private")
	case slices.ContainsFunc(self.Addresses, func(address netip.Addr) bool { return !AddressAllowed(address) }):
		return errors.New("an address that is not private")
	case ownMaxCount < len(self.Own):
		return errors.New("too many ranges of the network's own")
	case slices.ContainsFunc(slices.Concat(self.Routes, self.Own), func(route netip.Prefix) bool { return !RouteAllowed(route) }):
		return errors.New("a route out of bounds")
	case slices.ContainsFunc(self.Zones, func(zone string) bool { return !ZoneAllowed(zone) }):
		return errors.New("a zone out of bounds")
	case slices.ContainsFunc(self.Keep, func(address netip.Addr) bool {
		return !address.IsValid() || address.Is4In6() || address.Zone() != ""
	}):
		return errors.New("an address to keep that is none")
	}
	return nil
}

// A message as it is written.
func Encode(message any) ([]byte, error) {
	body, err := json.Marshal(message)
	if err != nil {
		return nil, err
	}
	if messageMaxByteCount < len(body) {
		return nil, errors.New("a message too long")
	}
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...), nil
}

// Reads one message. io.EOF is the other end's close between two messages.
func Read(reader io.Reader, message any) error {
	header := [headerByteCount]byte{}
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return err
	}
	byteCount := binary.BigEndian.Uint32(header[:])
	if messageMaxByteCount < byteCount {
		return errors.New("a message too long")
	}
	body := make([]byte, byteCount)
	if _, err := io.ReadFull(reader, body); err != nil {
		return errors.New("a message cut short")
	}
	return Decode(body, message)
}

// Reads a message's bytes, all of them.
func Decode(body []byte, message any) error {
	// Decoding null into a struct succeeds with an unchanged value. A zero Set removes everything.
	if trimmed := bytes.TrimLeft(body, " \t\r\n"); len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("expected a message object")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(message); err != nil {
		return errors.New("a message that does not read")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("a message with more behind it")
	}
	return nil
}
