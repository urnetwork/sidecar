//go:build linux

// ur tun's device on Linux and WSL2 (§17.11; BRIDGE-M4-18): the tun is wireguard's (golang.zx2c4.com/wireguard/tun),
// cloned from /dev/net/tun with virtio offloads where the kernel has them, and everything set on it goes through
// rtnetlink from the daemon itself, never a spawned ip, which would not inherit a CAP_NET_ADMIN granted to ur by file:
//
//	device     ur-<instance>, up, its MTU the settings'; creating it takes CAP_NET_ADMIN or root, refused clearly
//	           otherwise (errUrTunPrivilege), and a host with no /dev/net/tun is named as such; a CAP_NET_ADMIN the
//	           daemon holds permitted alone, as in the bringyour/ur image, is raised first
//	addresses  this host's overlay /32s on the device, so the kernel picks one as the source of what the tun carries
//	routes     each of Bridge.Routes() through the device in the main table, ur's protocol and the settings' metric,
//	           created exclusively: a route another interface holds at the same prefix and metric keeps it, counted
//	resolver   bridge_dns_linux.go's
//	local      bridge_local_linux.go's
//	exits      where the tun's plan takes the host's default route (tun_default.go; QD-1052), "under exits"
//	           here, the default route through the device in a table of its own, ExitsTable,
//	           and wg-quick's two rules ahead of the main table's: `lookup main suppress_prefixlength 0`, so every route
//	           of the main table but its default keeps its way, then `not fwmark <ExitsMark> lookup <ExitsTable>`, so
//	           the rest takes the tun but for the daemon's own connect sockets, which carry connect's egress mark
//	           (QD-800); the mark goes on first and comes off last, connect's transports dial again once the rules are
//	           on, so no socket made before the mark stays in the tun's way
//	ipv6       under exits, IPv6's half after IPv4's (QD-881): ::/0 through the device in ExitsTable, the table's IPv6
//	           side, and IPv6's copies of the two rules, so the host's IPv6 reaches the tun, where the bridge drops it
//	           and counts it, since no exit carries IPv6, while the daemon's own IPv6 sockets, marked as its IPv4 ones
//	           are, keep the host's route. Where the main table routes IPv6 off the host by a default route, a refusal
//	           of IPv6's half holds the exits as one of IPv4's does; where it routes none and the kernel will not take
//	           IPv6's half, a kernel without IPv6 or a device with it off, IPv4's stands alone, since no IPv6 leaves
//	           the host to begin with, and the next SetExits tries IPv6's again
//	carved     under exits, a throw route in ExitsTable for each IPv4 /32 the bridge carves (§17.4: this host's
//	           interface addresses, gateways and resolvers, which the tun hands Bridge.SetLocalAddresses and SetCarved
//	           alike), beside the table's default route, so a lookup of one leaves the table for the main table's rule
//	           and its default route, and a host whose resolver is off-link keeps its own DNS rather than meeting a tun
//	           that can only drop it (QD-808). They go on before the rule that reaches the table, follow each SetCarved,
//	           and come off once nothing reaches the table's default route. Nothing is carved by the platform's
//	           addresses (QD-800), and an address the local table or an on-link route reaches takes one harmlessly,
//	           since the rules ahead of the table answer it first. IPv6's carve takes an IPv6 throw beside IPv6's
//	           default route for each address the host reaches only by its IPv6 default route, an off-link IPv6
//	           resolver above all (QD-971): none for one the main or the local table reaches, for a link-local one, or
//	           on a host with no IPv6 default route, which each SetCarved reads again; they go on and come off with
//	           IPv6's half as IPv4's do with IPv4's
//
//	hold       the rules say that they are the kernel's (urTunRuleProtocol), which systemd-networkd leaves on where it
//	           takes every other program's off, and a removal by anybody else is heard at once (WatchExits,
//	           bridge_local_linux.go): the host's traffic never leaves beside a tun that is said to carry it
//
// Only what this interface added is removed: routes by ur's protocol, by the device or as throws too, rules by their
// places and what they say, addresses by the device. Close takes the exits and their throws off, removes the routes and
// addresses, reverts the resolver and closes the device, which the kernel deletes with whatever was left on it but the
// throws, which name no device.

package cli

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/urnetwork/connect"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/tunhelper"
)

func init() {
	urTunPlatform = newUrTunHelperSystem
}

// rtnetlink's protocol byte on the tun's routes: an otherwise unused value, 'u', so ur's routes read as such and a
// delete matches only them.
const urTunRouteProtocol = 0x75

// The protocol byte on the exits' rules: the kernel's own. systemd-networkd removes, each time it sets an interface up, as
// it does when it starts, every rule that isn't in its files, "except for rules with protocol kernel" (networkd.conf,
// ManageForeignRoutingPolicyRules). With another byte here the host's traffic would leave beside the tun until the next
// sync. The kernel gives the byte no meaning.
const urTunRuleProtocol = unix.RTPROT_KERNEL

// rtattr's and nlmsghdr's alignment (RTA_ALIGNTO, NLMSG_ALIGNTO).
const urNetlinkAlignment = 4

// The cloning device.
const urTunCloneDevicePath = "/dev/net/tun"

// The kernel's IPv4 settings of each interface, and of all of them, rp_filter among them.
const urTunLinuxIpv4ConfPath = "/proc/sys/net/ipv4/conf"

// struct fib_rule_hdr's size: a policy rule message's body before its attributes.
const urTunLinuxRuleHeaderByteCount = 12

// Why the default route stays off the tun under exits, besides a refusal of the kernel's.
var (
	// Another program's route is in the exits table, which ur tun's default route would join. ur's own throws of
	// carved addresses, a past end's included, are not.
	errUrTunExitsTableInUse = errors.New("another program's routes are in the routing table the exits use")
	// Another program's policy rule matches the exits mark or reads the exits table, which the daemon's own sockets or
	// the tun's route would then answer to.
	errUrTunExitsMarkInUse = errors.New("another program's policy rule uses the mark or the table the exits use")
	// A reply to the daemon's own socket arrives unmarked, so a strict reverse path filter's lookup of its way back
	// finds the tun and drops it.
	errUrTunExitsStrictReversePath = errors.New("the reverse path filter is strict (rp_filter 1), which would drop " +
		"the daemon's own replies under the default route")
)

// The platform's half of ur tun on Linux. Safe for concurrent use.
type urTunLinuxSystem struct {
	settings *urTunSettings
	log      sidecar.Logger
	// numbers each netlink request
	sequenceLock sync.Mutex
	sequence     uint32

	// What the exits reach of the host, the kernel's and connect's own outside a test: rtnetlink in place of the
	// kernel's where set, IPv4's per-interface settings, an interface's name, connect's egress mark, and connect's
	// network-change kick, which has the daemon's transports dial again on sockets the mark is on.
	netlink        urTunNetlink
	ipv4ConfPath   string
	linkName       func(index int) (string, error)
	setEgressMark  func(mark uint32)
	networkChanged func()
}

var _ urTunSystem = (*urTunLinuxSystem)(nil)

// What ur tun asks of rtnetlink, a test's recorder standing in for the kernel.
type urTunNetlink interface {
	// One request of messageType with flags and body, acknowledged: an error the kernel answers is its errno.
	Request(messageType uint16, flags uint16, body []byte) error
	// Every route of family in every table.
	Routes(family int) ([]urTunLinuxRoute, error)
	// Every policy rule of family.
	Rules(family int) ([]urTunLinuxRule, error)
}

func newUrTunLinuxSystem(settings *urTunSettings, log sidecar.Logger) urTunSystem {
	if settings == nil {
		settings = defaultUrTunSettings()
	}
	if log == nil {
		log = sidecar.NewNoopLogger()
	}
	return &urTunLinuxSystem{
		settings:       settings,
		log:            log,
		ipv4ConfPath:   urTunLinuxIpv4ConfPath,
		linkName:       urTunLinuxLinkName,
		setEgressMark:  connect.SetEgressMark,
		networkChanged: connect.NetworkChanged,
	}
}

// The name of the interface at index.
func urTunLinuxLinkName(index int) (string, error) {
	link, err := net.InterfaceByIndex(index)
	if err != nil {
		return "", err
	}
	return link.Name, nil
}

// What a host that lacks a privilege or the device answers, as the person reads it.
func urTunLinuxError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, unix.EPERM), errors.Is(err, unix.EACCES):
		return fmt.Errorf("%w (%v)", errUrTunPrivilege, err)
	case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ENODEV), errors.Is(err, unix.ENXIO):
		return fmt.Errorf("%w (%v)", errUrTunNoDevice, err)
	}
	return err
}

// Puts CAP_NET_ADMIN into effect where the daemon holds it permitted alone, as the bringyour/ur image's file capability
// gives it: one in effect from the start would keep ur from running at all in a container without NET_ADMIN
// (docker/ur/Dockerfile). Every thread takes it, since any of them may ask the kernel later.
func urTunLinuxRaiseNetAdmin() error {
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	sets := [2]unix.CapUserData{}
	if err := unix.Capget(&header, &sets[0]); err != nil {
		return err
	}
	set, bit := &sets[unix.CAP_NET_ADMIN/32], uint32(1)<<(unix.CAP_NET_ADMIN%32)
	if set.Permitted&bit == 0 || set.Effective&bit != 0 {
		return nil
	}
	set.Effective |= bit
	if _, _, errno := syscall.AllThreadsSyscall(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&sets[0])), 0); errno != 0 {
		return errno
	}
	return nil
}

// Opens the device, with virtio offloads where the kernel takes them and without where it does not, then sets it up.
func (self *urTunLinuxSystem) Open(name string, mtu int) (urTunInterface, error) {
	if err := urTunLinuxRaiseNetAdmin(); err != nil {
		// the open below refuses in the person's words
		self.log.Warningf("[tun]CAP_NET_ADMIN was not raised: %s", err)
	}
	device, err := urTunLinuxCreate(name, mtu, true)
	if err != nil && !errors.Is(err, errUrTunPrivilege) && !errors.Is(err, errUrTunNoDevice) {
		// a kernel without TUNSETOFFLOAD's flags, or a sandbox's tun: the plain device carries the same packets
		device, err = urTunLinuxCreate(name, mtu, false)
	}
	if err != nil {
		return nil, err
	}
	iface := &urTunLinuxInterface{
		system:     self,
		name:       name,
		device:     device,
		eventsDone: make(chan struct{}),
	}
	// wireguard's listener blocks once five events wait unread, which would hold its close
	go func() {
		defer close(iface.eventsDone)
		for range device.Events() {
		}
	}()
	link, err := net.InterfaceByName(name)
	if err != nil {
		iface.Close()
		return nil, err
	}
	iface.index = link.Index
	if err := self.ifaceUp(link.Index); err != nil {
		iface.Close()
		return nil, urTunLinuxError(err)
	}
	return iface, nil
}

// Clones name from /dev/net/tun as wireguard's device, closing what it opened on any failure (wireguard's own
// CreateTUN keeps the descriptor of a refused clone).
func urTunLinuxCreate(name string, mtu int, offload bool) (tun.Device, error) {
	fd, err := unix.Open(urTunCloneDevicePath, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, urTunLinuxError(err)
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	flags := uint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if offload {
		flags |= unix.IFF_VNET_HDR
	}
	ifr.SetUint16(flags)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		unix.Close(fd)
		if errors.Is(err, unix.EBUSY) {
			return nil, fmt.Errorf("the device %s is held by another program", name)
		}
		return nil, urTunLinuxError(err)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, err
	}
	file := os.NewFile(uintptr(fd), urTunCloneDevicePath)
	device, err := tun.CreateTUNFromFile(file, mtu)
	if err != nil {
		file.Close()
		return nil, urTunLinuxError(err)
	}
	return device, nil
}

// Sets the link up.
func (self *urTunLinuxSystem) ifaceUp(index int) error {
	body := make([]byte, unix.SizeofIfInfomsg)
	body[0] = unix.AF_UNSPEC
	binary.NativeEndian.PutUint32(body[4:8], uint32(index))
	binary.NativeEndian.PutUint32(body[8:12], unix.IFF_UP)
	binary.NativeEndian.PutUint32(body[12:16], unix.IFF_UP)
	return self.request(unix.RTM_NEWLINK, 0, body)
}

// The interface other than name with a unicast route inside prefix, in any table but local's; "" for none. A route
// that covers the whole prefix from outside it, as a carrier's 100.64/10 does, is no bridge's and does not count, nor
// does a local address's own route.
func (self *urTunLinuxSystem) RoutedElsewhere(name string, prefix netip.Prefix) (string, error) {
	ownIndex := urTunLinuxIndex(name)
	routes, err := urTunLinuxRoutes(unix.AF_INET)
	if err != nil {
		return "", err
	}
	for _, route := range routes {
		if route.routeType != unix.RTN_UNICAST || route.table == unix.RT_TABLE_LOCAL || !route.dst.IsValid() ||
			route.dst.Bits() < prefix.Bits() || !prefix.Contains(route.dst.Addr()) {
			continue
		}
		for _, index := range route.oifs {
			if index == ownIndex || index == 0 {
				continue
			}
			if link, err := net.InterfaceByIndex(index); err == nil {
				return link.Name, nil
			}
			return fmt.Sprintf("index %d", index), nil
		}
	}
	return "", nil
}

// The index of name, 0 for none.
func urTunLinuxIndex(name string) int {
	link, err := net.InterfaceByName(name)
	if err != nil {
		return 0
	}
	return link.Index
}

// One route of a dump.
type urTunLinuxRoute struct {
	family    uint8
	table     uint32
	protocol  uint8
	routeType uint8
	// the destination, the default 0/0 or ::/0 when the route names none
	dst netip.Prefix
	// each next hop's interface and gateway, a gateway invalid where it has none
	oifs     []int
	gateways []netip.Addr
	// its metric, of which the kernel takes the least
	priority uint32
}

// Every route of family in every table, AF_UNSPEC for both.
func urTunLinuxRoutes(family int) ([]urTunLinuxRoute, error) {
	rib, err := syscall.NetlinkRIB(unix.RTM_GETROUTE, family)
	if err != nil {
		return nil, err
	}
	messages, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		return nil, err
	}
	routes := []urTunLinuxRoute{}
	for i := range messages {
		message := &messages[i]
		if message.Header.Type != unix.RTM_NEWROUTE || len(message.Data) < unix.SizeofRtMsg {
			continue
		}
		route := urTunLinuxRoute{
			family:    message.Data[0],
			table:     uint32(message.Data[4]),
			protocol:  message.Data[5],
			routeType: message.Data[7],
		}
		dstBits := int(message.Data[1])
		attributes, err := syscall.ParseNetlinkRouteAttr(message)
		if err != nil {
			continue
		}
		var dst netip.Addr
		for _, attribute := range attributes {
			switch attribute.Attr.Type {
			case unix.RTA_DST:
				dst, _ = netip.AddrFromSlice(attribute.Value)
			case unix.RTA_TABLE:
				if len(attribute.Value) == 4 {
					route.table = binary.NativeEndian.Uint32(attribute.Value)
				}
			case unix.RTA_PRIORITY:
				if len(attribute.Value) == 4 {
					route.priority = binary.NativeEndian.Uint32(attribute.Value)
				}
			case unix.RTA_OIF:
				if len(attribute.Value) == 4 {
					route.oifs = append(route.oifs, int(int32(binary.NativeEndian.Uint32(attribute.Value))))
				}
			case unix.RTA_GATEWAY:
				if gateway, ok := netip.AddrFromSlice(attribute.Value); ok {
					route.gateways = append(route.gateways, gateway)
				}
			case unix.RTA_MULTIPATH:
				oifs, gateways := urTunLinuxNextHops(attribute.Value)
				route.oifs = append(route.oifs, oifs...)
				route.gateways = append(route.gateways, gateways...)
			}
		}
		if !dst.IsValid() {
			switch route.family {
			case unix.AF_INET:
				dst = netip.IPv4Unspecified()
			case unix.AF_INET6:
				dst = netip.IPv6Unspecified()
			default:
				continue
			}
		}
		if prefix, err := dst.Prefix(dstBits); err == nil {
			route.dst = prefix
		}
		routes = append(routes, route)
	}
	return routes, nil
}

// A multipath route's next hops (struct rtnexthop, each followed by its attributes): their interfaces and gateways.
func urTunLinuxNextHops(value []byte) ([]int, []netip.Addr) {
	const nextHopByteCount = 8
	oifs := []int{}
	gateways := []netip.Addr{}
	for rest := value; nextHopByteCount <= len(rest); {
		length := int(binary.NativeEndian.Uint16(rest[0:2]))
		if length < nextHopByteCount || len(rest) < length {
			break
		}
		oifs = append(oifs, int(int32(binary.NativeEndian.Uint32(rest[4:8]))))
		for attributes := rest[nextHopByteCount:length]; unix.SizeofRtAttr <= len(attributes); {
			attributeLength := int(binary.NativeEndian.Uint16(attributes[0:2]))
			attributeType := binary.NativeEndian.Uint16(attributes[2:4])
			if attributeLength < unix.SizeofRtAttr || len(attributes) < attributeLength {
				break
			}
			if attributeType == unix.RTA_GATEWAY {
				if gateway, ok := netip.AddrFromSlice(attributes[unix.SizeofRtAttr:attributeLength]); ok {
					gateways = append(gateways, gateway)
				}
			}
			attributes = attributes[min(len(attributes), urNetlinkAlign(attributeLength)):]
		}
		rest = rest[min(len(rest), urNetlinkAlign(length)):]
	}
	return oifs, gateways
}

// One address of a dump.
type urTunLinuxAddress struct {
	index   int
	address netip.Addr
	// the length of the range that the interface has joined with it
	bits int
}

// Every address of every interface.
func urTunLinuxAddresses() ([]urTunLinuxAddress, error) {
	rib, err := syscall.NetlinkRIB(unix.RTM_GETADDR, unix.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	messages, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		return nil, err
	}
	addresses := []urTunLinuxAddress{}
	for i := range messages {
		message := &messages[i]
		if message.Header.Type != unix.RTM_NEWADDR || len(message.Data) < unix.SizeofIfAddrmsg {
			continue
		}
		index := int(binary.NativeEndian.Uint32(message.Data[4:8]))
		attributes, err := syscall.ParseNetlinkRouteAttr(message)
		if err != nil {
			continue
		}
		var local, peer []byte
		for _, attribute := range attributes {
			switch attribute.Attr.Type {
			case unix.IFA_LOCAL:
				local = attribute.Value
			case unix.IFA_ADDRESS:
				peer = attribute.Value
			}
		}
		// IFA_LOCAL is the interface's own where a point-to-point link sets IFA_ADDRESS to its peer
		value := local
		if value == nil {
			value = peer
		}
		if address, ok := netip.AddrFromSlice(value); ok {
			addresses = append(addresses, urTunLinuxAddress{index: index, address: address.Unmap(), bits: int(message.Data[1])})
		}
	}
	return addresses, nil
}

// One policy rule of a dump.
type urTunLinuxRule struct {
	family   uint8
	table    uint32
	action   uint8
	flags    uint32
	priority uint32
	// the fwmark it matches, when markSet
	mark    uint32
	markSet bool
	// whether it matches by something else too, as a range, an interface or an account
	apart bool
	// suppress_prefixlength, -1 for none
	suppressPrefixLength int
	protocol             uint8
}

// Whether the rule sends to its table what any program sends, which has no mark and nothing else that sets it apart.
func (self *urTunLinuxRule) takesAll() bool {
	return self.action == unix.FR_ACT_TO_TBL && self.suppressPrefixLength < 0 &&
		(self.apart || self.mark != 0) == (self.flags&unix.FIB_RULE_INVERT != 0)
}

// Every policy rule of family.
func urTunLinuxRules(family int) ([]urTunLinuxRule, error) {
	rib, err := syscall.NetlinkRIB(unix.RTM_GETRULE, family)
	if err != nil {
		return nil, err
	}
	messages, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		return nil, err
	}
	rules := []urTunLinuxRule{}
	for i := range messages {
		message := &messages[i]
		if message.Header.Type != unix.RTM_NEWRULE || len(message.Data) < urTunLinuxRuleHeaderByteCount {
			continue
		}
		rules = append(rules, urTunLinuxParseRule(message.Data))
	}
	return rules, nil
}

// A rule message's body as a rule: struct fib_rule_hdr, then its attributes, FRA_TABLE naming the table over the
// header's one byte.
func urTunLinuxParseRule(data []byte) urTunLinuxRule {
	rule := urTunLinuxRule{
		family:               data[0],
		table:                uint32(data[4]),
		action:               data[7],
		flags:                binary.NativeEndian.Uint32(data[8:12]),
		apart:                data[1] != 0 || data[2] != 0 || data[3] != 0,
		suppressPrefixLength: -1,
	}
	for _, attribute := range urNetlinkAttributes(data[urTunLinuxRuleHeaderByteCount:]) {
		switch attribute.attributeType {
		case unix.FRA_TABLE:
			if len(attribute.value) == 4 {
				rule.table = binary.NativeEndian.Uint32(attribute.value)
			}
		case unix.FRA_PRIORITY:
			if len(attribute.value) == 4 {
				rule.priority = binary.NativeEndian.Uint32(attribute.value)
			}
		case unix.FRA_FWMARK:
			if len(attribute.value) == 4 {
				rule.mark = binary.NativeEndian.Uint32(attribute.value)
				rule.markSet = true
			}
		case unix.FRA_SUPPRESS_PREFIXLEN:
			if len(attribute.value) == 4 {
				rule.suppressPrefixLength = int(int32(binary.NativeEndian.Uint32(attribute.value)))
			}
		case unix.FRA_PROTOCOL:
			if 1 <= len(attribute.value) {
				rule.protocol = attribute.value[0]
			}
		case unix.FRA_IIFNAME:
			// what the host's own programs send comes from its loopback interface
			rule.apart = rule.apart || string(attribute.value) != "lo\x00"
		case unix.FRA_OIFNAME, unix.FRA_TUN_ID, unix.FRA_L3MDEV, unix.FRA_UID_RANGE, unix.FRA_IP_PROTO, unix.FRA_SPORT_RANGE:
			rule.apart = true
		default:
			// ports, and what later kernels match by
			rule.apart = rule.apart || unix.FRA_DPORT_RANGE <= attribute.attributeType
		}
	}
	return rule
}

// The rule message of one of the exits' two rules of family, AF_INET or AF_INET6, at priority, whole, so that a delete
// matches no other (wg-quick's rules): with suppress, `lookup main suppress_prefixlength 0`, which keeps every route of
// the main table but its default ahead of the tun; without, `not fwmark <mark> lookup <table>`, which sends everything but
// the daemon's own marked sockets to the exits table, whose default route is the tun.
func urTunLinuxRuleBody(family uint8, priority uint32, suppress bool, table uint32, mark uint32) []byte {
	body := make([]byte, urTunLinuxRuleHeaderByteCount)
	body[0] = family
	body[7] = unix.FR_ACT_TO_TBL
	lookup := table
	if suppress {
		lookup = unix.RT_TABLE_MAIN
	} else {
		binary.NativeEndian.PutUint32(body[8:12], unix.FIB_RULE_INVERT)
	}
	// the header's one byte names a table under 256; FRA_TABLE names any, and wins
	if lookup < 256 {
		body[4] = uint8(lookup)
	}
	body = append(body, urNetlinkAttribute(unix.FRA_PRIORITY, urNetlinkUint32(priority))...)
	body = append(body, urNetlinkAttribute(unix.FRA_TABLE, urNetlinkUint32(lookup))...)
	if suppress {
		body = append(body, urNetlinkAttribute(unix.FRA_SUPPRESS_PREFIXLEN, urNetlinkUint32(0))...)
	} else {
		body = append(body, urNetlinkAttribute(unix.FRA_FWMARK, urNetlinkUint32(mark))...)
		body = append(body, urNetlinkAttribute(unix.FRA_FWMASK, urNetlinkUint32(math.MaxUint32))...)
	}
	body = append(body, urNetlinkAttribute(unix.FRA_PROTOCOL, []byte{urTunRuleProtocol})...)
	return body
}

// One rtattr of a message.
type urNetlinkAttr struct {
	attributeType uint16
	value         []byte
}

// data's rtattrs, as far as they parse, each type without its nested and byte order flags.
func urNetlinkAttributes(data []byte) []urNetlinkAttr {
	attributes := []urNetlinkAttr{}
	for rest := data; unix.SizeofRtAttr <= len(rest); {
		length := int(binary.NativeEndian.Uint16(rest[0:2]))
		if length < unix.SizeofRtAttr || len(rest) < length {
			break
		}
		attributes = append(attributes, urNetlinkAttr{
			attributeType: binary.NativeEndian.Uint16(rest[2:4]) &^ (unix.NLA_F_NESTED | unix.NLA_F_NET_BYTEORDER),
			value:         rest[unix.SizeofRtAttr:length],
		})
		rest = rest[min(len(rest), urNetlinkAlign(length)):]
	}
	return attributes
}

// x rounded up to the netlink alignment.
func urNetlinkAlign(x int) int {
	return (x + urNetlinkAlignment - 1) &^ (urNetlinkAlignment - 1)
}

// One rtattr of attributeType carrying value, padded.
func urNetlinkAttribute(attributeType uint16, value []byte) []byte {
	length := unix.SizeofRtAttr + len(value)
	attribute := make([]byte, urNetlinkAlign(length))
	binary.NativeEndian.PutUint16(attribute[0:2], uint16(length))
	binary.NativeEndian.PutUint16(attribute[2:4], attributeType)
	copy(attribute[unix.SizeofRtAttr:], value)
	return attribute
}

// A uint32 attribute's value in host order.
func urNetlinkUint32(value uint32) []byte {
	encoded := make([]byte, 4)
	binary.NativeEndian.PutUint32(encoded, value)
	return encoded
}

// The next request's number.
func (self *urTunLinuxSystem) nextSequence() uint32 {
	self.sequenceLock.Lock()
	defer self.sequenceLock.Unlock()
	self.sequence += 1
	return self.sequence
}

// One rtnetlink request of messageType with flags and body, waiting PlatformTimeout at most for its acknowledgement,
// or the stand-in's. An error the kernel answers is its errno.
func (self *urTunLinuxSystem) request(messageType uint16, flags uint16, body []byte) error {
	if self.netlink != nil {
		return self.netlink.Request(messageType, flags, body)
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	timeout := unix.NsecToTimeval(max(self.settings.PlatformTimeout, time.Millisecond).Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeout); err != nil {
		return err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	sequence := self.nextSequence()
	length := unix.SizeofNlMsghdr + len(body)
	message := make([]byte, length)
	binary.NativeEndian.PutUint32(message[0:4], uint32(length))
	binary.NativeEndian.PutUint16(message[4:6], messageType)
	binary.NativeEndian.PutUint16(message[6:8], flags|unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	binary.NativeEndian.PutUint32(message[8:12], sequence)
	copy(message[unix.SizeofNlMsghdr:], body)
	if err := unix.Sendto(fd, message, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	// an acknowledgement of a refusal carries the request after its errno
	answer := make([]byte, max(os.Getpagesize(), unix.SizeofNlMsghdr+4+length))
	for {
		n, _, err := unix.Recvfrom(fd, answer, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return fmt.Errorf("no answer to a netlink request: %w", err)
		}
		replies, err := syscall.ParseNetlinkMessage(answer[:n])
		if err != nil {
			return err
		}
		for _, reply := range replies {
			if reply.Header.Seq != sequence || reply.Header.Type != unix.NLMSG_ERROR || len(reply.Data) < 4 {
				continue
			}
			if code := int32(binary.NativeEndian.Uint32(reply.Data[0:4])); code != 0 {
				return unix.Errno(-code)
			}
			return nil
		}
	}
}

// Every route of family, the kernel's or the stand-in's.
func (self *urTunLinuxSystem) routes(family int) ([]urTunLinuxRoute, error) {
	if self.netlink != nil {
		return self.netlink.Routes(family)
	}
	return urTunLinuxRoutes(family)
}

// Every policy rule of family, the kernel's or the stand-in's.
func (self *urTunLinuxSystem) rules(family int) ([]urTunLinuxRule, error) {
	if self.netlink != nil {
		return self.netlink.Rules(family)
	}
	return urTunLinuxRules(family)
}

// The address message of an IPv4 /32 on index.
func urTunLinuxAddressBody(index int, address netip.Addr) []byte {
	octets := address.As4()
	body := make([]byte, unix.SizeofIfAddrmsg)
	body[0] = unix.AF_INET
	body[1] = 32
	body[3] = unix.RT_SCOPE_UNIVERSE
	binary.NativeEndian.PutUint32(body[4:8], uint32(index))
	body = append(body, urNetlinkAttribute(unix.IFA_LOCAL, octets[:])...)
	body = append(body, urNetlinkAttribute(unix.IFA_ADDRESS, octets[:])...)
	return body
}

// The route message of a prefix of either family through index in table, ur's, at metric: for an add, unicast, in the
// link's scope for IPv4 and the universe's for IPv6, whose routes the kernel scopes no other way; for a delete, any
// type of ur's protocol through index, in any scope. The default route names no destination.
func urTunLinuxRouteBody(index int, prefix netip.Prefix, table uint32, metric uint32, add bool) []byte {
	prefix = prefix.Masked()
	body := make([]byte, unix.SizeofRtMsg)
	body[0] = unix.AF_INET
	if prefix.Addr().Is6() {
		body[0] = unix.AF_INET6
	}
	body[1] = uint8(prefix.Bits())
	// the header's one byte names a table under 256; RTA_TABLE names any, and wins
	if table < 256 {
		body[4] = uint8(table)
	}
	body[5] = urTunRouteProtocol
	switch {
	case prefix.Addr().Is6():
		body[6] = unix.RT_SCOPE_UNIVERSE
	case add:
		body[6] = unix.RT_SCOPE_LINK
	default:
		body[6] = unix.RT_SCOPE_NOWHERE
	}
	if add {
		body[7] = unix.RTN_UNICAST
	}
	if 0 < prefix.Bits() {
		body = append(body, urNetlinkAttribute(unix.RTA_DST, prefix.Addr().AsSlice())...)
	}
	body = append(body, urNetlinkAttribute(unix.RTA_OIF, urNetlinkUint32(uint32(index)))...)
	body = append(body, urNetlinkAttribute(unix.RTA_PRIORITY, urNetlinkUint32(metric))...)
	body = append(body, urNetlinkAttribute(unix.RTA_TABLE, urNetlinkUint32(table))...)
	return body
}

// The route message of a throw route for an address's whole prefix in table, an IPv4 /32 or an IPv6 /128 (QD-971),
// ur's, at metric, as `ip route add throw <address>/32 table <table>` writes it: a lookup that reaches it leaves the
// table for the next rule's. It names no device or gateway, which the kernel refuses on a throw. A delete matches only
// ur's throw at that prefix, whatever its scope, which IPv6's routes do not have.
func urTunLinuxThrowBody(address netip.Addr, table uint32, metric uint32, add bool) []byte {
	body := make([]byte, unix.SizeofRtMsg)
	body[0] = unix.AF_INET
	if address.Is6() {
		body[0] = unix.AF_INET6
	}
	body[1] = uint8(address.BitLen())
	// the header's one byte names a table under 256; RTA_TABLE names any, and wins
	if table < 256 {
		body[4] = uint8(table)
	}
	body[5] = urTunRouteProtocol
	if add {
		body[6] = unix.RT_SCOPE_UNIVERSE
	} else {
		body[6] = unix.RT_SCOPE_NOWHERE
	}
	body[7] = unix.RTN_THROW
	body = append(body, urNetlinkAttribute(unix.RTA_DST, address.AsSlice())...)
	body = append(body, urNetlinkAttribute(unix.RTA_PRIORITY, urNetlinkUint32(metric))...)
	body = append(body, urNetlinkAttribute(unix.RTA_TABLE, urNetlinkUint32(table))...)
	return body
}

// Whether route is a throw of ur's in the exits table for a carved address, of either family: this end's, or a past
// end's the kernel kept, since a throw names no device and outlives the one whose end deleted the table's default
// route.
func urTunLinuxOwnThrow(route urTunLinuxRoute, table uint32) bool {
	if route.table != table || route.protocol != urTunRouteProtocol || route.routeType != unix.RTN_THROW {
		return false
	}
	switch route.family {
	case unix.AF_INET:
		return route.dst.Addr().Is4() && route.dst.Bits() == 32
	case unix.AF_INET6:
		return route.dst.Addr().Is6() && route.dst.Bits() == 128
	}
	return false
}

// The carved IPv6 addresses that take a throw in the exits table over routes, the host's (QD-971): each of carvedAddrs
// the host reaches only by its default route, where the main table has an IPv6 default route through an interface
// other than index's, the tun's. An address a route of the main table more specific than its default holds, or one of
// the local table's, which the rules ahead of the exits table answer first, takes none, a resolver on the host's own
// prefix among them; nor does one no route takes off the host (urTunCarvedIpv6Leaves), a link-local gateway's among
// them. With no such default route, none: the host reaches none of them, and a throw would only trade the bridge's
// rejection for the main table's unreachable.
func urTunLinuxIpv6Throws(carvedAddrs []netip.Addr, routes []urTunLinuxRoute, index int) []netip.Addr {
	throwAddrs := []netip.Addr{}
	defaultRoute := slices.ContainsFunc(routes, func(route urTunLinuxRoute) bool {
		return route.family == unix.AF_INET6 && route.table == unix.RT_TABLE_MAIN && route.routeType == unix.RTN_UNICAST &&
			route.dst.Bits() == 0 && slices.ContainsFunc(route.oifs, func(oif int) bool { return oif != 0 && oif != index })
	})
	if !defaultRoute {
		return throwAddrs
	}
	for _, address := range carvedAddrs {
		if !urTunCarvedIpv6Leaves(address) || slices.Contains(throwAddrs, address) {
			continue
		}
		reached := slices.ContainsFunc(routes, func(route urTunLinuxRoute) bool {
			if route.family != unix.AF_INET6 || !route.dst.Contains(address) {
				return false
			}
			switch route.table {
			case unix.RT_TABLE_LOCAL:
				return true
			case unix.RT_TABLE_MAIN:
				// a throw of the main table's own passes the lookup on rather than answering it
				return 0 < route.dst.Bits() && route.routeType != unix.RTN_THROW
			}
			return false
		})
		if !reached {
			throwAddrs = append(throwAddrs, address)
		}
	}
	return throwAddrs
}

// One open device and what this interface set on it. Its configuration calls are serialized.
type urTunLinuxInterface struct {
	// Without the helper only the person’s own devices can be connected.
	deviceOnly bool
	system     *urTunLinuxSystem
	name       string
	index      int
	device     tun.Device
	eventsDone chan struct{}

	stateLock sync.Mutex
	// what it added, which Close and the next sets remove
	addresses   []netip.Addr
	routes      []netip.Prefix
	resolverSet bool
	// what the exits put on, which SetExits(false) and Close take off: connect's egress mark, the default route in the
	// exits table, and its two rules; and IPv6's default route there and its two rules (QD-881)
	exitsMark             bool
	exitsRoute            bool
	exitsSuppressRule     bool
	exitsMarkRule         bool
	exitsIpv6Route        bool
	exitsIpv6SuppressRule bool
	exitsIpv6MarkRule     bool
	// the addresses the bridge carves, IPv4's and IPv6's, each sorted (SetCarved), and those of either family a throw
	// route in the exits table holds now
	carvedAddrs     []netip.Addr
	carvedIpv6Addrs []netip.Addr
	throwAddrs      []netip.Addr
	closed          bool
}

var _ urTunCarvedInterface = (*urTunLinuxInterface)(nil)
var _ urTunTranslatorInterface = (*urTunLinuxInterface)(nil)
var _ urTunMdnsInterface = (*urTunLinuxInterface)(nil)

// wireguard's read: a batch dropped past the slots given is errUrTunSegmentsDropped, which goes on.
func (self *urTunLinuxInterface) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := self.device.Read(bufs, sizes, offset)
	if errors.Is(err, tun.ErrTooManySegments) {
		return n, fmt.Errorf("%w: %w", errUrTunSegmentsDropped, err)
	}
	return n, err
}

func (self *urTunLinuxInterface) Write(bufs [][]byte, offset int) (int, error) {
	return self.device.Write(bufs, offset)
}

func (self *urTunLinuxInterface) BatchSize() int {
	return self.device.BatchSize()
}

// Adds each IPv4 address not on the device yet and removes each it added that addresses no longer holds.
func (self *urTunLinuxInterface) SetAddresses(addresses []netip.Addr) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return errUrTunClosed
	}
	var setErr error
	kept := []netip.Addr{}
	for _, held := range self.addresses {
		if slices.Contains(addresses, held) {
			kept = append(kept, held)
			continue
		}
		err := self.system.request(unix.RTM_DELADDR, 0, urTunLinuxAddressBody(self.index, held))
		if err != nil && !errors.Is(err, unix.EADDRNOTAVAIL) {
			setErr = errors.Join(setErr, urTunLinuxError(err))
			kept = append(kept, held)
		}
	}
	for _, address := range addresses {
		if !address.Is4() || slices.Contains(kept, address) {
			continue
		}
		err := self.system.request(unix.RTM_NEWADDR, unix.NLM_F_CREATE|unix.NLM_F_REPLACE, urTunLinuxAddressBody(self.index, address))
		if err != nil {
			setErr = errors.Join(setErr, urTunLinuxError(err))
			continue
		}
		kept = append(kept, address)
	}
	self.addresses = kept
	return setErr
}

// Adds each IPv4 route not through the device yet, exclusively, and removes each it added that routes no longer holds.
// A route another holds at the same prefix and metric is counted and left to it, and tried again at the next set.
func (self *urTunLinuxInterface) SetRoutes(routes []netip.Prefix) ([]netip.Prefix, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return nil, errUrTunClosed
	}
	metric := self.system.settings.RouteMetric
	var setErr error
	kept := []netip.Prefix{}
	for _, held := range self.routes {
		if slices.Contains(routes, held) {
			kept = append(kept, held)
			continue
		}
		err := self.system.request(unix.RTM_DELROUTE, 0, urTunLinuxRouteBody(self.index, held, unix.RT_TABLE_MAIN, metric, false))
		if err != nil && !errors.Is(err, unix.ESRCH) {
			setErr = errors.Join(setErr, urTunLinuxError(err))
			kept = append(kept, held)
		}
	}
	conflicts := []netip.Prefix{}
	for _, route := range routes {
		if !route.Addr().Is4() || slices.Contains(kept, route) {
			continue
		}
		route = route.Masked()
		err := self.system.request(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, urTunLinuxRouteBody(self.index, route, unix.RT_TABLE_MAIN, metric, true))
		switch {
		case errors.Is(err, unix.EEXIST):
			conflicts = append(conflicts, route)
		case err != nil:
			setErr = errors.Join(setErr, urTunLinuxError(err))
		default:
			kept = append(kept, route)
		}
	}
	self.routes = kept
	return conflicts, setErr
}

// bridge_dns_linux.go's resolver for this device's link.
func (self *urTunLinuxInterface) SetResolver(resolver netip.Addr, zones []string) (string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return "", errUrTunClosed
	}
	if len(zones) == 0 || !resolver.IsValid() {
		if self.resolverSet {
			urTunLinuxRevertResolver(self.index, self.system.settings.PlatformTimeout)
			self.resolverSet = false
		}
		return "", nil
	}
	step, set := urTunLinuxSetResolver(self.index, self.name, resolver, zones, self.system.settings.PlatformTimeout, self.system.log)
	self.resolverSet = self.resolverSet || set
	return step, nil
}

// Under exits, marks the daemon's own connect sockets, then puts the default route through the device in the exits table,
// a throw beside it for each carved IPv4 address SetCarved last gave, and wg-quick's two rules ahead of the main table's
// (the file's comment), then IPv6's default route, a throw for each carved IPv6 address the host reaches only by its
// IPv6 default route (QD-971), and IPv6's rules the same way (QD-881), and has connect's transports dial again once a
// rule that sends traffic to the tun first stands, so no socket made before the mark stays in the tun's way. It
// refuses, and leaves nothing on, where another program holds the table or the mark, a strict reverse path filter would
// drop the daemon's replies, or the main table routes IPv6 off the host and IPv6's half will not go on; a throw that
// will not go on refuses nothing, and is SetCarved's to try again. Off exits, takes them off. Answers whether a default
// route rides the device.
func (self *urTunLinuxInterface) SetExits(exits bool) (bool, error) {
	if exits && self.deviceOnly {
		return false, errUrTunNoHelper
	}
	kick, defaultRoute, err := func() (bool, bool, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return false, false, errUrTunClosed
		}
		if !exits {
			err := self.clearExitsWithLock()
			return false, (self.exitsMarkRule && self.exitsRoute) || (self.exitsIpv6MarkRule && self.exitsIpv6Route), err
		}
		// the mark has stood since the first rule went on, so a rule that joins it later, or goes on again, needs no new dial
		marked := self.exitsMarkRule || self.exitsIpv6MarkRule
		self.forgetLostExitsWithLock()
		if self.exitsMark && self.exitsRoute && self.exitsSuppressRule && self.exitsMarkRule && self.exitsIpv6Route &&
			self.exitsIpv6SuppressRule && self.exitsIpv6MarkRule {
			return false, true, nil
		}
		host, err := self.system.exitsRefusal(self.index)
		if err != nil {
			return false, false, errors.Join(err, self.clearExitsWithLock())
		}
		// a past end's throws are this one's to keep in step, so one of an address no longer carved comes off
		for _, address := range host.throwAddrs {
			if !slices.Contains(self.throwAddrs, address) {
				self.throwAddrs = append(self.throwAddrs, address)
			}
		}
		if err := self.setExitsWithLock(host); err != nil {
			// nothing of a partial set stays on behind a refusal
			return false, false, errors.Join(err, self.clearExitsWithLock())
		}
		return !marked, true, nil
	}()
	if kick {
		// a socket made before the mark takes the tun's way from here: connect's transports dial again, marked
		self.system.networkChanged()
	}
	return defaultRoute, err
}

// Whether a rule is one of the exits' two, of either family, which no other program has: by its place and what it says.
func (self *urTunLinuxSystem) exitsRule(rule urTunLinuxRule) bool {
	settings := self.settings
	if rule.protocol != urTunRuleProtocol {
		return false
	}
	return rule.priority == settings.ExitsRulePriority && rule.table == unix.RT_TABLE_MAIN && rule.suppressPrefixLength == 0 ||
		rule.priority == settings.ExitsRulePriority+1 && rule.table == settings.ExitsTable && rule.markSet && rule.mark == settings.ExitsMark
}

// Takes what the exits put on for off where the host no longer has it, so that this sync puts it on again: an administrator
// or another program may take off what is ur's, and systemd-networkd takes the throws when it starts. Rules or routes that
// do not read leave everything as it is, for the next sync.
func (self *urTunLinuxInterface) forgetLostExitsWithLock() {
	if !self.exitsMark {
		// nothing went on
		return
	}
	settings := self.system.settings
	rules, err := self.system.rules(unix.AF_UNSPEC)
	if err != nil {
		return
	}
	routes, err := self.system.routes(unix.AF_UNSPEC)
	if err != nil {
		return
	}
	hasRule := func(family uint8, suppress bool) bool {
		return slices.ContainsFunc(rules, func(rule urTunLinuxRule) bool {
			return rule.family == family && self.system.exitsRule(rule) && suppress == (rule.table == unix.RT_TABLE_MAIN)
		})
	}
	hasRoute := func(family uint8) bool {
		return slices.ContainsFunc(routes, func(route urTunLinuxRoute) bool {
			return route.family == family && route.table == settings.ExitsTable && route.routeType == unix.RTN_UNICAST &&
				route.dst.Bits() == 0 && slices.Contains(route.oifs, self.index)
		})
	}
	self.exitsRoute = self.exitsRoute && hasRoute(unix.AF_INET)
	self.exitsSuppressRule = self.exitsSuppressRule && hasRule(unix.AF_INET, true)
	self.exitsMarkRule = self.exitsMarkRule && hasRule(unix.AF_INET, false)
	self.exitsIpv6Route = self.exitsIpv6Route && hasRoute(unix.AF_INET6)
	self.exitsIpv6SuppressRule = self.exitsIpv6SuppressRule && hasRule(unix.AF_INET6, true)
	self.exitsIpv6MarkRule = self.exitsIpv6MarkRule && hasRule(unix.AF_INET6, false)
	self.throwAddrs = slices.DeleteFunc(self.throwAddrs, func(address netip.Addr) bool {
		return !slices.ContainsFunc(routes, func(route urTunLinuxRoute) bool {
			return urTunLinuxOwnThrow(route, settings.ExitsTable) && route.dst.Addr() == address
		})
	})
}

// Puts on what the exits need that is not on yet: the mark first, so every socket connect makes from here keeps
// today's route, then the default route in the exits table and a throw beside it for each carved IPv4 address, the
// rule that keeps the main table's other routes ahead of it, and last the rule that sends the rest to it; then IPv6's
// half (setIpv6ExitsWithLock) over host's routes, whose refusal refuses the whole where host routes IPv6 off itself. A
// throw that will not go on refuses nothing: its address meets the table's default route, and the tun drops or
// rejects it, until the SetCarved that follows each sync tries it again and answers why.
func (self *urTunLinuxInterface) setExitsWithLock(host *urTunLinuxExitsHost) error {
	if !self.exitsMark {
		self.system.setEgressMark(self.system.settings.ExitsMark)
		self.exitsMark = true
	}
	if !self.exitsRoute {
		if err := self.requestExitsRouteWithLock(unix.AF_INET, true); err != nil {
			return fmt.Errorf("the default route did not go on (%v)", err)
		}
		self.exitsRoute = true
	}
	// before the rule that reaches the table, so no lookup of a carved address meets its default route
	_ = self.setThrowsWithLock(true, self.carvedAddrs)
	if !self.exitsSuppressRule {
		if err := self.requestExitsRuleWithLock(unix.AF_INET, true, true); err != nil {
			return fmt.Errorf("the rule that keeps the main table's routes ahead did not go on (%v)", err)
		}
		self.exitsSuppressRule = true
	}
	if !self.exitsMarkRule {
		if err := self.requestExitsRuleWithLock(unix.AF_INET, false, true); err != nil {
			return fmt.Errorf("the rule that sends unmarked traffic to the tun did not go on (%v)", err)
		}
		self.exitsMarkRule = true
	}
	return self.setIpv6ExitsWithLock(host)
}

// Puts on what of IPv6's half of the exits is not on yet, in IPv4's order (QD-881): its default route in the exits
// table, a throw beside it for each carved IPv6 address the host reaches only by its IPv6 default route over host's
// routes (urTunLinuxIpv6Throws; QD-971), then its rule that keeps the main table's other routes ahead, then its rule
// that sends the rest to the table. The host's IPv6 then reaches the tun, where the bridge rejects it, and the daemon's
// marked IPv6 sockets keep today's route. Where a part will not go on and host routes IPv6 off itself by a default
// route, it refuses, since the host's IPv6 would leave outside the exits. Where the main table routes none, no IPv6
// leaves the host to begin with: what of the half went on comes off, IPv4's stands alone, and the next SetExits tries
// again.
func (self *urTunLinuxInterface) setIpv6ExitsWithLock(host *urTunLinuxExitsHost) error {
	refused := func(what string, err error) error {
		if host.ipv6Routed {
			return fmt.Errorf("%s did not go on, and the host's IPv6 would leave outside the exits (%v)", what, err)
		}
		// what would not come off stays this interface's, which the next clear tries again
		_ = self.clearIpv6ExitsWithLock()
		return nil
	}
	if !self.exitsIpv6Route {
		if err := self.requestExitsRouteWithLock(unix.AF_INET6, true); err != nil {
			return refused("IPv6's default route", err)
		}
		self.exitsIpv6Route = true
	}
	// before the rule that reaches the table, as IPv4's
	_ = self.setThrowsWithLock(false, urTunLinuxIpv6Throws(self.carvedIpv6Addrs, host.routes, self.index))
	if !self.exitsIpv6SuppressRule {
		if err := self.requestExitsRuleWithLock(unix.AF_INET6, true, true); err != nil {
			return refused("IPv6's rule that keeps the main table's routes ahead", err)
		}
		self.exitsIpv6SuppressRule = true
	}
	if !self.exitsIpv6MarkRule {
		if err := self.requestExitsRuleWithLock(unix.AF_INET6, false, true); err != nil {
			return refused("IPv6's rule that sends unmarked traffic to the tun", err)
		}
		self.exitsIpv6MarkRule = true
	}
	return nil
}

// Takes off what the exits put on, IPv4's first, the rule that sends traffic to the tun first, keeping account of what
// would not come off, so a later call tries it again; then IPv6's half the same way (clearIpv6ExitsWithLock); and the
// mark last, back to the settings' StandingMark, once neither family's rule that sends traffic to the tun stands. While such a rule stays, the main table's
// rule ahead of it stays too, and its default route goes anyway, so a stuck rule finds an empty table and leaves the
// rest to the main table. The carved IPv4 addresses' throws go once IPv4's rule or default route has: until then a
// lookup of one still needs its throw. IPv6's go the same way by IPv6's.
func (self *urTunLinuxInterface) clearExitsWithLock() error {
	var clearErr error
	if self.exitsMarkRule {
		if err := self.requestExitsRuleWithLock(unix.AF_INET, false, false); err != nil {
			clearErr = errors.Join(clearErr, fmt.Errorf("the rule that sends unmarked traffic to the tun did not come off (%v)", err))
		} else {
			self.exitsMarkRule = false
		}
	}
	if self.exitsRoute {
		if err := self.requestExitsRouteWithLock(unix.AF_INET, false); err != nil {
			clearErr = errors.Join(clearErr, fmt.Errorf("the default route did not come off (%v)", err))
		} else {
			self.exitsRoute = false
		}
	}
	if !self.exitsMarkRule || !self.exitsRoute {
		clearErr = errors.Join(clearErr, self.setThrowsWithLock(true, nil))
	}
	if self.exitsSuppressRule && !self.exitsMarkRule {
		if err := self.requestExitsRuleWithLock(unix.AF_INET, true, false); err != nil {
			clearErr = errors.Join(clearErr, fmt.Errorf("the rule that keeps the main table's routes ahead did not come off (%v)", err))
		} else {
			self.exitsSuppressRule = false
		}
	}
	clearErr = errors.Join(clearErr, self.clearIpv6ExitsWithLock())
	if self.exitsMark && !self.exitsMarkRule && !self.exitsIpv6MarkRule {
		self.system.setEgressMark(self.system.settings.StandingMark)
		self.exitsMark = false
	}
	return clearErr
}

// Takes IPv6's half of the exits off as clearExitsWithLock takes IPv4's: its rule that sends traffic to the tun first,
// then its default route, then the carved IPv6 addresses' throws once that rule or that route is off (QD-971), then,
// once that rule is off, its rule that keeps the main table's routes ahead. The mark is clearExitsWithLock's.
func (self *urTunLinuxInterface) clearIpv6ExitsWithLock() error {
	var clearErr error
	if self.exitsIpv6MarkRule {
		if err := self.requestExitsRuleWithLock(unix.AF_INET6, false, false); err != nil {
			clearErr = errors.Join(clearErr, fmt.Errorf("IPv6's rule that sends unmarked traffic to the tun did not come off (%v)", err))
		} else {
			self.exitsIpv6MarkRule = false
		}
	}
	if self.exitsIpv6Route {
		if err := self.requestExitsRouteWithLock(unix.AF_INET6, false); err != nil {
			clearErr = errors.Join(clearErr, fmt.Errorf("IPv6's default route did not come off (%v)", err))
		} else {
			self.exitsIpv6Route = false
		}
	}
	if !self.exitsIpv6MarkRule || !self.exitsIpv6Route {
		clearErr = errors.Join(clearErr, self.setThrowsWithLock(false, nil))
	}
	if self.exitsIpv6SuppressRule && !self.exitsIpv6MarkRule {
		if err := self.requestExitsRuleWithLock(unix.AF_INET6, true, false); err != nil {
			clearErr = errors.Join(clearErr, fmt.Errorf("IPv6's rule that keeps the main table's routes ahead did not come off (%v)", err))
		} else {
			self.exitsIpv6SuppressRule = false
		}
	}
	return clearErr
}

// Puts the exits' default route of family, AF_INET or AF_INET6, through the device in the exits table on, exclusively,
// or takes it off, one already gone counting as off.
func (self *urTunLinuxInterface) requestExitsRouteWithLock(family int, on bool) error {
	settings := self.system.settings
	unspecified := netip.IPv4Unspecified()
	if family == unix.AF_INET6 {
		unspecified = netip.IPv6Unspecified()
	}
	body := urTunLinuxRouteBody(self.index, netip.PrefixFrom(unspecified, 0), settings.ExitsTable, settings.RouteMetric, on)
	if on {
		return self.system.request(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, body)
	}
	if err := self.system.request(unix.RTM_DELROUTE, 0, body); err != nil && !errors.Is(err, unix.ESRCH) {
		return err
	}
	return nil
}

// Puts one of the exits' two rules of family, AF_INET or AF_INET6, on or takes it off (urTunLinuxRuleBody): with
// suppress the rule that keeps the main table's routes ahead, at ExitsRulePriority, and without it the rule that sends
// unmarked traffic to the exits table, at the priority after. The very same rule already there is this daemon's from an
// end it did not see, and counts as on; one already gone counts as off.
func (self *urTunLinuxInterface) requestExitsRuleWithLock(family int, suppress bool, on bool) error {
	settings := self.system.settings
	priority := settings.ExitsRulePriority
	if !suppress {
		priority += 1
	}
	body := urTunLinuxRuleBody(uint8(family), priority, suppress, settings.ExitsTable, settings.ExitsMark)
	if on {
		if err := self.system.request(unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, body); err != nil &&
			!errors.Is(err, unix.EEXIST) {
			return err
		}
		return nil
	}
	if err := self.system.request(unix.RTM_DELRULE, 0, body); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return nil
}

// Sets the addresses the bridge carves (§17.4), of both families (QD-808, QD-971). While IPv4's rule that reaches the
// exits table and its default route are both on, IPv4's throws follow at once: one for each carved IPv4 address that
// holds none, and those of addresses no longer carved off. While IPv6's are both on, IPv6's follow the same way over
// the host's IPv6 routes as they read now (urTunLinuxIpv6Throws): the throw of an address a route of the host's own has
// come to reach comes off, as every one does where the IPv6 default route has gone, and one goes on for an address no
// such route reaches any more. A family whose rule or route is off keeps no throw: its list waits for SetExits(true),
// and a throw a clear left on is tried off again. Answers what would not go on or come off, which the next call tries
// again; routes that do not read leave IPv6's throws as they are for the next call.
func (self *urTunLinuxInterface) SetCarved(addresses []netip.Addr) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return errUrTunClosed
	}
	self.carvedAddrs = urTunCarvedAddrs(addresses, true)
	self.carvedIpv6Addrs = urTunCarvedAddrs(addresses, false)
	var setErr error
	if self.exitsMarkRule && self.exitsRoute {
		setErr = self.setThrowsWithLock(true, self.carvedAddrs)
	} else {
		setErr = self.setThrowsWithLock(true, nil)
	}
	if !self.exitsIpv6MarkRule || !self.exitsIpv6Route {
		return errors.Join(setErr, self.setThrowsWithLock(false, nil))
	}
	ipv6Throws := slices.ContainsFunc(self.throwAddrs, func(held netip.Addr) bool { return held.Is6() })
	if !ipv6Throws && !slices.ContainsFunc(self.carvedIpv6Addrs, urTunCarvedIpv6Leaves) {
		return setErr
	}
	routes, err := self.system.routes(unix.AF_INET6)
	if err != nil {
		return errors.Join(setErr, fmt.Errorf("the routes did not read (%v)", err))
	}
	return errors.Join(setErr, self.setThrowsWithLock(false, urTunLinuxIpv6Throws(self.carvedIpv6Addrs, routes, self.index)))
}

// Takes off the throw of each address of a family, IPv4's where ipv4 and IPv6's otherwise, that it put one on for and
// wantedAddrs, of that family, no longer holds, then puts one on for each of wantedAddrs that holds none; the other
// family's throws stay as they are. One already there is taken as on, a past end's of ur's that the table kept; one
// already gone, as off. What would not go on or come off is counted in the answer, and kept as it is for the next call.
// No address reaches the answer (I-13).
func (self *urTunLinuxInterface) setThrowsWithLock(ipv4 bool, wantedAddrs []netip.Addr) error {
	settings := self.system.settings
	removeCount := 0
	var removeErr error
	keptAddrs := []netip.Addr{}
	for _, held := range self.throwAddrs {
		if held.Is4() != ipv4 || slices.Contains(wantedAddrs, held) {
			keptAddrs = append(keptAddrs, held)
			continue
		}
		body := urTunLinuxThrowBody(held, settings.ExitsTable, settings.RouteMetric, false)
		if err := self.system.request(unix.RTM_DELROUTE, 0, body); err != nil && !errors.Is(err, unix.ESRCH) {
			if removeCount == 0 {
				removeErr = err
			}
			removeCount += 1
			keptAddrs = append(keptAddrs, held)
		}
	}
	addCount := 0
	var addErr error
	for _, address := range wantedAddrs {
		if slices.Contains(keptAddrs, address) {
			continue
		}
		body := urTunLinuxThrowBody(address, settings.ExitsTable, settings.RouteMetric, true)
		if err := self.system.request(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, body); err != nil &&
			!errors.Is(err, unix.EEXIST) {
			if addCount == 0 {
				addErr = err
			}
			addCount += 1
			continue
		}
		keptAddrs = append(keptAddrs, address)
	}
	self.throwAddrs = keptAddrs
	var setErr error
	if 0 < removeCount {
		setErr = errors.Join(setErr, fmt.Errorf("%d throw routes of addresses no longer carved did not come off (%v)",
			removeCount, removeErr))
	}
	if 0 < addCount {
		setErr = errors.Join(setErr, fmt.Errorf("%d throw routes of carved addresses did not go on, so the tun drops "+
			"what the host sends them (%v)", addCount, addErr))
	}
	return setErr
}

// What the host holds that the exits go on beside, as exitsRefusal reads it.
type urTunLinuxExitsHost struct {
	// the carved addresses of either family whose throw of ur's the exits table already holds, a past end's among them
	throwAddrs []netip.Addr
	// whether the main table routes IPv6 off the host by a default route through another interface, so that IPv6's
	// half of the exits must go on, or the host's IPv6 would leave outside them (QD-881)
	ipv6Routed bool
	// every route of both families, which IPv6's throws are chosen over (urTunLinuxIpv6Throws)
	routes []urTunLinuxRoute
}

// Why the exits' default route may not go on now, nil when it may: another program's route in the exits table, or rule
// of either family on the exits mark or table, which ur tun's would mix with; another VPN, which carries the host's
// default traffic ahead of ur tun's rules (urTunLinuxDefaultOfOthers); or a strict reverse path filter on an
// interface the main table's IPv4 default route leaves by, which would drop the daemon's own replies there, since a
// reply arrives unmarked and the filter's lookup of its way back finds the tun. A setting that does not read refuses
// too. Where it may, answers the addresses whose throw of ur's the table already holds, of either family, a past end's
// among them, whether the host routes IPv6 off itself, and the routes it read.
func (self *urTunLinuxSystem) exitsRefusal(index int) (*urTunLinuxExitsHost, error) {
	settings := self.settings
	routes, err := self.routes(unix.AF_UNSPEC)
	if err != nil {
		return nil, fmt.Errorf("the routes did not read (%v)", err)
	}
	host := &urTunLinuxExitsHost{throwAddrs: []netip.Addr{}, routes: routes}
	defaultIndexes := []int{}
	for _, route := range routes {
		if urTunLinuxOwnThrow(route, settings.ExitsTable) {
			host.throwAddrs = append(host.throwAddrs, route.dst.Addr())
			continue
		}
		if route.table == settings.ExitsTable && (route.protocol != urTunRouteProtocol || !slices.Contains(route.oifs, index)) {
			return nil, fmt.Errorf("%w, table %d", errUrTunExitsTableInUse, settings.ExitsTable)
		}
		if route.table != unix.RT_TABLE_MAIN || route.routeType != unix.RTN_UNICAST || route.dst.Bits() != 0 {
			continue
		}
		for _, oif := range route.oifs {
			if oif == 0 || oif == index {
				continue
			}
			switch route.family {
			case unix.AF_INET:
				if !slices.Contains(defaultIndexes, oif) {
					defaultIndexes = append(defaultIndexes, oif)
				}
			case unix.AF_INET6:
				host.ipv6Routed = true
			}
		}
	}
	// both families' rules, IPv6's being the exits' too
	rules, err := self.rules(unix.AF_UNSPEC)
	if err != nil {
		return nil, fmt.Errorf("the policy rules did not read (%v)", err)
	}
	for _, rule := range rules {
		if rule.family != unix.AF_INET && rule.family != unix.AF_INET6 {
			continue
		}
		if !self.exitsRule(rule) && ((rule.markSet && rule.mark == settings.ExitsMark) || rule.table == settings.ExitsTable) {
			return nil, fmt.Errorf("%w, mark %#x and table %d", errUrTunExitsMarkInUse, settings.ExitsMark, settings.ExitsTable)
		}
	}
	if urTunLinuxDefaultOfOthers(routes, rules, index, settings.ExitsRulePriority) {
		return nil, errUrTunExitsHalfInUse
	}
	if err := self.strictReversePath(defaultIndexes); err != nil {
		return nil, err
	}
	return host, nil
}

// Whether another program carries the host's default traffic, or a part of it, ahead of a rule at priority: by a part of a
// default route in the main table, whose narrower routes the exits' first rule keeps ahead, or by a rule of its own that
// sends all to a table with a default route, as VPNs have it.
func urTunLinuxDefaultOfOthers(routes []urTunLinuxRoute, rules []urTunLinuxRule, index int, priority uint32) bool {
	return slices.ContainsFunc(routes, func(route urTunLinuxRoute) bool {
		if route.routeType != unix.RTN_UNICAST || slices.Contains(route.oifs, index) || route.dst.Bits() != 0 && !tunhelper.PartOfDefault(route.dst) {
			return false
		}
		return route.table == unix.RT_TABLE_MAIN && route.dst.Bits() != 0 || slices.ContainsFunc(rules, func(rule urTunLinuxRule) bool {
			return rule.family == route.family && rule.table == route.table && rule.priority < priority && rule.takesAll()
		})
	})
}

// Whether a strict reverse path filter on one of the interfaces at defaultIndexes would drop the answers to the daemon's
// own sockets while the default route rides the tun.
func (self *urTunLinuxSystem) strictReversePath(defaultIndexes []int) error {
	if len(defaultIndexes) == 0 {
		return nil
	}
	all, err := self.reversePathFilter("all")
	if err != nil {
		return fmt.Errorf("the reverse path filter did not read (%v)", err)
	}
	for _, oif := range defaultIndexes {
		name, err := self.linkName(oif)
		if err != nil {
			return fmt.Errorf("the default route's interface did not read (%v)", err)
		}
		value, err := self.reversePathFilter(name)
		if err != nil {
			return fmt.Errorf("the reverse path filter did not read (%v)", err)
		}
		// the kernel filters by the larger of all's and the interface's (IN_DEV_RPFILTER), 1 being strict and 2 loose
		if max(all, value) == 1 {
			return fmt.Errorf("%w on %s: set its rp_filter to 2, loose", errUrTunExitsStrictReversePath, name)
		}
	}
	return nil
}

// The rp_filter of an interface, or of all: 0 off, 1 strict, 2 loose.
func (self *urTunLinuxSystem) reversePathFilter(name string) (int, error) {
	content, err := os.ReadFile(filepath.Join(self.ipv4ConfPath, name, "rp_filter"))
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(content)))
}

// Takes the exits off, the carved addresses' throws with them, reverts the resolver, removes the routes and addresses it
// added, and closes the device, which the kernel deletes with whatever is left on it. Waits for the device's event
// listener to end.
func (self *urTunLinuxInterface) Close() error {
	var closeErr error
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return
		}
		self.closed = true
		closeErr = errors.Join(closeErr, self.clearExitsWithLock())
		if self.resolverSet {
			urTunLinuxRevertResolver(self.index, self.system.settings.PlatformTimeout)
			self.resolverSet = false
		}
		metric := self.system.settings.RouteMetric
		for _, held := range self.routes {
			if err := self.system.request(unix.RTM_DELROUTE, 0, urTunLinuxRouteBody(self.index, held, unix.RT_TABLE_MAIN, metric, false)); err != nil &&
				!errors.Is(err, unix.ESRCH) {
				closeErr = errors.Join(closeErr, err)
			}
		}
		self.routes = nil
		for _, held := range self.addresses {
			if err := self.system.request(unix.RTM_DELADDR, 0, urTunLinuxAddressBody(self.index, held)); err != nil &&
				!errors.Is(err, unix.EADDRNOTAVAIL) {
				closeErr = errors.Join(closeErr, err)
			}
		}
		self.addresses = nil
		closeErr = errors.Join(closeErr, self.device.Close())
	}()
	<-self.eventsDone
	return closeErr
}

// The address message of an IPv6 /128 on index, its duplicate address detection skipped (IFA_F_NODAD), since the
// address is the tun's alone.
func urTunLinuxIpv6AddressBody(index int, address netip.Addr) []byte {
	octets := address.As16()
	body := make([]byte, unix.SizeofIfAddrmsg)
	body[0] = unix.AF_INET6
	body[1] = 128
	body[2] = unix.IFA_F_NODAD
	body[3] = unix.RT_SCOPE_UNIVERSE
	binary.NativeEndian.PutUint32(body[4:8], uint32(index))
	return append(body, urNetlinkAttribute(unix.IFA_ADDRESS, octets[:])...)
}

// Puts the translator's own address on the device as a /128 and routes the instances' /96 through it in the main
// table (urTunTranslatorInterface): a kernel or a device with IPv6 off refuses, and the translator stays off. The
// device's deletion takes both off.
func (self *urTunLinuxInterface) SetTranslator(own netip.Addr, instances netip.Prefix) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return errUrTunClosed
	}
	if !own.Is6() || !instances.IsValid() || !instances.Addr().Is6() {
		return errors.New("the translator's addresses are not IPv6")
	}
	if err := self.system.request(unix.RTM_NEWADDR, unix.NLM_F_CREATE|unix.NLM_F_REPLACE, urTunLinuxIpv6AddressBody(self.index, own)); err != nil {
		return urTunLinuxError(err)
	}
	route := urTunLinuxRouteBody(self.index, instances.Masked(), unix.RT_TABLE_MAIN, self.system.settings.RouteMetric, true)
	if err := self.system.request(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_REPLACE, route); err != nil {
		return urTunLinuxError(err)
	}
	return nil
}

// Turns systemd-resolved's mDNS on the device's link on or off (urTunMdnsInterface), so §17.7.1's advertising proxy
// answers what resolved asks there. The resolver's revert at close takes it off with the rest of the link's settings.
func (self *urTunLinuxInterface) SetMulticastDns(on bool) error {
	closed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.closed
	}()
	if closed {
		return errUrTunClosed
	}
	return urTunLinuxSetMulticastDns(self.index, on, self.system.settings.PlatformTimeout)
}
