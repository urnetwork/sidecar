// The system calls: a tun interface, and by rtnetlink its addresses, the routes and the rules. The structures are
// <linux/rtnetlink.h>'s, <linux/fib_rules.h>'s and <linux/if_tun.h>'s.

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/urnetwork/sidecar/tunhelper"
)

const (
	clonePath = "/dev/net/tun"
	// RTA_NH_ID in linux/rtnetlink.h, absent from this version of x/sys.
	routeNextHopId = 30
	// the kernel puts the first free number for %d
	namePattern = "ur%d"
	// struct fib_rule_hdr
	ruleHeaderByteCount = 12
	// <linux/ip.h>'s numbers of an interface's accept_redirects and rp_filter, which x/sys doesn't name
	acceptRedirects   = 4
	reversePathFilter = 8
	// IN6_ADDR_GEN_MODE_NONE
	noOwnAddress = 1
)

// <linux/if_arp.h>'s kinds of interface that lead to one other end: tun and WireGuard (none), PPP, and the tunnels of IP in
// IP, IPv6 in IP and GRE. A network card, a bridge and a container's end are of other kinds.
var tunnelKinds = []uint16{unix.ARPHRD_NONE, unix.ARPHRD_PPP, unix.ARPHRD_TUNNEL, unix.ARPHRD_TUNNEL6, unix.ARPHRD_SIT, unix.ARPHRD_IPGRE, unix.ARPHRD_IP6GRE}

// A whole table, including retries after a network change, shares one deadline.
type netlinkSettings struct {
	// The existing five second kernel response budget. Nonpositive durations expire immediately.
	timeout time.Duration
	// Allow two retries during link churn. Zero means one attempt.
	retries int
}

// Each exchange owns its budget.
func defaultNetlinkSettings() *netlinkSettings {
	return &netlinkSettings{timeout: 5 * time.Second, retries: 2}
}

// Access to the host network namespace and the system bus.
type linuxKernel struct {
	busPath string
	// /proc/sys/net/ipv6/conf, which isn't there on a computer without IPv6
	ipv6ConfPath string
}

// Opens a tun interface with the offloads that ur's reader knows.
func (self *linuxKernel) open() (*os.File, string, int, error) {
	fd, err := unix.Open(clonePath, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, "", 0, err
	}
	device := os.NewFile(uintptr(fd), "tun")
	name, index, err := func() (string, int, error) {
		request, err := unix.NewIfreq(namePattern)
		if err != nil {
			return "", 0, err
		}
		request.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_VNET_HDR)
		if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, request); err != nil {
			return "", 0, err
		}
		// a holder of the descriptor can make the interface stay, and one with no owner is anybody's to take over then
		if err := unix.IoctlSetInt(fd, unix.TUNSETOWNER, 0); err != nil {
			return "", 0, err
		}
		link, err := net.InterfaceByName(request.Name())
		if err != nil {
			return "", 0, errors.New("the tun is not there")
		}
		return link.Name, link.Index, nil
	}()
	if err != nil {
		device.Close()
		return nil, "", 0, err
	}
	return device, name, index, nil
}

// Missing upstream routes say nothing about whether a new network can enable this family.
func (self *linuxKernel) ipv6Disabled() bool {
	_, err := os.Stat(self.ipv6ConfPath)
	return errors.Is(err, os.ErrNotExist)
}

// IPv6: no router advertisement, from which a default route, others, addresses and an MTU would come, no redirect and no
// address of the kernel's own making. IPv4: no redirect. A computer that forwards nothing follows IPv4's all the same where
// its setting for all interfaces says so. So the reverse path filter is strict: a redirect comes in the name of a router,
// and one whose way isn't the tunnel isn't heard there, unless the filter for all interfaces is loose, which wins.
func (self *linuxKernel) settle(index int) error {
	// its name of now
	link, err := net.InterfaceByIndex(index)
	if err != nil {
		return errors.New("the tun is not there")
	}
	_, err = os.Stat(self.ipv6ConfPath)
	ipv6 := !errors.Is(err, os.ErrNotExist)
	if err := self.ask(unix.RTM_NEWLINK, 0, settingsBody(index, ipv6)); err != nil {
		return err
	}
	for _, setting := range []string{"accept_ra", "accept_redirects"} {
		if !ipv6 {
			continue
		}
		// netlink can't set these two
		if err := os.WriteFile(filepath.Join(self.ipv6ConfPath, link.Name, setting), []byte("0"), 0o644); err != nil {
			// the error itself, without the path, which names the interface
			return fmt.Errorf("the link's %s: %w", setting, errors.Unwrap(err))
		}
	}
	return nil
}

func settingsBody(index int, ipv6 bool) []byte {
	settings := attribute(unix.AF_INET, attribute(unix.IFLA_INET_CONF,
		append(attribute(acceptRedirects, number(0)), attribute(reversePathFilter, number(1))...)))
	if ipv6 {
		settings = append(settings, attribute(unix.AF_INET6, attribute(unix.IFLA_INET6_ADDR_GEN_MODE, []byte{noOwnAddress}))...)
	}
	return append(linkBody(index, 0), attribute(unix.IFLA_AF_SPEC, settings)...)
}

func (self *linuxKernel) up(index int) error {
	return self.ask(unix.RTM_NEWLINK, 0, append(linkBody(index, unix.IFF_UP), attribute(unix.IFLA_MTU, number(tunhelper.Mtu))...))
}

// A message about the interface at index, which sets flags.
func linkBody(index int, flags uint32) []byte {
	body := make([]byte, unix.SizeofIfInfomsg)
	binary.NativeEndian.PutUint32(body[4:8], uint32(index))
	binary.NativeEndian.PutUint32(body[8:12], flags)
	binary.NativeEndian.PutUint32(body[12:16], flags)
	return body
}

func (self *linuxKernel) remove(index int) error {
	return self.ask(unix.RTM_DELLINK, 0, linkBody(index, 0))
}

func (self *linuxKernel) address(index int, address netip.Addr, on bool) error {
	body := make([]byte, unix.SizeofIfAddrmsg)
	body[0], body[1] = family(address), uint8(address.BitLen())
	if address.Is6() {
		// no search for a second holder of an address that is this tunnel's alone
		body[2] = unix.IFA_F_NODAD
	}
	binary.NativeEndian.PutUint32(body[4:8], uint32(index))
	body = append(body, attribute(unix.IFA_LOCAL, address.AsSlice())...)
	body = append(body, attribute(unix.IFA_ADDRESS, address.AsSlice())...)
	return self.change(unix.RTM_NEWADDR, unix.RTM_DELADDR, on, body)
}

// A route to an interface, or, with none, a throw: a lookup that meets it leaves the table for the next rule's.
func (self *linuxKernel) route(route route, on bool) error {
	return self.change(unix.RTM_NEWROUTE, unix.RTM_DELROUTE, on, routeBody(route, on))
}

func routeBody(route route, on bool) []byte {
	to := route.To.Addr()
	body := make([]byte, unix.SizeofRtMsg)
	// family, the length of the range, 0, 0, 0 for the table below, who, scope, kind
	body[0], body[1], body[5], body[7] = family(to), uint8(route.To.Bits()), route.owner(), unix.RTN_UNICAST
	switch {
	case !on:
		body[6] = unix.RT_SCOPE_NOWHERE
	case to.Is4() && route.Index != 0:
		body[6] = unix.RT_SCOPE_LINK
	}
	if route.Index == 0 {
		body[7] = unix.RTN_THROW
	} else {
		body = append(body, attribute(unix.RTA_OIF, number(uint32(route.Index)))...)
	}
	if 0 < route.To.Bits() {
		body = append(body, attribute(unix.RTA_DST, to.AsSlice())...)
	}
	return append(body, attribute(unix.RTA_TABLE, number(route.Table))...)
}

func (self *linuxKernel) rule(rule rule, on bool) error {
	return self.change(unix.RTM_NEWRULE, unix.RTM_DELRULE, on, ruleBody(rule))
}

// Match port 53 or select the table for all traffic. The old main
// table rule is encoded only to remove one left by an earlier build.
func ruleBody(rule rule) []byte {
	body := make([]byte, ruleHeaderByteCount)
	body[0], body[7] = unix.AF_INET, unix.FR_ACT_TO_TBL
	if rule.Ipv6 {
		body[0] = unix.AF_INET6
	}
	body = append(body, attribute(unix.FRA_PRIORITY, number(rule.Priority))...)
	body = append(body, attribute(unix.FRA_TABLE, number(rule.Table))...)
	if rule.Table == dnsTable {
		// Both ends of the kernel's inclusive destination port range.
		body = append(body, attribute(unix.FRA_DPORT_RANGE, number(53<<16|53))...)
	}
	if rule.Table == unix.RT_TABLE_MAIN {
		body = append(body, attribute(unix.FRA_SUPPRESS_PREFIXLEN, number(0))...)
	}
	return append(body, attribute(unix.FRA_PROTOCOL, []byte{ruleProtocol})...)
}

func (self *linuxKernel) routes() ([]heldRoute, error) {
	held := []heldRoute{}
	err := defaultNetlinkSettings().dump(unix.RTM_GETROUTE, unix.RTM_NEWROUTE, unix.SizeofRtMsg, exchange, func(body []byte, attributes map[uint16][]byte) {
		held = append(held, parseRoute(body, attributes)...)
	})
	return held, err
}

// A route of the table, or one for each interface where it has several ways. None for another family's.
func parseRoute(body []byte, attributes map[uint16][]byte) []heldRoute {
	to := netip.IPv4Unspecified()
	switch body[0] {
	case unix.AF_INET:
	case unix.AF_INET6:
		to = netip.IPv6Unspecified()
	default:
		return nil
	}
	if value, ok := attributes[unix.RTA_DST]; ok {
		to, _ = netip.AddrFromSlice(value)
	}
	prefix, err := to.Prefix(int(body[1]))
	if err != nil {
		return nil
	}
	one := heldRoute{route: route{Table: uint32(body[4]), To: prefix}, protocol: body[5], kind: body[7]}
	if value := attributes[unix.RTA_TABLE]; len(value) == 4 {
		one.Table = binary.NativeEndian.Uint32(value)
	}
	one.router = routerOf(attributes)
	one.foreign = body[2] != 0 || body[3] != 0 || attributes[unix.RTA_GATEWAY] != nil || attributes[unix.RTA_MULTIPATH] != nil || attributes[unix.RTA_VIA] != nil || attributes[routeNextHopId] != nil
	// We request no metric. Linux supplies the IPv6 user route priority (IP6_RT_PRIO_USER).
	if metric, ok := attributes[unix.RTA_PRIORITY]; ok {
		var want uint32
		if to.Is6() {
			want = 1024
		}
		if len(metric) != 4 || binary.NativeEndian.Uint32(metric) != want {
			one.foreign = true
		}
	}
	// the kernel keeps IPv6's throws at the loopback interface
	if value := attributes[unix.RTA_OIF]; len(value) == 4 && one.kind != unix.RTN_THROW {
		one.Index = int(binary.NativeEndian.Uint32(value))
	}
	held := []heldRoute{}
	// each way is a struct rtnexthop, whose length is first and whose interface is at 4
	for ways := attributes[unix.RTA_MULTIPATH]; 8 <= len(ways); {
		byteCount := int(binary.NativeEndian.Uint16(ways[0:2]))
		if byteCount < 8 || len(ways) < byteCount {
			break
		}
		one.Index = int(binary.NativeEndian.Uint32(ways[4:8]))
		one.router = routerOf(parseAttributes(ways[8:byteCount]))
		held = append(held, one)
		ways = ways[min(len(ways), aligned(byteCount)):]
	}
	if len(held) == 0 {
		held = append(held, one)
	}
	return held
}

// The router that a route names, or one of its ways. One of the other family is behind two bytes that say so.
func routerOf(attributes map[uint16][]byte) netip.Addr {
	router, ok := netip.AddrFromSlice(attributes[unix.RTA_GATEWAY])
	if via := attributes[unix.RTA_VIA]; !ok && 2 < len(via) {
		router, _ = netip.AddrFromSlice(via[2:])
	}
	return router
}

func (self *linuxKernel) tunnels() ([]int, error) {
	indexes := []int{}
	err := defaultNetlinkSettings().dump(unix.RTM_GETLINK, unix.RTM_NEWLINK, unix.SizeofIfInfomsg, exchange, func(body []byte, attributes map[uint16][]byte) {
		if slices.Contains(tunnelKinds, binary.NativeEndian.Uint16(body[2:4])) {
			indexes = append(indexes, int(binary.NativeEndian.Uint32(body[4:8])))
		}
	})
	return indexes, err
}

func (self *linuxKernel) rules() ([]heldRule, error) {
	held := []heldRule{}
	err := defaultNetlinkSettings().dump(unix.RTM_GETRULE, unix.RTM_NEWRULE, ruleHeaderByteCount, exchange, func(body []byte, attributes map[uint16][]byte) {
		if body[0] == unix.AF_INET || body[0] == unix.AF_INET6 {
			held = append(held, parseRule(body, attributes))
		}
	})
	return held, err
}

func parseRule(body []byte, attributes map[uint16][]byte) heldRule {
	one := heldRule{rule: rule{Ipv6: body[0] == unix.AF_INET6, Table: uint32(body[4])}}
	if value := attributes[unix.FRA_TABLE]; len(value) == 4 {
		one.Table = binary.NativeEndian.Uint32(value)
	}
	if value := attributes[unix.FRA_PRIORITY]; len(value) == 4 {
		one.Priority = binary.NativeEndian.Uint32(value)
	}
	if value := attributes[unix.FRA_PROTOCOL]; len(value) == 1 {
		one.protocol = value[0]
	}
	// what sets apart the packets it matches: a range, a service, or one of these. A packet of the computer's own programs
	// comes from its loopback interface, and has no mark
	apart := body[1] != 0 || body[2] != 0 || body[3] != 0
	dns := false
	for kind, value := range attributes {
		if kind == unix.FRA_DPORT_RANGE && one.Table == dnsTable && bytes.Equal(value, number(53<<16|53)) {
			dns = true
			continue
		}
		switch kind {
		case unix.FRA_PRIORITY, unix.FRA_PROTOCOL, unix.FRA_TABLE, unix.FRA_SUPPRESS_PREFIXLEN, unix.FRA_PAD:
		default:
			one.foreign = true
		}
		switch kind {
		case unix.FRA_IIFNAME:
			apart = apart || string(value) != "lo\x00"
		case unix.FRA_FWMARK:
			apart = apart || !bytes.Equal(value, number(0))
		case unix.FRA_OIFNAME, unix.FRA_TUN_ID, unix.FRA_L3MDEV, unix.FRA_UID_RANGE, unix.FRA_IP_PROTO, unix.FRA_SPORT_RANGE:
			apart = true
		case unix.FRA_SUPPRESS_PREFIXLEN:
			if len(value) == 4 {
				// The kernel encodes no suppression as the largest unsigned number.
				one.minBits = binary.NativeEndian.Uint32(value) + 1
			}
		default:
			// ports, and what later kernels match by
			apart = apart || unix.FRA_DPORT_RANGE <= kind
		}
	}
	inverted := binary.NativeEndian.Uint32(body[8:12])&unix.FIB_RULE_INVERT != 0
	one.foreign = one.foreign || inverted || apart || body[7] != unix.FR_ACT_TO_TBL || (one.Table == dnsTable && !dns)
	one.all = body[7] == unix.FR_ACT_TO_TBL && apart == inverted && !dns
	return one
}

func (self *linuxKernel) names(index int, zones []string, resolver netip.Addr, mdns bool) error {
	return setResolved(self.busPath, index, zones, resolver, mdns)
}

// Publish rows only after the entire dump, including the terminator, has been checked.
func (self *netlinkSettings) dump(ask uint16, kind uint16, headerByteCount int, read func(uint16, uint16, []byte, time.Time) ([]syscall.NetlinkMessage, error), each func([]byte, map[uint16][]byte)) error {
	deadline := time.Now().Add(self.timeout)
	for attempt := 0; attempt <= self.retries && time.Now().Before(deadline); attempt++ {
		messages, err := read(ask, unix.NLM_F_DUMP, []byte{unix.AF_UNSPEC}, deadline)
		if err != nil {
			return err
		}
		interrupted := false
		for _, message := range messages {
			if message.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
				interrupted = true
				break
			}
			if message.Header.Type == kind && len(message.Data) < headerByteCount {
				return unix.EPROTO
			}
		}
		if interrupted {
			continue
		}
		if len(messages) == 0 || messages[len(messages)-1].Header.Type != unix.NLMSG_DONE {
			return unix.EPROTO
		}
		for _, message := range messages {
			if message.Header.Type == kind {
				each(message.Data[:headerByteCount], parseAttributes(message.Data[headerByteCount:]))
			}
		}
		return nil
	}
	return unix.EINTR
}

func parseAttributes(wire []byte) map[uint16][]byte {
	attributes := map[uint16][]byte{}
	for unix.SizeofRtAttr <= len(wire) {
		byteCount := int(binary.NativeEndian.Uint16(wire[0:2]))
		if byteCount < unix.SizeofRtAttr || len(wire) < byteCount {
			break
		}
		attributes[binary.NativeEndian.Uint16(wire[2:4])&^(unix.NLA_F_NESTED|unix.NLA_F_NET_BYTEORDER)] = wire[unix.SizeofRtAttr:byteCount]
		wire = wire[min(len(wire), aligned(byteCount)):]
	}
	return attributes
}

// Puts something on, where it isn't yet, or takes it off.
func (self *linuxKernel) change(put uint16, takeOff uint16, on bool, body []byte) error {
	if on {
		return self.ask(put, unix.NLM_F_CREATE|unix.NLM_F_EXCL, body)
	}
	return self.ask(takeOff, 0, body)
}

// Sends one message on a socket of its own, so that one number does for all, and waits for the kernel's answer.
func (self *linuxKernel) ask(kind uint16, flags uint16, body []byte) error {
	_, err := exchange(kind, flags|unix.NLM_F_ACK, body, time.Now().Add(defaultNetlinkSettings().timeout))
	return err
}

// One socket per transaction. Receive timeouts shrink across multipart replies and interrupted reads.
func exchange(kind, flags uint16, body []byte, deadline time.Time) ([]syscall.NetlinkMessage, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	const sequence = 1
	message := make([]byte, unix.SizeofNlMsghdr, unix.SizeofNlMsghdr+len(body))
	binary.NativeEndian.PutUint32(message[0:4], uint32(unix.SizeofNlMsghdr+len(body)))
	binary.NativeEndian.PutUint16(message[4:6], kind)
	binary.NativeEndian.PutUint16(message[6:8], unix.NLM_F_REQUEST|flags)
	binary.NativeEndian.PutUint32(message[8:12], sequence)
	if err := unix.Sendto(fd, append(message, body...), unix.MSG_DONTWAIT, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	var replies []syscall.NetlinkMessage
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, unix.ETIMEDOUT
		}
		timeout := unix.NsecToTimeval(remaining.Nanoseconds())
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeout); err != nil {
			return nil, err
		}
		// Parsed rows retain slices of their datagram until the final reply arrives.
		answer := make([]byte, 64*1024)
		count, from, err := unix.Recvfrom(fd, answer, unix.MSG_TRUNC)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if kernel, ok := from.(*unix.SockaddrNetlink); !ok || kernel.Pid != 0 {
			continue
		}
		if count > len(answer) {
			return nil, unix.EMSGSIZE
		}
		messages, err := syscall.ParseNetlinkMessage(answer[:count])
		if err != nil {
			return nil, err
		}
		for _, message := range messages {
			if message.Header.Seq != sequence {
				continue
			}
			switch message.Header.Type {
			case unix.NLMSG_OVERRUN:
				return nil, unix.ENOBUFS
			case unix.NLMSG_DONE, unix.NLMSG_ERROR:
				if len(message.Data) < 4 {
					return nil, unix.EPROTO
				}
				if code := int32(binary.NativeEndian.Uint32(message.Data)); code != 0 {
					return nil, unix.Errno(-code)
				}
				return append(replies, message), nil
			}
			replies = append(replies, message)
		}
	}
}

func family(address netip.Addr) uint8 {
	if address.Is4() {
		return unix.AF_INET
	}
	return unix.AF_INET6
}

func aligned(byteCount int) int {
	return (byteCount + unix.NLMSG_ALIGNTO - 1) &^ (unix.NLMSG_ALIGNTO - 1)
}

func attribute(kind uint16, value []byte) []byte {
	wire := make([]byte, aligned(unix.SizeofRtAttr+len(value)))
	binary.NativeEndian.PutUint16(wire[0:2], uint16(unix.SizeofRtAttr+len(value)))
	binary.NativeEndian.PutUint16(wire[2:4], kind)
	copy(wire[unix.SizeofRtAttr:], value)
	return wire
}

func number(value uint32) []byte {
	return binary.NativeEndian.AppendUint32(nil, value)
}
