// The system calls: a tun interface, and by rtnetlink its addresses, the routes and the rules. The structures are
// <linux/rtnetlink.h>'s, <linux/fib_rules.h>'s and <linux/if_tun.h>'s.

package main

import (
	"encoding/binary"
	"errors"
	"math"
	"net"
	"net/netip"
	"os"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/urnetwork/sidecar/tunhelper"
)

const (
	clonePath = "/dev/net/tun"
	// the kernel puts the first free number for %d
	namePattern = "ur%d"
	// how long the kernel may take to answer a message, in seconds
	answerTimeout = 5
	// struct fib_rule_hdr
	ruleHeaderByteCount = 12
)

type linuxKernel struct {
	busPath string
	// numbers each message
	sequence uint32
}

// Opens a tun interface with the offloads that ur's reader knows, sets its MTU and turns it on.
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
		up := make([]byte, unix.SizeofIfInfomsg)
		binary.NativeEndian.PutUint32(up[4:8], uint32(link.Index))
		binary.NativeEndian.PutUint32(up[8:12], unix.IFF_UP)
		binary.NativeEndian.PutUint32(up[12:16], unix.IFF_UP)
		return link.Name, link.Index, self.ask(unix.RTM_NEWLINK, 0, append(up, attribute(unix.IFLA_MTU, number(tunhelper.Mtu))...))
	}()
	if err != nil {
		device.Close()
		return nil, "", 0, err
	}
	return device, name, index, nil
}

func (self *linuxKernel) remove(index int) error {
	body := make([]byte, unix.SizeofIfInfomsg)
	binary.NativeEndian.PutUint32(body[4:8], uint32(index))
	return self.ask(unix.RTM_DELLINK, 0, body)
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
	body[0], body[1], body[5], body[7] = family(to), uint8(route.To.Bits()), protocol, unix.RTN_UNICAST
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

// "lookup main suppress_prefixlength 0", which passes over the main table's default route alone, or "lookup" the table.
func ruleBody(rule rule) []byte {
	body := make([]byte, ruleHeaderByteCount)
	body[0], body[7] = unix.AF_INET, unix.FR_ACT_TO_TBL
	if rule.Ipv6 {
		body[0] = unix.AF_INET6
	}
	body = append(body, attribute(unix.FRA_PRIORITY, number(rule.Priority))...)
	body = append(body, attribute(unix.FRA_TABLE, number(rule.Table))...)
	if rule.Table == unix.RT_TABLE_MAIN {
		body = append(body, attribute(unix.FRA_SUPPRESS_PREFIXLEN, number(0))...)
	}
	return append(body, attribute(unix.FRA_PROTOCOL, []byte{ruleProtocol})...)
}

func (self *linuxKernel) routes() ([]heldRoute, error) {
	held := []heldRoute{}
	err := dump(unix.RTM_GETROUTE, unix.RTM_NEWROUTE, unix.SizeofRtMsg, func(body []byte, attributes map[uint16][]byte) {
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
		held = append(held, one)
		ways = ways[min(len(ways), aligned(byteCount)):]
	}
	if len(held) == 0 {
		held = append(held, one)
	}
	return held
}

func (self *linuxKernel) rules() ([]heldRule, error) {
	held := []heldRule{}
	err := dump(unix.RTM_GETRULE, unix.RTM_NEWRULE, ruleHeaderByteCount, func(body []byte, attributes map[uint16][]byte) {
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
	return one
}

func (self *linuxKernel) names(index int, zones []string, resolver netip.Addr, mdns bool) error {
	return setResolved(self.busPath, index, zones, resolver, mdns)
}

// Reads all that the kernel has of one kind.
func dump(ask int, kind uint16, headerByteCount int, each func(body []byte, attributes map[uint16][]byte)) error {
	wire, err := syscall.NetlinkRIB(ask, unix.AF_UNSPEC)
	if err != nil {
		return err
	}
	messages, err := syscall.ParseNetlinkMessage(wire)
	if err != nil {
		return err
	}
	for _, message := range messages {
		if message.Header.Type != kind || len(message.Data) < headerByteCount {
			continue
		}
		each(message.Data[:headerByteCount], parseAttributes(message.Data[headerByteCount:]))
	}
	return nil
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

// Sends one message on a socket of its own, and waits for the kernel's answer.
func (self *linuxKernel) ask(kind uint16, flags uint16, body []byte) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: answerTimeout}); err != nil {
		return err
	}
	self.sequence += 1
	message := make([]byte, unix.SizeofNlMsghdr, unix.SizeofNlMsghdr+len(body))
	binary.NativeEndian.PutUint32(message[0:4], uint32(unix.SizeofNlMsghdr+len(body)))
	binary.NativeEndian.PutUint16(message[4:6], kind)
	binary.NativeEndian.PutUint16(message[6:8], unix.NLM_F_REQUEST|unix.NLM_F_ACK|flags)
	binary.NativeEndian.PutUint32(message[8:12], self.sequence)
	if err := unix.Sendto(fd, append(message, body...), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	answer := make([]byte, 16*1024)
	for {
		count, from, err := unix.Recvfrom(fd, answer, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if kernel, ok := from.(*unix.SockaddrNetlink); !ok || kernel.Pid != 0 {
			// another program's
			continue
		}
		messages, err := syscall.ParseNetlinkMessage(answer[:count])
		if err != nil {
			return err
		}
		for _, message := range messages {
			if message.Header.Seq == self.sequence && message.Header.Type == unix.NLMSG_ERROR && 4 <= len(message.Data) {
				if code := int32(binary.NativeEndian.Uint32(message.Data[0:4])); code != 0 && code != math.MinInt32 {
					return unix.Errno(-code)
				}
				return nil
			}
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
