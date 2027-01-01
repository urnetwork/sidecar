// The system calls: a utun, its addresses, and the routing table. The structures are <net/if.h>'s,
// <netinet6/in6_var.h>'s and <net/route.h>'s.

package main

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"unsafe"

	routing "golang.org/x/net/route"
	"golang.org/x/sys/unix"

	"github.com/urnetwork/sidecar/tunhelper"
)

// <sys/sys_domain.h> and <net/if_utun.h>.
const (
	sysprotoControl = 2
	utunControlName = "com.apple.net.utun_control"
	utunOptIfname   = 2
)

type darwinKernel struct {
	// numbers each routing message
	sequence int
}

// Opens a utun, which the kernel numbers, sets its MTU and turns it on.
func (self *darwinKernel) open() (*os.File, string, int, error) {
	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, sysprotoControl)
	if err != nil {
		return nil, "", 0, err
	}
	device := os.NewFile(uintptr(fd), "utun")
	name, index, err := func() (string, int, error) {
		control := &unix.CtlInfo{}
		copy(control.Name[:], utunControlName)
		if err := unix.IoctlCtlInfo(fd, control); err != nil {
			return "", 0, err
		}
		if err := unix.Connect(fd, &unix.SockaddrCtl{ID: control.Id}); err != nil {
			return "", 0, err
		}
		name, err := unix.GetsockoptString(fd, sysprotoControl, utunOptIfname)
		if err != nil {
			return "", 0, err
		}
		link, err := net.InterfaceByName(name)
		if err != nil {
			return "", 0, errors.New("the utun is not there")
		}
		mtu := &unix.IfreqMTU{MTU: tunhelper.Mtu}
		copy(mtu.Name[:], name)
		up := &ifreqFlags{Flags: unix.IFF_UP}
		copy(up.Name[:], name)
		return name, link.Index, errors.Join(ioctl(unix.AF_INET, unix.SIOCSIFMTU, mtu), ioctl(unix.AF_INET, unix.SIOCSIFFLAGS, up))
	}()
	if err != nil {
		device.Close()
		return nil, "", 0, err
	}
	return device, name, index, nil
}

// struct ifreq with ifr_flags.
type ifreqFlags struct {
	Name  [unix.IFNAMSIZ]byte
	Flags int16
	_     [14]byte
}

// struct ifreq with ifr_addr.
type ifreqAddr struct {
	Name [unix.IFNAMSIZ]byte
	Addr unix.RawSockaddrInet4
}

// struct ifaliasreq.
type ifaliasreq struct {
	Name      [unix.IFNAMSIZ]byte
	Addr      unix.RawSockaddrInet4
	Broadaddr unix.RawSockaddrInet4
	Mask      unix.RawSockaddrInet4
}

// struct in6_aliasreq, with in6_addrlifetime in it.
type in6Aliasreq struct {
	Name       [unix.IFNAMSIZ]byte
	Addr       unix.RawSockaddrInet6
	Dstaddr    unix.RawSockaddrInet6
	Prefixmask unix.RawSockaddrInet6
	Flags      int32
	Expire     int64
	Preferred  int64
	Vltime     uint32
	Pltime     uint32
}

// SIOCAIFADDR_IN6, _IOW('i', 26, struct in6_aliasreq); IN6_IFF_NODAD, no search for a second holder of an address that
// is this tunnel's alone; and ND6_INFINITE_LIFETIME.
const (
	siocaifaddrIn6      = 0x8080691a
	in6IffNodad         = 0x0020
	nd6InfiniteLifetime = 0xffffffff
)

// Darwin's in6_ifreq contains a union large enough for the interface statistics.
// The address starts directly after the name on both supported architectures.
type in6Ifreq struct {
	Name    [unix.IFNAMSIZ]byte
	Addr    unix.RawSockaddrInet6
	Padding [288 - unix.IFNAMSIZ - unix.SizeofSockaddrInet6]byte
}

// Delete one address while a caller still holds the utun descriptor.
func removeIpv6(name string, address netip.Addr, apply func(int, uint, *in6Ifreq) error) error {
	const siocdifaddrIn6 = 0x81206919
	request := &in6Ifreq{Addr: unix.RawSockaddrInet6{Len: unix.SizeofSockaddrInet6, Family: unix.AF_INET6, Addr: address.As16()}}
	copy(request.Name[:], name)
	return apply(unix.AF_INET6, siocdifaddrIn6, request)
}

// Both address families support withdrawal independently of descriptor lifetime.
func (self *darwinKernel) address(name string, address netip.Addr, on bool) error {
	if address.Is4() {
		own := unix.RawSockaddrInet4{Len: unix.SizeofSockaddrInet4, Family: unix.AF_INET, Addr: address.As4()}
		if !on {
			request := &ifreqAddr{Addr: own}
			copy(request.Name[:], name)
			return ioctl(unix.AF_INET, unix.SIOCDIFADDR, request)
		}
		request := &ifaliasreq{Addr: own, Broadaddr: own, Mask: own}
		copy(request.Name[:], name)
		request.Mask.Addr = [4]byte{255, 255, 255, 255}
		return ioctl(unix.AF_INET, unix.SIOCAIFADDR, request)
	}
	if !on {
		return removeIpv6(name, address, ioctl[in6Ifreq])
	}
	request := &in6Aliasreq{
		Addr:       unix.RawSockaddrInet6{Len: unix.SizeofSockaddrInet6, Family: unix.AF_INET6, Addr: address.As16()},
		Prefixmask: unix.RawSockaddrInet6{Len: unix.SizeofSockaddrInet6, Family: unix.AF_INET6},
		Flags:      in6IffNodad,
		Vltime:     nd6InfiniteLifetime,
		Pltime:     nd6InfiniteLifetime,
	}
	copy(request.Name[:], name)
	for i := range request.Prefixmask.Addr {
		request.Prefixmask.Addr[i] = 0xff
	}
	return ioctl(unix.AF_INET6, siocaifaddrIn6, request)
}

// One ioctl on a socket of its own.
func ioctl[T any](family int, request uint, argument *T) error {
	fd, err := unix.Socket(family, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(request), uintptr(unsafe.Pointer(argument))); errno != 0 {
		return errno
	}
	return nil
}

func (self *darwinKernel) route(route route, on bool) error {
	return self.send(routeMessage(route, on, os.Getpid()))
}

func (self *darwinKernel) lean(route route, address netip.Addr) error {
	return self.send(leanMessage(route, address, os.Getpid()))
}

// Writes message to a routing socket. The kernel's refusal is the write's.
func (self *darwinKernel) send(message *routing.RouteMessage) error {
	self.sequence += 1
	message.Seq = self.sequence
	wire, err := message.Marshal()
	if err != nil {
		return err
	}
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	// it would hear every change of the table otherwise
	unix.Shutdown(fd, unix.SHUT_RD)
	_, err = unix.Write(fd, wire)
	return err
}

// The message that puts route on or takes it off. One with no gateway names its interface in the gateway's place. A
// gateway's way names the interface too, so that one two interfaces reach takes the right one.
func routeMessage(route route, on bool, id int) *routing.RouteMessage {
	message := &routing.RouteMessage{
		Version: unix.RTM_VERSION,
		Type:    unix.RTM_DELETE,
		Flags:   unix.RTF_UP | unix.RTF_STATIC,
		Index:   route.Index,
		ID:      uintptr(id),
		Addrs:   make([]routing.Addr, unix.RTAX_IFP+1),
	}
	if on {
		message.Type = unix.RTM_ADD
	}
	message.Addrs[unix.RTAX_DST] = routeAddr(route.To.Addr())
	message.Addrs[unix.RTAX_GATEWAY] = &routing.LinkAddr{Index: route.Index}
	if route.To.IsSingleIP() {
		message.Flags |= unix.RTF_HOST
	} else if bitCount := route.To.Addr().BitLen(); bitCount == 32 {
		message.Addrs[unix.RTAX_NETMASK] = &routing.Inet4Addr{IP: [4]byte(net.CIDRMask(route.To.Bits(), bitCount))}
	} else {
		message.Addrs[unix.RTAX_NETMASK] = &routing.Inet6Addr{IP: [16]byte(net.CIDRMask(route.To.Bits(), bitCount))}
	}
	if route.Gateway.IsValid() {
		message.Flags |= unix.RTF_GATEWAY
		message.Addrs[unix.RTAX_GATEWAY] = routeAddr(route.Gateway)
		if gateway, ok := message.Addrs[unix.RTAX_GATEWAY].(*routing.Inet6Addr); ok && route.Gateway.IsLinkLocalUnicast() {
			// the kernel has a link-local address's interface in the second 16 bits, as macOS's own configd writes it, or
			// beside the address where this setting is 0. It must never get one without
			if embedded, err := unix.SysctlUint32("net.inet6.ip6.in6_embedded_scope"); err == nil && embedded == 0 {
				gateway.ZoneID = route.Index
			} else {
				binary.BigEndian.PutUint16(gateway.IP[2:4], uint16(route.Index))
			}
		}
		message.Addrs[unix.RTAX_IFP] = &routing.LinkAddr{Index: route.Index}
	}
	return message
}

// The message that names address for a route that is on, and the interface that has it, since the kernel would search for
// one by itself. Its scope is that interface. Without one the kernel takes the computer's default route where the route that
// is meant is gone (route.c's rt_lookup_common), and would change that.
func leanMessage(route route, address netip.Addr, id int) *routing.RouteMessage {
	message := routeMessage(route, true, id)
	message.Type = unix.RTM_CHANGE
	message.Flags |= unix.RTF_IFSCOPE
	message.Addrs[unix.RTAX_IFP] = &routing.LinkAddr{Index: route.Index}
	message.Addrs = append(message.Addrs, routeAddr(address))
	return message
}

func routeAddr(address netip.Addr) routing.Addr {
	if address.Is4() {
		return &routing.Inet4Addr{IP: address.As4()}
	}
	return &routing.Inet6Addr{IP: address.As16()}
}

func (self *darwinKernel) table() ([]heldRoute, error) {
	held := []heldRoute{}
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		wire, err := routing.FetchRIB(family, routing.RIBTypeRoute, 0)
		if err != nil {
			return nil, err
		}
		messages, err := routing.ParseRIB(routing.RIBTypeRoute, wire)
		if err != nil {
			return nil, err
		}
		for _, message := range messages {
			if message, ok := message.(*routing.RouteMessage); ok {
				if parsed, ok := parseRoute(message); ok {
					held = append(held, parsed)
				}
			}
		}
	}
	return held, nil
}

// A route of the table: where it goes with its mask's length, the whole address for a host's, and its gateway.
func parseRoute(message *routing.RouteMessage) (heldRoute, bool) {
	addr := func(i int) netip.Addr {
		if i < len(message.Addrs) {
			switch value := message.Addrs[i].(type) {
			case *routing.Inet4Addr:
				return netip.AddrFrom4(value.IP)
			case *routing.Inet6Addr:
				return netip.AddrFrom16(value.IP)
			}
		}
		return netip.Addr{}
	}
	to, mask := addr(unix.RTAX_DST), addr(unix.RTAX_NETMASK)
	if !to.IsValid() {
		return heldRoute{}, false
	}
	bitCount := to.BitLen()
	if message.Flags&unix.RTF_HOST == 0 {
		if mask.IsValid() {
			bitCount, _ = net.IPMask(mask.AsSlice()).Size()
		} else if to.IsUnspecified() {
			bitCount = 0
		}
	}
	prefix, err := to.Prefix(bitCount)
	if err != nil {
		return heldRoute{}, false
	}
	parsed := heldRoute{route: route{To: prefix, Index: message.Index}, from: addr(unix.RTAX_IFA), flags: message.Flags}
	if message.Flags&unix.RTF_GATEWAY != 0 {
		parsed.Gateway = addr(unix.RTAX_GATEWAY)
	}
	return parsed, true
}

// A tunnel is an interface with one other end. The loopback one is neither a network's nor a tunnel.
func (self *darwinKernel) links() ([]int, []int, error) {
	networks, tunnels := []int{}, []int{}
	interfaces, err := net.Interfaces()
	for _, link := range interfaces {
		if link.Flags&net.FlagPointToPoint != 0 {
			tunnels = append(tunnels, link.Index)
		} else if link.Flags&net.FlagLoopback == 0 {
			networks = append(networks, link.Index)
		}
	}
	return networks, tunnels, err
}
