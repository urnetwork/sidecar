package bash

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"path"
	"slices"
	"strings"
)

// ifconfig, as net-tools' prints a tunnel. The interfaces are those of Args.Interfaces alone, never the computer's, and
// nothing here changes one.
var interfaceCommands = map[string]Command{"ifconfig": interfaceConfig}

// A network interface as ifconfig shows it. What is empty isn't known, and has no line.
type Interface struct {
	Name string
	IsUp bool
	Mtu  int
	// Each with the length of its network.
	Addresses []netip.Prefix
	// What came in by it and what went out, nil where nobody counts.
	Received *Traffic
	Sent     *Traffic
	// What else there is to say of it, a line each; and with -v, where that is more.
	Notes    []string
	AllNotes []string
}

type Traffic struct {
	PacketCount  uint64
	ByteCount    uint64
	ErrorCount   uint64
	DroppedCount uint64
}

// What a script is told of a command that there is none of, where ifconfig answers the same, "" for any other.
func insteadHint(name string) string {
	if slices.Contains([]string{"ip", "netstat", "route"}, path.Base(name)) {
		return "ifconfig shows ur's tunnel: its address, its routes and where it leads"
	}
	return ""
}

const interfaceUsage = `Usage:
  ifconfig [-a] [-s] [-v] [<interface>]

Shows ur's own tunnel: whether it is up, its addresses, its routes, where other
traffic goes, and the devices that it reaches. It changes nothing.
It never shows another interface, address or MAC address of this computer.

  -a  also one that is down, which is shown without it too
  -s  a line for each interface
  -v  long lists whole
`

// The most bytes of an interface's name, as the system has them.
const interfaceNameByteCount = 15

func interfaceConfig(ctx context.Context, call *Call) int {
	isShort, isVerbose, words := false, false, call.Args
	// its options are whole words before the interface
	for ; 0 < len(words) && strings.HasPrefix(words[0], "-"); words = words[1:] {
		switch words[0] {
		case "-a":
			// one that is down is shown without it too, since it says how it comes up
		case "-v":
			isVerbose = true
		case "-s":
			isShort = true
		case "-V", "-version", "--version":
			return call.print("ifconfig (ur bash), as in net-tools 2.10\n")
		case "-h", "-?", "-help", "--help":
			return call.print("%s", interfaceUsage)
		default:
			fmt.Fprintf(call.Stderr, "ifconfig: option `%s' not recognised.\nifconfig: `--help' gives usage information.\n", words[0])
			return 1
		}
	}
	interfaces := []*Interface{}
	if call.shell.interfaces != nil {
		var err error
		if interfaces, err = call.shell.interfaces(ctx); err != nil {
			return call.Fail("%s", err)
		}
	}
	name := ""
	if 0 < len(words) {
		name = words[0][:min(len(words[0]), interfaceNameByteCount)]
		interfaces = slices.DeleteFunc(slices.Clone(interfaces), func(one *Interface) bool { return one.Name != name })
	}
	// a family alone asks what there is, as on a BSD
	if 1 < len(words) && !slices.Contains([]string{"inet", "inet6"}, strings.Join(words[1:], " ")) {
		return call.refuseChange(name, 0 < len(interfaces), words[1:])
	}
	if isShort {
		call.print("Iface      MTU    RX-OK RX-ERR RX-DRP RX-OVR    TX-OK TX-ERR TX-DRP TX-OVR Flg\n")
	}
	if 0 < len(words) && len(interfaces) == 0 {
		fmt.Fprintf(call.Stderr, "%s: error fetching interface information: Device not found\n", name)
		return 1
	}
	for _, one := range interfaces {
		text := one.long(isVerbose)
		if isShort {
			text = one.short()
		}
		if status := call.print("%s\n", text); status != 0 {
			return status
		}
	}
	return 0
}

// Names the command that does what was asked for. For an interface that isn't there it says what the system does.
func (self *Call) refuseChange(name string, isThere bool, words []string) int {
	address := changedAddress(words)
	if !isThere {
		if address.IsValid() {
			fmt.Fprintf(self.Stderr, "SIOCSIFADDR: Operation not permitted\n")
		}
		fmt.Fprintf(self.Stderr, "%s: ERROR while getting interface flags: No such device\n", name)
		return 255
	}
	way := "A person changes the tunnel with ur tun, ur tun down and ur tun ip"
	switch {
	case address.Is4():
		way = "To claim an address, a person runs ur tun ip " + address.String()
	case words[0] == "up":
		way = "To bring the tunnel up, a person runs ur tun"
	case words[0] == "down":
		way = "To take the tunnel down, a person runs ur tun down"
	}
	return self.Fail("nothing changed. %s", way)
}

// The address that the words would give an interface, invalid for none.
func changedAddress(words []string) netip.Addr {
	for _, before := range []string{"inet", "add"} {
		if 1 < len(words) && words[0] == before {
			words = words[1:]
		}
	}
	text, _, _ := strings.Cut(words[0], "/")
	address, err := netip.ParseAddr(text)
	if err != nil {
		return netip.Addr{}
	}
	return address
}

// A tunnel's flags by their bits, with the letters that -s has for them.
var interfaceFlags = []struct {
	bit    int
	name   string
	letter string
	// Only while the interface is up.
	isUp bool
}{
	{bit: 0x1, name: "UP", letter: "U", isUp: true},
	{bit: 0x10, name: "POINTOPOINT", letter: "P"},
	{bit: 0x40, name: "RUNNING", letter: "R", isUp: true},
	{bit: 0x80, name: "NOARP", letter: "O"},
	{bit: 0x1000, name: "MULTICAST", letter: "M"},
}

func (self *Interface) flags() (bits int, names []string, letters []string) {
	for _, flag := range interfaceFlags {
		if self.IsUp || !flag.isUp {
			bits, names, letters = bits|flag.bit, append(names, flag.name), append(letters, flag.letter)
		}
	}
	slices.Sort(letters)
	return bits, names, letters
}

func (self *Interface) long(isVerbose bool) string {
	bits, names, _ := self.flags()
	head := fmt.Sprintf("%s: flags=%d<%s>", self.Name, bits, strings.Join(names, ","))
	if 0 < self.Mtu {
		head += fmt.Sprintf("  mtu %d", self.Mtu)
	}
	lines := []string{}
	for _, address := range self.Addresses {
		if address.Addr().Is4() {
			lines = append(lines, fmt.Sprintf("inet %s  netmask %s  destination %s", address.Addr(), net.IP(net.CIDRMask(address.Bits(), 32)), address.Addr()))
		} else {
			lines = append(lines, fmt.Sprintf("inet6 %s  prefixlen %d  scopeid 0x0<global>", address.Addr(), address.Bits()))
		}
	}
	// a tunnel has no frames, no carrier and no collisions
	if self.Received != nil {
		lines = append(lines, "RX "+self.Received.text(), fmt.Sprintf("RX errors %d  dropped %d  overruns 0  frame 0", self.Received.ErrorCount, self.Received.DroppedCount))
	}
	if self.Sent != nil {
		lines = append(lines, "TX "+self.Sent.text(), fmt.Sprintf("TX errors %d  dropped %d overruns 0  carrier 0  collisions 0", self.Sent.ErrorCount, self.Sent.DroppedCount))
	}
	notes := self.Notes
	if isVerbose && self.AllNotes != nil {
		notes = self.AllNotes
	}
	text := head + "\n"
	for _, line := range append(lines, notes...) {
		text += "        " + line + "\n"
	}
	return text
}

func (self *Interface) short() string {
	_, _, letters := self.flags()
	counts := fmt.Sprintf("%-59s", "     - no statistics available -")
	if self.Received != nil && self.Sent != nil {
		counts = fmt.Sprintf("%8d %6d %6d %-6d %8d %6d %6d %6d", self.Received.PacketCount, self.Received.ErrorCount, self.Received.DroppedCount, 0,
			self.Sent.PacketCount, self.Sent.ErrorCount, self.Sent.DroppedCount, 0)
	}
	return fmt.Sprintf("%-15s %5d %s %s", self.Name, self.Mtu, counts, strings.Join(letters, ""))
}

func (self *Traffic) text() string {
	unit, size := "B", uint64(1)
	for _, larger := range []string{"KiB", "MiB", "GiB", "TiB", "PiB", "EiB"} {
		if self.ByteCount <= size*1024 {
			break
		}
		unit, size = larger, size*1024
	}
	// cut and not rounded, as the real one does
	return fmt.Sprintf("packets %d  bytes %d (%d.%d %s)", self.PacketCount, self.ByteCount, self.ByteCount/size, self.ByteCount%size*10/size, unit)
}
