// try is the person's end in try-on-windows.ps1: without an administrator's rights, it calls the helper's service and sees
// what the computer does then. It changes nothing by itself.
//
//	try sid                 prints this account's SID
//	try tunnel              opens a tunnel for the test range, answers a ping and a name through it, and ends it
//	try rights              sees that the person can start the service and change nothing of it
//	try internet [ipv6]     takes the computer's internet traffic for a moment, and sees which way each packet goes. With
//	                        ipv6, the network has to have it
//	try hold                takes it and waits to be killed, or for the helper to be
//	try other <SID>         as another account: that person's pipe doesn't open
//	try again <file>        takes it, asks for it over and over as ur does while the network changes, until file is there,
//	                        and once more on the network that is there then. It sends without a pause meanwhile, and
//	                        sees that nothing leaves beside the tunnel
//	try speed               measures how fast packets go through
//	try left                sees that nothing of a tunnel is on

package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/urnetwork/sidecar/tunhelper"
)

const (
	own    = "100.127.255.1"
	own6   = "fdb6:481e:ea1d::7"
	other  = "100.127.255.2"
	subnet = "100.127.255.0/24"
	// a zone that nobody has, and a host in it, whose address this program answers
	zone     = "ur-tun-helper-try.ur.network"
	host     = "host." + zone
	hostSays = "100.127.255.9"

	// hosts of the internet: one that nobody has, one that keeps the computer's own way, and one more that answers
	nobody  = "203.0.113.1"
	nobody6 = "2001:db8::1"
	kept    = "1.1.1.1"
	public  = "8.8.8.8"
	public6 = "2001:4860:4860::8888"

	timeout = 40 * time.Second
	// how long the internet traffic is taken at most, whatever happens
	internetTimeout = 40 * time.Second
	// How long the internet traffic stays in the tunnel at most, while something is to happen.
	holdTimeout = 3 * time.Minute

	pipePrefix    = `\\.\pipe\ProtectedPrefix\Administrators\ur-tun-helper\`
	servicePrefix = "ur-tun-helper-"
	namesPath     = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
)

func main() {
	modes := map[string]func(args []string) error{
		"sid": func([]string) error { fmt.Println(sid()); return nil }, "tunnel": tryTunnel, "rights": tryRights,
		"internet": tryInternet, "hold": tryHold, "other": tryOther, "again": tryAgain, "speed": trySpeed, "left": tryLeft,
	}
	if len(os.Args) < 2 || modes[os.Args[1]] == nil {
		fmt.Println("try-on-windows.ps1 starts this")
		os.Exit(2)
	}
	if windows.GetCurrentProcessToken().IsElevated() && os.Args[1] != "sid" && os.Args[1] != "left" {
		fmt.Println("  NO   this program must not have an administrator's rights: that is what is tried")
		os.Exit(1)
	}
	if err := modes[os.Args[1]](os.Args[2:]); err != nil {
		fmt.Println("  NO  ", err)
		os.Exit(1)
	}
}

func say(what string) {
	fmt.Println("  yes ", what)
}

func sid() string {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return ""
	}
	return user.User.Sid.String()
}

func openPipe(sid string) (*os.File, error) {
	handle, err := windows.CreateFile(windows.StringToUTF16Ptr(pipePrefix+sid),
		windows.FILE_GENERIC_READ|windows.FILE_WRITE_DATA|windows.FILE_WRITE_ATTRIBUTES, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(handle), "pipe"), nil
}

func openService(access uint32) (windows.Handle, error) {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, err
	}
	defer windows.CloseServiceHandle(manager)
	return windows.OpenService(manager, windows.StringToUTF16Ptr(servicePrefix+sid()), access)
}

// Opens the pipe, and starts the service where nothing listens yet.
func dial() (*os.File, error) {
	for deadline := time.Now().Add(timeout); ; time.Sleep(50 * time.Millisecond) {
		pipe, err := openPipe(sid())
		if err == nil {
			return pipe, nil
		}
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			service, err := openService(windows.SERVICE_START)
			if err != nil {
				return nil, fmt.Errorf("the service: %w", err)
			}
			err = windows.StartService(service, 0, nil)
			windows.CloseServiceHandle(service)
			if err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
				return nil, fmt.Errorf("starting the service: %w", err)
			}
		} else if !errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return nil, fmt.Errorf("the pipe: %w", err)
		}
		if deadline.Before(time.Now()) {
			return nil, fmt.Errorf("the pipe: %w", err)
		}
	}
}

// The helper's connection, and the tunnel it opened.
type tunnel struct {
	pipe    *os.File
	name    string
	packets chan []byte
	dones   chan *tunhelper.Done
	ended   chan error
	count   atomic.Int64
	bytes   atomic.Int64
}

func open() (*tunnel, error) {
	began := time.Now()
	pipe, err := dial()
	if err != nil {
		return nil, err
	}
	self := &tunnel{pipe: pipe, packets: make(chan []byte, 1024), dones: make(chan *tunhelper.Done), ended: make(chan error, 1)}
	if err := self.send(&tunhelper.Hello{Protocol: tunhelper.Protocol, Open: true}); err != nil {
		return nil, err
	}
	pipe.SetReadDeadline(time.Now().Add(timeout))
	reader, welcome := bufio.NewReaderSize(pipe, tunhelper.FrameMaxByteCount), &tunhelper.Welcome{}
	if err := tunhelper.Read(reader, welcome); err != nil {
		return nil, fmt.Errorf("the helper ended before it answered, after %v: %w", time.Since(began).Round(time.Millisecond), err)
	}
	pipe.SetReadDeadline(time.Time{})
	if self.name = welcome.Device; self.name == "" {
		return nil, fmt.Errorf("the helper opened no tunnel: %w", windows.Errno(welcome.Errno))
	}
	go func() {
		self.ended <- func() error {
			for {
				buffer := make([]byte, tunhelper.FrameMaxByteCount)
				body, isPackets, err := tunhelper.ReadFrame(reader, buffer)
				if err != nil {
					return err
				}
				if !isPackets {
					done := &tunhelper.Done{}
					if err := tunhelper.Decode(body, done); err != nil {
						return err
					}
					self.dones <- done
					continue
				}
				for 0 < len(body) {
					var packet []byte
					if packet, body, err = tunhelper.NextPacket(body); err != nil {
						return err
					}
					self.count.Add(1)
					self.bytes.Add(int64(len(packet)))
					select {
					case self.packets <- packet:
					default:
					}
				}
			}
		}()
	}()
	fmt.Printf("       %q was open after %v\n", self.name, time.Since(began).Round(time.Millisecond))
	return self, nil
}

func (self *tunnel) send(message any) error {
	wire, err := tunhelper.Encode(message)
	if err != nil {
		return err
	}
	_, err = self.pipe.Write(wire)
	return err
}

func (self *tunnel) ask(wanted *tunhelper.Set) (*tunhelper.Done, error) {
	if err := self.send(wanted); err != nil {
		return nil, err
	}
	select {
	case done := <-self.dones:
		return done, nil
	case err := <-self.ended:
		return nil, fmt.Errorf("the helper ended instead of answering: %w", err)
	case <-time.After(timeout):
		return nil, errors.New("the helper didn't answer")
	}
}

func (self *tunnel) set(internet bool) (*tunhelper.Done, error) {
	wanted := &tunhelper.Set{
		Addresses:      []netip.Addr{netip.MustParseAddr(own)},
		Routes:         []netip.Prefix{netip.MustParsePrefix(subnet)},
		Zones:          []string{zone},
		Resolver:       netip.MustParseAddr(other),
		DefaultTraffic: internet,
	}
	if internet {
		wanted.Addresses = append(wanted.Addresses, netip.MustParseAddr(own6))
		wanted.Keep = []netip.Addr{netip.MustParseAddr(kept)}
	}
	return self.ask(wanted)
}

// Takes the computer's internet traffic, or says why not. Whatever happens, this program ends in time, and the helper
// takes everything off then.
func (self *tunnel) takeInternet() error {
	time.AfterFunc(internetTimeout, func() {
		fmt.Println("  NO   it took too long, so it let the internet traffic go")
		os.Exit(1)
	})
	done, err := self.set(true)
	if err != nil {
		return err
	}
	if done.LeftCount != 0 || done.FailedCount != 0 || !done.Names || done.DefaultTraffic != tunhelper.DefaultOn {
		return fmt.Errorf("the helper could not take the internet traffic: %+v: %s", *done, done.Why())
	}
	return nil
}

// Has the helper take everything off, ends, and sees that nothing is left.
func (self *tunnel) end() error {
	if done, err := self.ask(&tunhelper.Set{}); err != nil || done.FailedCount != 0 {
		return fmt.Errorf("the helper did not take everything off: %+v, %v", done, err)
	}
	self.pipe.Close()
	return left(timeout)
}

// What of a tunnel is on, "" for nothing.
func on() string {
	parts := []string{}
	links, _ := net.Interfaces()
	for _, link := range links {
		if strings.HasPrefix(link.Name, "ur tun") {
			parts = append(parts, "the adapter "+link.Name)
		}
	}
	var table *windows.MibIpForwardTable2
	if windows.GetIpForwardTable2(windows.AF_INET, &table) == nil {
		defer windows.FreeMibTable(unsafe.Pointer(table))
		for _, row := range table.Rows() {
			raw := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.DestinationPrefix.Prefix))
			to := netip.PrefixFrom(netip.AddrFrom4(raw.Addr), int(row.DestinationPrefix.PrefixLength)).String()
			if slices.Contains([]string{"0.0.0.0/1", "128.0.0.0/1", kept + "/32", subnet}, to) {
				parts = append(parts, "the route "+to)
			}
		}
	}
	if key, err := registry.OpenKey(registry.LOCAL_MACHINE, namesPath, registry.ENUMERATE_SUB_KEYS); err == nil {
		defer key.Close()
		names, _ := key.ReadSubKeyNames(0)
		for _, name := range names {
			if rule, err := registry.OpenKey(key, name, registry.QUERY_VALUE); err == nil {
				if zones, _, err := rule.GetStringsValue("Name"); err == nil && slices.Contains(zones, "."+zone) {
					parts = append(parts, "the name "+zone)
				}
				rule.Close()
			}
		}
	}
	return strings.Join(parts, ", ")
}

func left(timeout time.Duration) error {
	for deadline := time.Now().Add(timeout); ; time.Sleep(100 * time.Millisecond) {
		still := on()
		if still == "" {
			return nil
		}
		if deadline.Before(time.Now()) {
			return errors.New("this is left: " + still)
		}
	}
}

// The interface by which the computer reaches host now, "" for none.
func wayTo(host string) string {
	var to windows.Sockaddr
	if address := netip.MustParseAddr(host); address.Is4() {
		to = &windows.SockaddrInet4{Addr: address.As4()}
	} else {
		to = &windows.SockaddrInet6{Addr: address.As16()}
	}
	index := uint32(0)
	if windows.GetBestInterfaceEx(to, &index) != nil {
		return ""
	}
	link, err := net.InterfaceByIndex(int(index))
	if err != nil {
		return ""
	}
	return link.Name
}

// Reaches a host of the internet over TCP and then, by a question for a name, over UDP, whose socket looks its way up for
// each packet. Both sockets are bound to the interface link where it is given, as connect binds ur's own
// (egress_windows.go).
func reach(host string, link string) error {
	family, level := "4", windows.IPPROTO_IP
	index := 0
	if link != "" {
		found, err := net.InterfaceByName(link)
		if err != nil {
			return err
		}
		index = found.Index
	}
	// IPv4 takes the number in the network's order of bytes, IPv6 in the computer's
	option := int(int32(binary.NativeEndian.Uint32(binary.BigEndian.AppendUint32(nil, uint32(index)))))
	if netip.MustParseAddr(host).Is6() {
		family, level, option = "6", windows.IPPROTO_IPV6, index
	}
	bind := func(_ string, _ string, conn syscall.RawConn) error {
		// IP_UNICAST_IF and IPV6_UNICAST_IF, which have one number
		const unicastIf = 31
		var bindErr error
		if index != 0 {
			if err := conn.Control(func(fd uintptr) {
				bindErr = windows.SetsockoptInt(windows.Handle(fd), level, unicastIf, option)
			}); err != nil {
				return err
			}
		}
		return bindErr
	}
	conn, err := (&net.Dialer{Timeout: 10 * time.Second, Control: bind}).Dial("tcp"+family, net.JoinHostPort(host, "443"))
	if err != nil {
		return err
	}
	conn.Close()
	socket, err := (&net.ListenConfig{Control: bind}).ListenPacket(context.Background(), "udp"+family, ":0")
	if err != nil {
		return err
	}
	defer socket.Close()
	server := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(host), 53))
	for try := 0; ; try += 1 {
		// one question: which servers has the root of all names
		if _, err := socket.WriteTo([]byte{7, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1}, server); err != nil {
			return err
		}
		socket.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, _, err := socket.ReadFrom(make([]byte, 2048)); err == nil {
			return nil
		} else if 3 <= try {
			return err
		}
	}
}

// Waits for a packet that wanted picks, and answers it.
func (self *tunnel) await(what string, wanted func(packet []byte) bool) ([]byte, error) {
	for deadline := time.After(timeout); ; {
		select {
		case packet := <-self.packets:
			if wanted(packet) {
				return packet, nil
			}
		case err := <-self.ended:
			return nil, fmt.Errorf("the helper ended: %w", err)
		case <-deadline:
			return nil, errors.New("no " + what + " came into the tunnel")
		}
	}
}

func (self *tunnel) write(packet []byte) error {
	frame, _ := tunhelper.AppendPacket(nil, packet)
	_, err := self.pipe.Write(frame)
	return err
}

// Whether packet is IPv4's, of a protocol, for host.
func isFor(packet []byte, protocol byte, host string) bool {
	return 28 <= len(packet) && packet[0]>>4 == 4 && packet[9] == protocol && netip.AddrFrom4([4]byte(packet[16:20])).String() == host
}

func sum(parts ...[]byte) uint16 {
	total := uint32(0)
	for _, part := range parts {
		for i := 0; i < len(part); i += 2 {
			total += uint32(part[i]) << 8
			if i+1 < len(part) {
				total += uint32(part[i+1])
			}
		}
	}
	for 0xffff < total {
		total = total>>16 + total&0xffff
	}
	return ^uint16(total)
}

// Has the system's ping send to host, and answers it out of the tunnel.
func (self *tunnel) ping(host string) error {
	pinged := make(chan error, 1)
	go func() {
		output, err := exec.Command(os.Getenv("SystemRoot")+`\System32\ping.exe`, "-n", "1", "-w", "20000", host).CombinedOutput()
		if err != nil || !strings.Contains(string(output), "TTL=") {
			err = fmt.Errorf("ping heard no answer: %v: %s", err, strings.TrimSpace(string(output)))
		}
		pinged <- err
	}()
	packet, err := self.await("ping", func(packet []byte) bool { return isFor(packet, 1, host) && packet[20] == 8 })
	if err != nil {
		return err
	}
	source, destination := [4]byte(packet[12:16]), [4]byte(packet[16:20])
	copy(packet[12:16], destination[:])
	copy(packet[16:20], source[:])
	message := packet[20:]
	message[0], message[2], message[3] = 0, 0, 0
	binary.BigEndian.PutUint16(message[2:], sum(message))
	if err := self.write(packet); err != nil {
		return err
	}
	return <-pinged
}

// An IPv4 packet with a UDP message.
func udp(source [4]byte, sourcePort uint16, destination [4]byte, port uint16, body []byte) []byte {
	packet := make([]byte, 28, 28+len(body))
	packet[0], packet[8], packet[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(packet[2:], uint16(28+len(body)))
	copy(packet[12:], source[:])
	copy(packet[16:], destination[:])
	binary.BigEndian.PutUint16(packet[10:], sum(packet[:20]))
	binary.BigEndian.PutUint16(packet[20:], sourcePort)
	binary.BigEndian.PutUint16(packet[22:], port)
	binary.BigEndian.PutUint16(packet[24:], uint16(8+len(body)))
	packet = append(packet, body...)
	length := []byte{0, 17, 0, 0}
	binary.BigEndian.PutUint16(length[2:], uint16(8+len(body)))
	binary.BigEndian.PutUint16(packet[26:], sum(packet[12:20], length, packet[20:]))
	return packet
}

// Has the system look host up, and answers its question out of the tunnel.
func (self *tunnel) lookUp() error {
	type answer struct {
		addresses []string
		err       error
	}
	found := make(chan answer, 1)
	go func() {
		addresses, err := net.LookupHost(host)
		found <- answer{addresses: addresses, err: err}
	}()
	asked := string([]byte{4}) + "host" + string([]byte{17}) + "ur-tun-helper-try"
	for {
		var packet []byte
		var err error
		select {
		case found := <-found:
			if found.err != nil || !slices.Contains(found.addresses, hostSays) {
				return fmt.Errorf("the name is %v, %v", found.addresses, found.err)
			}
			return nil
		default:
			packet, err = self.await("question for the name", func(packet []byte) bool {
				return isFor(packet, 17, other) && strings.Contains(string(packet), asked) || 0 < len(found)
			})
		}
		if err != nil {
			return err
		}
		if !isFor(packet, 17, other) {
			continue
		}
		question := packet[28:]
		end := 12
		for end < len(question) && question[end] != 0 {
			end += 1 + int(question[end])
		}
		kind := binary.BigEndian.Uint16(question[end+1:])
		end += 5
		reply := append([]byte{}, question[:end]...)
		binary.BigEndian.PutUint16(reply[2:], 0x8580)
		// one question, and no records but the answer's
		copy(reply[4:12], []byte{0, 1, 0, 0, 0, 0, 0, 0})
		if kind == 1 {
			reply[7] = 1
			reply = append(reply, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4)
			reply = append(reply, netip.MustParseAddr(hostSays).AsSlice()...)
		}
		if err := self.write(udp([4]byte(packet[16:20]), 53, [4]byte(packet[12:16]), binary.BigEndian.Uint16(packet[20:]), reply)); err != nil {
			return err
		}
		if kind == 1 {
			// the system may ask for IPv6 too, and may not
			select {
			case found := <-found:
				if found.err != nil || !slices.Contains(found.addresses, hostSays) {
					return fmt.Errorf("the name is %v, %v", found.addresses, found.err)
				}
				return nil
			case <-time.After(500 * time.Millisecond):
			}
		}
	}
}

func tryTunnel([]string) error {
	// the system now knows that there is no such name, which the tunnel must make it forget
	if addresses, err := net.LookupHost(host); err == nil {
		return fmt.Errorf("the name is %v before there is a tunnel", addresses)
	}
	opened, err := open()
	if err != nil {
		return err
	}
	say("the service opened an adapter for this program, which has no administrator's rights")
	done, err := opened.set(false)
	if err != nil {
		return err
	}
	if done.LeftCount != 0 || done.FailedCount != 0 || !done.Names {
		return fmt.Errorf("the helper could not set everything: %+v: %s", *done, done.Why())
	}
	say("it set an address, a route and a name")
	if err := opened.ping(other); err != nil {
		return err
	}
	say("another program, ping, sent a packet into the tunnel, and heard the answer this program wrote")
	if err := opened.lookUp(); err != nil {
		return err
	}
	say("the system asked for a name under ur.network in the tunnel, which it hadn't found before, and took the answer")
	if err := opened.end(); err != nil {
		return err
	}
	say("nothing of it is left: no name, no address, no adapter")
	return nil
}

func tryRights([]string) error {
	conn, err := dial()
	if err != nil {
		return err
	}
	conn.Close()
	say("this account may start the service")
	for what, access := range map[string]uint32{
		"stop it": windows.SERVICE_STOP, "set it up otherwise": windows.SERVICE_CHANGE_CONFIG, "delete it": windows.DELETE,
		"change who may": windows.WRITE_DAC,
	} {
		if service, err := openService(access); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			windows.CloseServiceHandle(service)
			return fmt.Errorf("the person may %s: %v", what, err)
		}
	}
	programs, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return err
	}
	folder := programs + `\URnetwork Tunnel Helper`
	for _, name := range []string{`\new`, `\ur-tun-helper.exe`, `\wintun.dll`} {
		file, err := os.OpenFile(folder+name, os.O_WRONLY|os.O_CREATE, 0o644)
		if !errors.Is(err, os.ErrPermission) {
			file.Close()
			return fmt.Errorf("the person may write %s: %v", name, err)
		}
	}
	say("it may not stop it, change it or its files")
	name := windows.StringToUTF16Ptr(pipePrefix + sid())
	for _, flags := range []uint32{windows.PIPE_ACCESS_DUPLEX, windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_FIRST_PIPE_INSTANCE} {
		if pipe, err := windows.CreateNamedPipe(name, flags, 0, windows.PIPE_UNLIMITED_INSTANCES, 0, 0, 0, nil); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			windows.CloseHandle(pipe)
			return fmt.Errorf("the person's program may answer in the helper's place: %v", err)
		}
	}
	say("no program of it may answer in the service's place")
	return nil
}

func tryOther(args []string) error {
	pipe, err := openPipe(args[0])
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		pipe.Close()
		return fmt.Errorf("the first account's pipe: %v", err)
	}
	say("another account can't open the first account's pipe")
	return nil
}

func tryInternet(args []string) error {
	before, before6 := wayTo(nobody), wayTo(nobody6)
	if before == "" {
		return errors.New("this computer has no internet now, so this can't be tried")
	}
	fmt.Printf("       IPv4 leaves by %q, IPv6 by %q\n", before, before6)
	if (0 < len(args) && args[0] == "ipv6") != (before6 != "") && 0 < len(args) {
		return errors.New("the network isn't the one that this was to be tried on")
	}
	reaches6 := before6 != "" && reach(public6, "") == nil
	opened, err := open()
	if err != nil {
		return err
	}
	if _, err := opened.set(false); err != nil {
		return err
	}
	if way := wayTo(nobody); way != before {
		return fmt.Errorf("the internet goes by %q before it was asked for", way)
	}
	if err := opened.takeInternet(); err != nil {
		return err
	}
	for host, inTunnel := range map[string]bool{nobody: true, nobody6: true, kept: false} {
		// of two networks that are equally near, Windows takes one and the helper may take the other
		if way := wayTo(host); (way == opened.name) != inTunnel || way == "" {
			return fmt.Errorf("%s goes by %q, and the tunnel is %q", host, way, opened.name)
		}
	}
	if err := opened.ping(nobody); err != nil {
		return err
	}
	say("the internet traffic went into the tunnel, and an answer came back out of it")
	ping := exec.Command(os.Getenv("SystemRoot")+`\System32\ping.exe`, "-6", "-n", "3", "-w", "2000", nobody6)
	ping.Start()
	if _, err := opened.await("IPv6 packet", func(packet []byte) bool {
		return 40 <= len(packet) && packet[0]>>4 == 6 && netip.AddrFrom16([16]byte(packet[24:40])).String() == nobody6
	}); err != nil {
		return err
	}
	ping.Process.Kill()
	say("so did IPv6, " + map[bool]string{true: "which this network has", false: "though this network gives none"}[before6 != ""])
	if err := reach(kept, ""); err != nil {
		return fmt.Errorf("an address that keeps its own way: %w", err)
	}
	if err := reach(public, before); err != nil {
		return fmt.Errorf("a socket that is bound to %s, as ur's own are: %w", before, err)
	}
	say("an address that keeps its own way, and IPv4 sockets bound as ur's own are, went round the tunnel")
	if reaches6 {
		if err := reach(public6, before6); err != nil {
			return fmt.Errorf("an IPv6 socket that is bound to %s, as ur's own are: %w", before6, err)
		}
		say("so did IPv6 sockets bound as ur's own are")
	} else {
		fmt.Println("       IPv6 sockets bound as ur's own are: left out, since this network reaches no IPv6 host")
	}
	if err := opened.lookUp(); err != nil {
		return err
	}
	if _, err := opened.set(false); err != nil {
		return err
	}
	if way := wayTo(nobody); way != before {
		return fmt.Errorf("the internet goes by %q after it was given back", way)
	}
	if way := wayTo(nobody6); way != before6 {
		return fmt.Errorf("IPv6 goes by %q after it was given back", way)
	}
	if err := reach(public, ""); err != nil {
		return fmt.Errorf("the internet after it was given back: %w", err)
	}
	say("the computer has its internet back, while the tunnel is still up")
	return opened.end()
}

func tryHold([]string) error {
	opened, err := open()
	if err != nil {
		return err
	}
	if err := opened.takeInternet(); err != nil {
		return err
	}
	fmt.Println("holding")
	// whatever becomes of who started this, the computer gets its internet back
	time.AfterFunc(holdTimeout, func() {
		fmt.Println("  NO   nobody ended it in time")
		os.Exit(1)
	})
	if err := <-opened.ended; err != io.EOF {
		return fmt.Errorf("the helper's end came as %v", err)
	}
	fmt.Println("the helper ended")
	return nil
}

func tryAgain(args []string) error {
	opened, err := open()
	if err != nil {
		return err
	}
	if done, err := opened.set(true); err != nil || done.DefaultTraffic != tunhelper.DefaultOn {
		return fmt.Errorf("the helper could not take the internet traffic: %+v, %v", done, err)
	}
	if len(args) != 1 {
		return errors.New("which file says that the network is back?")
	}
	allInside := opened.sends()
	fmt.Println("holding")
	for deadline := time.Now().Add(holdTimeout); ; time.Sleep(200 * time.Millisecond) {
		if _, err := os.Stat(args[0]); err == nil {
			break
		}
		// with no network too, the tunnel keeps the traffic
		if done, err := opened.set(true); err != nil {
			return err
		} else if done.DefaultTraffic != tunhelper.DefaultOn {
			return fmt.Errorf("while the network changed the helper let the internet traffic go: %s. Windows refused: %s", done.DefaultTraffic, done.Why())
		}
		if deadline.Before(time.Now()) {
			return errors.New("the network wasn't back in time")
		}
	}
	fmt.Printf("       the way round is by %q now, before ur asks again\n", wayTo(kept))
	// a network that comes back takes a while to have its default route
	for deadline := time.Now().Add(internetTimeout); ; time.Sleep(time.Second) {
		done, err := opened.set(true)
		if err != nil {
			return err
		}
		if done.DefaultTraffic == tunhelper.DefaultOn && wayTo(nobody) == opened.name && wayTo(nobody6) == opened.name && wayTo(kept) != opened.name {
			if err = reach(kept, ""); err == nil {
				break
			}
		}
		if deadline.Before(time.Now()) {
			return fmt.Errorf("on the network that is there now: %+v, %v, %s. The internet goes by %q and %q, what keeps its own way by %q",
				*done, err, done.Why(), wayTo(nobody), wayTo(nobody6), wayTo(kept))
		}
	}
	say("the same tunnel carries the internet traffic again, and what keeps its own way has the new one")
	if err := allInside(); err != nil {
		return err
	}
	if err := opened.end(); err != nil {
		return err
	}
	if err := reach(public, ""); err != nil {
		return fmt.Errorf("the internet after the end: %w", err)
	}
	say("the computer has its internet back")
	return nil
}

// Sends to two hosts that nobody has, as any program may, about once a millisecond, and has each packet's own address say
// which way it went. The answer ends that, and says whether all of them went into the tunnel. One that has no way at all
// goes nowhere, which is no leak.
func (self *tunnel) sends() func() error {
	stop, ended := make(chan struct{}), make(chan struct{})
	insideCount, besideCount := 0, 0
	first, last := time.Time{}, time.Time{}
	go func() {
		defer close(ended)
		for {
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
			}
			for _, host := range []string{nobody, nobody6} {
				conn, err := net.Dial("udp", net.JoinHostPort(host, "9"))
				if err != nil {
					continue
				}
				conn.Write([]byte("try"))
				from := conn.LocalAddr().(*net.UDPAddr)
				conn.Close()
				// the adapter's own link-local address is the tunnel's as well
				if from.IP.String() == own || from.IP.String() == own6 || from.Zone == self.name {
					insideCount += 1
					continue
				}
				besideCount += 1
				if last = time.Now(); first.IsZero() {
					first = last
				}
			}
		}
	}()
	return func() error {
		close(stop)
		<-ended
		if 0 < besideCount || insideCount == 0 {
			return fmt.Errorf("%d packets went into the tunnel and %d beside it, the last %v after the first", insideCount, besideCount, last.Sub(first))
		}
		say(fmt.Sprintf("all %d packets that a program sent meanwhile went into the tunnel", insideCount))
		return nil
	}
}

// How many packets of the tunnel's MTU go through in a few seconds, each way.
func trySpeed([]string) error {
	const (
		duration      = 4 * time.Second
		bodyByteCount = tunhelper.Mtu - 28
	)
	opened, err := open()
	if err != nil {
		return err
	}
	if _, err := opened.set(false); err != nil {
		return err
	}
	conn, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP(own)}, &net.UDPAddr{IP: net.ParseIP(other), Port: 9})
	if err != nil {
		return err
	}
	conn.SetWriteBuffer(4 * 1024 * 1024)
	body, sentCount, before := make([]byte, bodyByteCount), 0, opened.count.Load()
	for end := time.Now().Add(duration); time.Now().Before(end); sentCount += 1 {
		if _, err := conn.Write(body); err != nil {
			return err
		}
	}
	time.Sleep(200 * time.Millisecond)
	rate := func(count int64) string {
		return fmt.Sprintf("%.0f packets and %.0f Mbit a second", float64(count)/duration.Seconds(), float64(count)*tunhelper.Mtu*8/1e6/duration.Seconds())
	}
	fmt.Printf("       into the tunnel: %s, of %d sent\n", rate(opened.count.Load()-before), sentCount)

	// back to the port that sent, as answers: Windows' firewall lets nothing else in
	conn.SetReadBuffer(8 * 1024 * 1024)
	heardCount := atomic.Int64{}
	go func() {
		for buffer := make([]byte, 2048); ; heardCount.Add(1) {
			if _, err := conn.Read(buffer); err != nil {
				return
			}
		}
	}()
	packet := udp([4]byte(netip.MustParseAddr(other).AsSlice()), 9, [4]byte(netip.MustParseAddr(own).AsSlice()),
		uint16(conn.LocalAddr().(*net.UDPAddr).Port), body)
	for _, together := range []int{1, 32} {
		frame := []byte{}
		for range together {
			frame, _ = tunhelper.AppendPacket(frame, packet)
		}
		before, wroteCount := heardCount.Load(), 0
		for end := time.Now().Add(duration); time.Now().Before(end); wroteCount += together {
			if _, err := opened.pipe.Write(frame); err != nil {
				return err
			}
		}
		time.Sleep(200 * time.Millisecond)
		fmt.Printf("       out of it, %d to a write: %s, of %d written\n", together, rate(heardCount.Load()-before), wroteCount)
	}
	conn.Close()
	if heardCount.Load() == 0 {
		return errors.New("nothing came out of the tunnel")
	}
	say("packets went both ways")
	return opened.end()
}

func tryLeft([]string) error {
	return left(10 * time.Second)
}
