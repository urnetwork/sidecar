//go:build darwin || linux

// try is the person's end in try-on-a-mac.sh and try-on-linux.sh: without root, it calls the helper at the socket it is
// given and sees what the computer does then. It changes nothing by itself. What the two systems do their own way is in
// system_darwin.go and system_linux.go.
//
//	try tunnel <socket>     opens a tunnel for the test range, answers a ping through it, and ends it
//	try refused <socket>    on a Mac, is told that no program but ur is heard
//	try internet <socket>   takes the computer's internet traffic for a moment, and sees which way each packet goes
//	try hold <socket>       takes it and waits to be killed, or for the helper to be
//	try other <socket> <another account's socket>
//	                        as another account: isn't heard there, and is left what the first account doesn't have
//	try again <socket>      takes it, asks for it over and over as ur does while the network changes, until a line comes,
//	                        and once more on the network that is there then. It sends without a pause meanwhile, and
//	                        sees that nothing leaves beside the tunnel
//	try clear <socket>      only says hello, so that the helper takes off what one that was killed left

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/urnetwork/sidecar/tunhelper"
)

const (
	own    = "100.127.255.1"
	own6   = "fd12:3456:789a::1"
	other  = "100.127.255.2"
	subnet = "100.127.255.0/24"
	// a name nothing has, for the system's resolver to be asked about in the file's place
	zone = "ur-tun-helper-try.ur.network"

	// A test destination, a host resolver from a previous build and a public endpoint.
	nobody          = "203.0.113.1"
	nobody6         = "2001:db8::1"
	formerResolver  = "1.1.1.1"
	formerResolver6 = "2606:4700:4700::1111"
	public          = "8.8.8.8"
	public6         = "2001:4860:4860::8888"

	timeout = 15 * time.Second
	// how long the internet traffic is taken at most, whatever happens
	internetTimeout = 40 * time.Second
)

func main() {
	modes := map[string]func(args []string) error{
		"tunnel": tryTunnel, "refused": tryRefused, "internet": tryInternet, "hold": tryHold, "other": tryOther,
		"again": tryAgain, "clear": tryClear,
	}
	if len(os.Args) < 3 || modes[os.Args[1]] == nil {
		fmt.Println("try-on-a-mac.sh and try-on-linux.sh start this")
		os.Exit(2)
	}
	if os.Geteuid() == 0 {
		fmt.Println("  NO   this program must not be root: that is what is tried")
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

// The helper's connection, and the tunnel it opened.
type tunnel struct {
	conn   *net.UnixConn
	device *os.File
	name   string
}

// Says hello, and takes the tunnel's descriptor where one is asked for.
func call(socketPath string, open bool) (*tunnel, *tunhelper.Welcome, error) {
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		return nil, nil, fmt.Errorf("the helper's socket: %w", err)
	}
	conn.SetDeadline(time.Now().Add(timeout))
	if err := send(conn, &tunhelper.Hello{Protocol: tunhelper.Protocol, Open: open}); err != nil {
		return nil, nil, err
	}
	start, rights := make([]byte, 1), make([]byte, unix.CmsgSpace(4))
	_, rightsByteCount, _, _, err := conn.ReadMsgUnix(start, rights)
	if err != nil {
		return nil, nil, fmt.Errorf("the helper ended before it answered: %w", err)
	}
	welcome := &tunhelper.Welcome{}
	if err := tunhelper.Read(io.MultiReader(bytes.NewReader(start), conn), welcome); err != nil {
		return nil, nil, err
	}
	if !open || welcome.Refused {
		conn.Close()
		return nil, welcome, nil
	}
	messages, err := unix.ParseSocketControlMessage(rights[:rightsByteCount])
	if err != nil || len(messages) == 0 {
		return nil, nil, fmt.Errorf("no descriptor came with the answer: %v", err)
	}
	fds, err := unix.ParseUnixRights(&messages[0])
	if err != nil || len(fds) == 0 {
		return nil, nil, fmt.Errorf("no descriptor came with the answer: %v", err)
	}
	unix.SetNonblock(fds[0], true)
	return &tunnel{conn: conn, device: os.NewFile(uintptr(fds[0]), "tunnel"), name: welcome.Device}, welcome, nil
}

func open(socketPath string) (*tunnel, error) {
	opened, welcome, err := call(socketPath, true)
	if err == nil && opened == nil {
		err = fmt.Errorf("the helper opened nothing: %+v", *welcome)
	}
	return opened, err
}

func send(conn *net.UnixConn, message any) error {
	wire, err := tunhelper.Encode(message)
	if err != nil {
		return err
	}
	_, err = conn.Write(wire)
	return err
}

func (self *tunnel) set(internet bool) (*tunhelper.Done, error) {
	wanted := &tunhelper.Set{
		Addresses:      []netip.Addr{netip.MustParseAddr(own), netip.MustParseAddr(own6)},
		Routes:         []netip.Prefix{netip.MustParsePrefix(subnet)},
		Zones:          []string{zone},
		Resolver:       netip.MustParseAddr(other),
		DefaultTraffic: internet,
		TunnelDns:      internet,
	}
	if internet {
		// The previous build sent this list. It must have no effect on the route.
		wanted.Keep = []netip.Addr{netip.MustParseAddr(formerResolver), netip.MustParseAddr(formerResolver6)}
	}
	self.conn.SetDeadline(time.Now().Add(timeout))
	if err := send(self.conn, wanted); err != nil {
		return nil, err
	}
	done := &tunhelper.Done{}
	if err := tunhelper.Read(self.conn, done); err != nil {
		return nil, fmt.Errorf("the helper ended instead of answering: %w", err)
	}
	return done, nil
}

func whyOf(done *tunhelper.Done) string {
	if why := done.Why(); why != "" {
		return why
	}
	return "nothing"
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
		return fmt.Errorf("the helper could not take the internet traffic: %s. "+systemName+" refused: %s", done.DefaultTraffic, whyOf(done))
	}
	return nil
}

// Asks the helper to end, and sees that everything is off.
func (self *tunnel) end() error {
	self.conn.CloseWrite()
	self.conn.SetDeadline(time.Now().Add(timeout))
	if _, err := self.conn.Read(make([]byte, 1)); err != io.EOF {
		return fmt.Errorf("the helper did not end when asked: %v", err)
	}
	if err := nameLeft(); err != nil {
		return err
	}
	self.device.Close()
	for deadline := time.Now().Add(timeout); ; time.Sleep(50 * time.Millisecond) {
		link, err := net.InterfaceByName(self.name)
		if err != nil {
			return nil
		}
		if addresses, _ := link.Addrs(); !strings.Contains(fmt.Sprint(addresses), own) {
			// the number is another program's already
			return nil
		}
		if deadline.Before(time.Now()) {
			return errors.New(self.name + " is left")
		}
	}
}

// Connects to a host of the internet and hangs up, bound to the interface link where it is given.
func reach(host string, link string) error {
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	if link != "" {
		found, err := net.InterfaceByName(link)
		if err != nil {
			return err
		}
		dialer.Control = func(network string, address string, conn syscall.RawConn) error {
			var bindErr error
			err := conn.Control(func(fd uintptr) {
				bindErr = bind(int(fd), found.Index, strings.Contains(host, ":"))
			})
			return errors.Join(err, bindErr)
		}
	}
	conn, err := dialer.DialContext(context.Background(), "tcp", net.JoinHostPort(host, "443"))
	if err != nil {
		return err
	}
	return conn.Close()
}

// Has the system's ping send to host, and answers it out of the tunnel.
func (self *tunnel) ping(host string) error {
	pinged := make(chan error, 1)
	go func() {
		output, err := pingOnce(host).CombinedOutput()
		if err != nil {
			err = fmt.Errorf("ping heard no answer: %w: %s", err, strings.TrimSpace(string(output)))
		}
		pinged <- err
	}()
	if err := answerPing(self.device, host); err != nil {
		return err
	}
	return <-pinged
}

// Has the system's ping send to the IPv6 host, and waits for that packet in the tunnel.
func (self *tunnel) sees(host string) error {
	pinging := pingIpv6(host)
	if err := pinging.Start(); err != nil {
		return err
	}
	defer func() {
		pinging.Process.Kill()
		pinging.Wait()
	}()
	self.device.SetDeadline(time.Now().Add(timeout))
	buffer := make([]byte, 2048)
	for {
		count, err := self.device.Read(buffer)
		if err != nil {
			return fmt.Errorf("no packet for %s came into the tunnel: %w", host, err)
		}
		if packet := buffer[headerByteCount:max(count, headerByteCount)]; 40 <= len(packet) && packet[0]>>4 == 6 &&
			netip.AddrFrom16([16]byte(packet[24:40])) == netip.MustParseAddr(host) {
			return nil
		}
	}
}

func tryTunnel(args []string) error {
	opened, err := open(args[0])
	if err != nil {
		return err
	}
	say("the helper opened " + opened.name + " as root and handed it to this program, which runs as user " + fmt.Sprint(os.Getuid()))
	done, err := opened.set(false)
	if err != nil {
		return err
	}
	if done.LeftCount != 0 || done.FailedCount != 0 || !done.Names {
		return fmt.Errorf("the helper could not set everything. Left to others: %d, names: %v, "+systemName+" refused: %s", done.LeftCount, done.Names, whyOf(done))
	}
	say("it set an address, a route and a name")
	if err := opened.ping(other); err != nil {
		return err
	}
	say("another program, ping, sent a packet into the tunnel, and heard the answer this program wrote, without root")
	if what, err := opened.namesGo(); err != nil {
		return err
	} else if what != "" {
		say(what)
	}
	if err := opened.end(); err != nil {
		return err
	}
	say("nothing of it is left: no name, no address, no interface")
	return nil
}

// Each check goes on where the one before it failed, so that one run tells all.
func tryInternet(args []string) error {
	before, before6 := wayTo(nobody), wayTo(nobody6)
	if before == "" {
		return errors.New("this computer has no internet now, so this can't be tried")
	}
	wrongCount := 0
	check := func(what string, err error) {
		if err != nil {
			fmt.Printf("  NO   %s: %v\n", what, err)
			wrongCount += 1
			return
		}
		say(what)
	}
	// what this network lets through without a tunnel, which is all that can be asked of it with one
	has6 := before6 != "" && reach(public6, before6) == nil
	check("before: a socket bound to "+before+" reaches a host of the internet", reach(public, before))
	if !has6 {
		fmt.Println("       no host of the internet answers by IPv6 on this network, so its bound sockets aren't tried")
	}
	opened, err := open(args[0])
	if err != nil {
		return err
	}
	if _, err := opened.set(false); err != nil {
		return err
	}
	ways := func(when string, into string, into6 string) {
		for _, c := range []struct{ host, want string }{
			{host: nobody, want: into}, {host: public, want: into}, {host: formerResolver, want: into},
			{host: nobody6, want: into6}, {host: public6, want: into6}, {host: formerResolver6, want: into6},
		} {
			// a computer with no IPv6 may refuse the tunnel's
			if way := wayTo(c.host); way != c.want && (before6 != "" || !strings.Contains(c.host, ":")) {
				check(when+", "+c.host, fmt.Errorf("it goes by %q, not %q", way, c.want))
			}
		}
	}
	ways("before it was asked for", before, before6)
	if err := opened.takeInternet(); err != nil {
		return err
	}
	ways("with the internet traffic taken", opened.name, opened.name)
	check("the computer's internet traffic went into the tunnel, and an answer came back out of it", opened.ping(nobody))
	if before6 != "" {
		check("its IPv6 went into the tunnel too, and not out beside it", opened.sees(nobody6))
	}
	check("a socket that is bound to "+before+", as ur's own are, went round the tunnel", reach(public, before))
	if has6 {
		check("an IPv6 socket that is bound to "+before6+" went round the tunnel", reach(public6, before6))
	}
	// as ur asks again whenever something on the computer changes
	if err := opened.takeInternet(); err != nil {
		check("asked for again", err)
	}
	if done, err := opened.set(false); err != nil {
		return err
	} else if done.FailedCount != 0 || done.DefaultTraffic != "" {
		check("the internet traffic given back", fmt.Errorf(""+systemName+" refused %s", whyOf(done)))
	}
	ways("after it was given back", before, before6)
	check("the computer has its internet back, while the tunnel is still up", reach(public, ""))
	check("the tunnel ended, and nothing of it is left", opened.end())
	if 0 < wrongCount {
		return fmt.Errorf("%d of these went wrong", wrongCount)
	}
	return nil
}

func tryHold(args []string) error {
	opened, err := open(args[0])
	if err != nil {
		return err
	}
	if err := opened.takeInternet(); err != nil {
		return err
	}
	fmt.Println("holding " + opened.name)
	opened.conn.SetDeadline(time.Time{})
	if _, err := opened.conn.Read(make([]byte, 1)); err != io.EOF {
		return fmt.Errorf("the helper's end came as %v", err)
	}
	// as ur does then: the tunnel goes with this descriptor
	opened.device.Close()
	fmt.Println("the helper ended")
	return nil
}

func tryOther(args []string) error {
	if conn, err := net.Dial("unix", args[1]); err == nil {
		conn.Close()
		return errors.New("another account's program reached the first account's helper")
	} else if !errors.Is(err, unix.EACCES) {
		return fmt.Errorf("the first account's socket: %w", err)
	}
	say(fmt.Sprintf("a program of another account, user %d, can't open the first account's socket", os.Getuid()))
	opened, err := open(args[0])
	if err != nil {
		return err
	}
	done, err := opened.set(true)
	if err != nil {
		return err
	}
	if done.LeftCount != 1 || done.Names || done.DefaultTraffic != tunhelper.DefaultHalfInUse {
		return fmt.Errorf("the first account's tunnel wasn't left alone: %d routes left to it, names: %v, internet: %s, "+systemName+" refused: %s",
			done.LeftCount, done.Names, done.DefaultTraffic, whyOf(done))
	}
	say("with a helper and a tunnel of its own, it took nothing from the first: not the route, not the internet, nor the name, which goes with the route to its server")
	return nil
}

func tryAgain(args []string) error {
	opened, err := open(args[0])
	if err != nil {
		return err
	}
	done, err := opened.set(true)
	if err != nil {
		return err
	}
	if done.DefaultTraffic != tunhelper.DefaultOn {
		return fmt.Errorf("the helper could not take the internet traffic: %s. "+systemName+" refused: %s", done.DefaultTraffic, whyOf(done))
	}
	allInside := opened.sends()
	giveUp := time.AfterFunc(2*time.Minute, func() {
		fmt.Println("  NO   nothing came for two minutes, so it let the internet traffic go")
		os.Exit(1)
	})
	line := make(chan struct{})
	go func() {
		defer close(line)
		bufio.NewReader(os.Stdin).ReadString('\n')
	}()
	for waiting := true; waiting; {
		select {
		case <-line:
			waiting = false
		case <-time.After(200 * time.Millisecond):
			// with no network too, the tunnel keeps the traffic
			if done, err := opened.set(true); err != nil {
				return err
			} else if done.DefaultTraffic != tunhelper.DefaultOn {
				return fmt.Errorf("while the network changed the helper let the internet traffic go: %s. "+systemName+" refused: %s", done.DefaultTraffic, whyOf(done))
			}
		}
	}
	giveUp.Stop()
	// a network that comes back takes a while to have its default route
	for deadline := time.Now().Add(2 * internetTimeout); ; time.Sleep(time.Second) {
		done, err := opened.set(true)
		if err != nil {
			return err
		}
		if done.DefaultTraffic == tunhelper.DefaultOn && wayTo(nobody) == opened.name && wayTo(formerResolver) == opened.name && done.Names {
			break
		}
		if deadline.Before(time.Now()) {
			return fmt.Errorf("on the network that is there now: %s, by %q and by %q for the former resolver, "+systemName+" refused: %s, %v",
				done.DefaultTraffic, wayTo(nobody), wayTo(formerResolver), whyOf(done), err)
		}
	}
	say("the same tunnel carries internet traffic and the former resolver after the network change")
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
	// how long it was from the first packet beside the tunnel to the last one, of those with none inside in between
	longest, first := time.Duration(0), time.Time{}
	go func() {
		defer close(ended)
		for {
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
			}
			beside := false
			for _, host := range []string{nobody, nobody6} {
				conn, err := net.Dial("udp", net.JoinHostPort(host, "9"))
				if err != nil {
					continue
				}
				conn.Write([]byte("try"))
				if from := conn.LocalAddr().(*net.UDPAddr).IP.String(); from == own || from == own6 {
					insideCount += 1
				} else {
					besideCount += 1
					beside = true
				}
				conn.Close()
			}
			if !beside {
				first = time.Time{}
			} else if first.IsZero() {
				first = time.Now()
			}
			if beside {
				longest = max(longest, time.Since(first))
			}
		}
	}()
	return func() error {
		close(stop)
		<-ended
		if 0 < besideCount || insideCount == 0 {
			return fmt.Errorf("%d packets went into the tunnel and %d beside it, for %v at the longest", insideCount, besideCount, longest)
		}
		say(fmt.Sprintf("all %d packets that a program sent meanwhile went into the tunnel", insideCount))
		return nil
	}
}

func tryClear(args []string) error {
	_, _, err := call(args[0], false)
	return err
}

// Reads until the ping comes, and answers it: the addresses change places and the request becomes a reply.
func answerPing(device *os.File, host string) error {
	device.SetDeadline(time.Now().Add(timeout))
	buffer := make([]byte, 2048)
	for {
		count, err := device.Read(buffer)
		if err != nil {
			return fmt.Errorf("reading the tunnel: %w", err)
		}
		packet := buffer[headerByteCount:max(count, headerByteCount)]
		if len(packet) < 28 || packet[0]>>4 != 4 || packet[9] != 1 {
			continue
		}
		message := packet[int(packet[0]&0xf)*4:]
		if len(message) < 8 || message[0] != 8 || netip.AddrFrom4([4]byte(packet[16:20])) != netip.MustParseAddr(host) {
			continue
		}
		source, destination := [4]byte(packet[12:16]), [4]byte(packet[16:20])
		copy(packet[12:16], destination[:])
		copy(packet[16:20], source[:])
		message[0], message[2], message[3] = 0, 0, 0
		sum := uint32(0)
		for i := 0; i < len(message); i += 2 {
			word := uint32(message[i]) << 8
			if i+1 < len(message) {
				word |= uint32(message[i+1])
			}
			sum += word
		}
		for 0xffff < sum {
			sum = sum>>16 + sum&0xffff
		}
		message[2], message[3] = byte(^sum>>8), byte(^sum)
		answerHeader(buffer[:headerByteCount])
		if _, err := device.Write(buffer[:count]); err != nil {
			return fmt.Errorf("writing into the tunnel: %w", err)
		}
		return nil
	}
}
