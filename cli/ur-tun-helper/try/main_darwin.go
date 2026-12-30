// try is the person's end in try-on-a-mac.sh: without root, it opens a tunnel by the helper at the socket it is given,
// sends a ping into the test range, reads it from the tunnel, writes the answer back, and sees ping hear it. It changes
// nothing by itself.

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/urnetwork/sidecar/cli/tunhelper"
)

const (
	own    = "100.127.255.1"
	other  = "100.127.255.2"
	subnet = "100.127.255.0/24"
	// a name nothing has, for the system's resolver to be asked about in the file's place
	zone = "ur-tun-helper-try.ur.network"

	timeout = 15 * time.Second
	// a utun's packet has its family in front, 4 bytes
	familyByteCount = 4
)

func main() {
	if len(os.Args) != 2 {
		fmt.Println("try-on-a-mac.sh starts this")
		os.Exit(2)
	}
	if err := try(os.Args[1]); err != nil {
		fmt.Println("  NO  ", err)
		os.Exit(1)
	}
}

func say(what string) {
	fmt.Println("  yes ", what)
}

func try(socketPath string) error {
	if os.Geteuid() == 0 {
		return errors.New("this program must not be root: that is what is tried")
	}
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		return fmt.Errorf("launchd's socket: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	if err := send(conn, &tunhelper.Hello{Protocol: tunhelper.Protocol, Open: true}); err != nil {
		return err
	}
	start, rights := make([]byte, 1), make([]byte, unix.CmsgSpace(4))
	_, rightsByteCount, _, _, err := conn.ReadMsgUnix(start, rights)
	if err != nil {
		return fmt.Errorf("the helper ended before it answered: %w", err)
	}
	welcome := &tunhelper.Welcome{}
	if err := tunhelper.Read(io.MultiReader(bytes.NewReader(start), conn), welcome); err != nil {
		return err
	}
	messages, err := unix.ParseSocketControlMessage(rights[:rightsByteCount])
	if err != nil || len(messages) == 0 {
		return fmt.Errorf("no descriptor came with the answer: %v", err)
	}
	fds, err := unix.ParseUnixRights(&messages[0])
	if err != nil || len(fds) == 0 {
		return fmt.Errorf("no descriptor came with the answer: %v", err)
	}
	unix.SetNonblock(fds[0], true)
	device := os.NewFile(uintptr(fds[0]), "utun")
	defer device.Close()
	say("the helper opened " + welcome.Device + " as root and handed it to this program, which runs as user " + fmt.Sprint(os.Getuid()))

	done, err := set(conn, &tunhelper.Set{
		Addresses: []netip.Addr{netip.MustParseAddr(own)},
		Routes:    []netip.Prefix{netip.MustParsePrefix(subnet)},
		Zones:     []string{zone},
		Resolver:  netip.MustParseAddr(other),
	})
	if err != nil {
		return err
	}
	if done.LeftCount != 0 || done.FailedCount != 0 || !done.Names {
		return fmt.Errorf("the helper could not set everything: %+v", *done)
	}
	say("it set an address, a route and a name")

	pinged := make(chan error, 1)
	go func() {
		output, err := exec.Command("/sbin/ping", "-c", "1", "-t", "10", other).CombinedOutput()
		if err != nil {
			err = fmt.Errorf("ping heard no answer: %w: %s", err, strings.TrimSpace(string(output)))
		}
		pinged <- err
	}()
	if err := answerPing(device); err != nil {
		return err
	}
	say("this program, without root, read a packet from the tunnel and wrote one into it")
	if err := <-pinged; err != nil {
		return err
	}
	say("another program, ping, reached " + other + " through the tunnel")

	// the end: the helper takes off its things, then this descriptor's close takes the interface
	conn.CloseWrite()
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
		return fmt.Errorf("the helper did not end when asked: %v", err)
	}
	if _, err := os.Stat("/etc/resolver/" + zone); !os.IsNotExist(err) {
		return errors.New("the name's file is left")
	}
	device.Close()
	for deadline := time.Now().Add(timeout); ; time.Sleep(50 * time.Millisecond) {
		link, err := net.InterfaceByName(welcome.Device)
		if err != nil {
			break
		}
		if addresses, _ := link.Addrs(); deadline.Before(time.Now()) || !strings.Contains(fmt.Sprint(addresses), own) {
			if deadline.Before(time.Now()) {
				return errors.New(welcome.Device + " is left")
			}
			// the number is another program's already
			break
		}
	}
	say("nothing of it is left: no name, no address, no interface")
	return nil
}

func send(conn *net.UnixConn, message any) error {
	wire, err := tunhelper.Encode(message)
	if err != nil {
		return err
	}
	_, err = conn.Write(wire)
	return err
}

func set(conn *net.UnixConn, wanted *tunhelper.Set) (*tunhelper.Done, error) {
	if err := send(conn, wanted); err != nil {
		return nil, err
	}
	done := &tunhelper.Done{}
	if err := tunhelper.Read(conn, done); err != nil {
		return nil, fmt.Errorf("the helper ended instead of answering: %w", err)
	}
	return done, nil
}

// Reads until the ping comes, and answers it: the addresses change places and the request becomes a reply.
func answerPing(device *os.File) error {
	device.SetDeadline(time.Now().Add(timeout))
	buffer := make([]byte, 2048)
	for {
		count, err := device.Read(buffer)
		if err != nil {
			return fmt.Errorf("reading the tunnel: %w", err)
		}
		packet := buffer[familyByteCount:max(count, familyByteCount)]
		if len(packet) < 28 || packet[0]>>4 != 4 || packet[9] != 1 {
			continue
		}
		message := packet[int(packet[0]&0xf)*4:]
		if len(message) < 8 || message[0] != 8 || netip.AddrFrom4([4]byte(packet[16:20])) != netip.MustParseAddr(other) {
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
		if _, err := device.Write(buffer[:count]); err != nil {
			return fmt.Errorf("writing into the tunnel: %w", err)
		}
		return nil
	}
}
