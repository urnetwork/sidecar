// What try does Linux' own way.

package main

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	systemName = "Linux"
	// a tun's packet has struct virtio_net_hdr in front, as the helper opens it
	headerByteCount = 10
	// Names belong to a link, so each account's tunnel has its own.
	namesOfEach = true
)

// Nothing is left for the kernel to do.
func answerHeader(header []byte) { clear(header) }

func bind(fd int, index int, ipv6 bool) error {
	return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_BINDTOIFINDEX, index)
}

func pingOnce(host string) *exec.Cmd { return system("ping", "-n", "-c", "1", "-W", "10", host) }
func pingIpv6(host string) *exec.Cmd { return system("ping", "-n", "-6", "-c", "3", host) }

// A program of the system's, by its full path: distributions keep it in different folders.
func system(name string, args ...string) *exec.Cmd {
	for _, folder := range []string{"/usr/bin/", "/bin/", "/usr/sbin/"} {
		if _, err := os.Stat(folder + name); err == nil {
			return exec.Command(folder+name, args...)
		}
	}
	return exec.Command("/sbin/"+name, args...)
}

// The names go with the link.
func nameLeft() error { return nil }

// The interface by which the computer reaches host now, "" for none.
func wayTo(host string) string {
	output, _ := system("ip", "-o", "route", "get", host).Output()
	_, rest, _ := strings.Cut(string(output), " dev ")
	name, _, _ := strings.Cut(rest, " ")
	return name
}

func tryRefused(args []string) error {
	return errors.New("on Linux any program of the account is heard")
}

// Has systemd-resolved look up a name of the zone, which has to ask the resolver through the tunnel, and one that isn't of
// it, which must not.
func (self *tunnel) namesGo() (string, error) {
	asks := func(name string, wait time.Duration) bool {
		asking := system("resolvectl", "query", "--cache=no", name)
		if asking.Start() != nil {
			return false
		}
		defer func() {
			asking.Process.Kill()
			asking.Wait()
		}()
		label, _, _ := strings.Cut(name, ".")
		self.device.SetDeadline(time.Now().Add(wait))
		buffer := make([]byte, 2048)
		for {
			count, err := self.device.Read(buffer)
			if err != nil {
				return false
			}
			packet := buffer[headerByteCount:max(count, headerByteCount)]
			if 28 <= len(packet) && packet[0]>>4 == 4 && packet[9] == unix.IPPROTO_UDP && bytes.Contains(packet[28:], []byte(label)) {
				return netip.AddrFrom4([4]byte(packet[16:20])) == netip.MustParseAddr(other) && packet[22] == 0 && packet[23] == 53
			}
		}
	}
	if !asks("inside-try."+zone, timeout) {
		return "", fmt.Errorf("systemd-resolved didn't ask for a name of %s through the tunnel", zone)
	}
	if asks("outside-try.example.com", 2*time.Second) {
		return "", errors.New("systemd-resolved asked for another name through the tunnel")
	}
	return "systemd-resolved asked for a name of ours through the tunnel, and for no other", nil
}
