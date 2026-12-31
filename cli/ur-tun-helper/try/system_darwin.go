// What try does the Mac's own way.

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	systemName = "macOS"
	// a utun's packet has its family in front
	headerByteCount = 4
	// A name has one file in /etc/resolver, which the first account's tunnel has.
	namesOfEach = false
)

// The family stays as it came.
func answerHeader(header []byte) {}

func bind(fd int, index int, ipv6 bool) error {
	if ipv6 {
		return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, index)
	}
	return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_BOUND_IF, index)
}

func pingOnce(host string) *exec.Cmd { return exec.Command("/sbin/ping", "-c", "1", "-t", "10", host) }
func pingIpv6(host string) *exec.Cmd { return exec.Command("/sbin/ping6", "-c", "3", host) }

func nameLeft() error {
	if _, err := os.Stat("/etc/resolver/" + zone); !os.IsNotExist(err) {
		return errors.New("the name's file is left")
	}
	return nil
}

func (self *tunnel) namesGo() (string, error) { return "", nil }

// The interface by which the computer reaches host now, "" for none.
func wayTo(host string) string {
	args := []string{"-n", "get", host}
	if strings.Contains(host, ":") {
		args = []string{"-n", "get", "-inet6", host}
	}
	output, _ := exec.Command("/sbin/route", args...).Output()
	for _, line := range strings.Split(string(output), "\n") {
		if name, ok := strings.CutPrefix(strings.TrimSpace(line), "interface: "); ok {
			return name
		}
	}
	return ""
}

func tryRefused(args []string) error {
	opened, welcome, err := call(args[0], true)
	if err != nil {
		return err
	}
	if opened != nil || !welcome.Refused || welcome.Device != "" {
		return fmt.Errorf("a program that isn't ur was heard: %+v", *welcome)
	}
	say("a helper that ur installed doesn't hear this program, which URnetwork didn't sign")
	return nil
}
