//go:build linux && !android && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// LSTN-M14-01's switch behind its seam: both of the container discoverer's netlink sockets are made, and its port range
// opened, while the switch has moved into the first process's namespace, and none outside it; each socket is
// NETLINK_SOCK_DIAG, so discovery still opens no socket but netlink's; its dumps read the namespace its sockets were made
// in, here the test's own, as the seam switches nothing; and its threshold is the range it opened there, read again at
// each dump, never procRoot's.
func TestListenersNamespaceOpensItsSocketsInTheNamespace(t *testing.T) {
	var stateLock sync.Mutex
	inside := false
	switched := []int{}
	savedSwitch := listenersInNamespace
	listenersInNamespace = func(pid int, work func() error) error {
		func() {
			stateLock.Lock()
			defer stateLock.Unlock()
			switched = append(switched, pid)
			inside = true
		}()
		defer func() {
			stateLock.Lock()
			defer stateLock.Unlock()
			inside = false
		}()
		return work()
	}
	t.Cleanup(func() { listenersInNamespace = savedSwitch })
	type opened struct {
		domain   int
		protocol int
		inside   bool
	}
	sockets := []opened{}
	savedSocket := listenersNetlinkSocket
	listenersNetlinkSocket = func(domain int, typ int, proto int) (int, error) {
		stateLock.Lock()
		sockets = append(sockets, opened{domain: domain, protocol: proto, inside: inside})
		stateLock.Unlock()
		return savedSocket(domain, typ, proto)
	}
	t.Cleanup(func() { listenersNetlinkSocket = savedSocket })
	// the container's range, as its namespace's file would read
	rangePath := filepath.Join(t.TempDir(), "ip_local_port_range")
	if err := os.WriteFile(rangePath, []byte("45000\t60999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	type openedFile struct {
		name   string
		inside bool
	}
	files := []openedFile{}
	savedOpen := listenersOpenProcFile
	listenersOpenProcFile = func(name string) (*os.File, error) {
		stateLock.Lock()
		files = append(files, openedFile{name: name, inside: inside})
		stateLock.Unlock()
		return os.Open(rangePath)
	}
	t.Cleanup(func() { listenersOpenProcFile = savedOpen })

	discoverer, err := listenersOpenInNamespace(DefaultListenersSettings())(4242)
	if err != nil {
		t.Fatal(err)
	}
	if first := discoverer.EphemeralFirstPort(); first != 45000 {
		t.Fatalf("the container's range reads %d", first)
	}
	if err := os.WriteFile(rangePath, []byte("46000\t60999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := discoverer.Dump(ctx); err != nil {
		t.Fatal(err)
	}
	if first := discoverer.EphemeralFirstPort(); first != 46000 {
		t.Fatalf("the container's range read again reads %d", first)
	}
	if err := discoverer.Close(); err != nil {
		t.Fatal(err)
	}
	stateLock.Lock()
	defer stateLock.Unlock()
	if !slices.Equal(switched, []int{4242, 4242, 4242}) || len(sockets) != 2 {
		t.Fatalf("switched %v, opened %v", switched, sockets)
	}
	if len(files) != 1 || files[0].name != "/proc/sys/net/ipv4/ip_local_port_range" || !files[0].inside {
		t.Fatalf("the range opened %+v", files)
	}
	for _, socket := range sockets {
		if !socket.inside || socket.domain != unix.AF_NETLINK || socket.protocol != unix.NETLINK_SOCK_DIAG {
			t.Errorf("a socket made %+v", socket)
		}
	}
}

// A container whose range does not open in its namespace reads LinuxEphemeralFirstPort, never the daemon's own range
// (LSTN-M14-01): the file in the daemon's namespace shows the daemon's.
func TestListenersNamespaceRangeThatDoesNotOpenReadsTheDefault(t *testing.T) {
	savedSwitch := listenersInNamespace
	listenersInNamespace = func(pid int, work func() error) error {
		return work()
	}
	t.Cleanup(func() { listenersInNamespace = savedSwitch })
	savedOpen := listenersOpenProcFile
	listenersOpenProcFile = func(name string) (*os.File, error) {
		return nil, errors.New("the namespace's file does not open")
	}
	t.Cleanup(func() { listenersOpenProcFile = savedOpen })
	settings := DefaultListenersSettings()
	settings.LinuxEphemeralFirstPort = 40001
	discoverer, err := listenersOpenInNamespace(settings)(4242)
	if err != nil {
		t.Fatal(err)
	}
	defer discoverer.Close()
	if first := discoverer.EphemeralFirstPort(); first != 40001 {
		t.Fatalf("a range that did not open reads %d", first)
	}
}
