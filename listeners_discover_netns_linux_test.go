//go:build linux && !android && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// LSTN-M14-01's switch behind its seam: both of the container discoverer's netlink sockets are made while the switch has
// moved into the first process's namespace, and none outside it; each is NETLINK_SOCK_DIAG, so discovery still opens no
// socket but netlink's; and its dumps read the namespace its sockets were made in, here the test's own, as the seam
// switches nothing.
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

	discoverer, err := listenersOpenInNamespace(DefaultListenersSettings())(4242)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := discoverer.Dump(ctx); err != nil {
		t.Fatal(err)
	}
	if err := discoverer.Close(); err != nil {
		t.Fatal(err)
	}
	stateLock.Lock()
	defer stateLock.Unlock()
	if !slices.Equal(switched, []int{4242, 4242}) || len(sockets) != 2 {
		t.Fatalf("switched %v, opened %v", switched, sockets)
	}
	for _, socket := range sockets {
		if !socket.inside || socket.domain != unix.AF_NETLINK || socket.protocol != unix.NETLINK_SOCK_DIAG {
			t.Errorf("a socket made %+v", socket)
		}
	}
}
