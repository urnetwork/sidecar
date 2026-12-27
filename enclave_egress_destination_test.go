//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/protocol"
)

type testEnclaveEgressLink struct {
	source  connect.TransferPath
	receive connect.ReceivePacketFunction

	stateLock sync.Mutex
	sent      int
	closed    int
}

func (self *testEnclaveEgressLink) Source() connect.TransferPath { return self.source }

func (self *testEnclaveEgressLink) ProvideMode() protocol.ProvideMode {
	return protocol.ProvideMode_Public
}

func (self *testEnclaveEgressLink) SendPacket(source connect.TransferPath, provideMode protocol.ProvideMode, packet []byte, timeout time.Duration) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if source != self.source || provideMode != protocol.ProvideMode_Public || 0 < self.closed {
		return false
	}
	self.sent += 1
	return true
}

func (self *testEnclaveEgressLink) Exit() (Id, string, bool, <-chan struct{}) {
	return Id{}, "", false, nil
}

func (self *testEnclaveEgressLink) Close() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.closed += 1
}

func (self *testEnclaveEgressLink) counts() (int, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.sent, self.closed
}

// Opens a link each time but the first.
type testEnclaveEgressLinks struct {
	stateLock sync.Mutex
	tries     int
	links     []*testEnclaveEgressLink
	ended     chan struct{}
}

func (self *testEnclaveEgressLinks) OpenLink(ctx context.Context, args *SidecarEgressLinkArgs, receive connect.ReceivePacketFunction) (SidecarEgressLink, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.tries += 1
	if self.tries == 1 {
		return nil, errors.New("no exit yet")
	}
	link := &testEnclaveEgressLink{source: connect.SourceId(connect.NewId()), receive: receive}
	self.links = append(self.links, link)
	return link, nil
}

func (self *testEnclaveEgressLinks) ends() (<-chan struct{}, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ended = make(chan struct{})
	return self.ended, nil
}

// auto's way out stands only while auto does: it is opened again after a refusal and after its generation ended, its
// packets leave as the link's own, and once it is turned off nothing goes out or comes in over it.
func TestEnclaveEgressDestination(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		links := &testEnclaveEgressLinks{}
		destination := newEnclaveEgressDestination(t.Context(), enclaveEgressDestinationArgs{links: links, ends: links.ends, retry: 10 * time.Second})
		defer destination.Close()
		received, changes := 0, 0
		destination.SetReceive(func(connect.TransferPath, protocol.ProvideMode, *connect.IpPath, []byte) { received += 1 })
		defer destination.AddChangeCallback(func() { changes += 1 })()
		synctest.Wait()
		if destination.Client() != nil || links.tries != 0 {
			t.Fatal("it opened a link before auto")
		}

		destination.SetOn(true)
		synctest.Wait()
		if destination.Client() != nil || links.tries != 1 {
			t.Fatalf("after a refusal: %v, %d tries", destination.Client(), links.tries)
		}
		time.Sleep(11 * time.Second)
		synctest.Wait()
		client := destination.Client()
		if client == nil || changes != 1 {
			t.Fatalf("it wasn't tried again: %d changes", changes)
		}
		first := links.links[0]
		if !client.SendPacket(connect.TransferPath{}, protocol.ProvideMode_Network, []byte{1}, time.Second) {
			t.Fatal("a packet was refused")
		}
		first.receive(first.source, protocol.ProvideMode_Public, nil, []byte{2})
		if sent, closed := first.counts(); sent != 1 || closed != 0 || received != 1 {
			t.Fatalf("%d sent, %d received, closed %d times", sent, received, closed)
		}

		// the generation that the link was minted under ends
		close(links.ended)
		synctest.Wait()
		if _, closed := first.counts(); closed != 1 || len(links.links) != 2 || destination.Client() == nil {
			t.Fatalf("closed %d times, %d links", closed, len(links.links))
		}

		second := links.links[1]
		held := destination.Client()
		destination.SetOn(false)
		// at once, not once something else ran
		if _, closed := second.counts(); closed != 1 || destination.Client() != nil {
			t.Fatalf("turned off, closed %d times", closed)
		}
		if held.SendPacket(connect.TransferPath{}, protocol.ProvideMode_Network, []byte{1}, time.Second) {
			t.Fatal("a packet left after the turn off")
		}
		second.receive(second.source, protocol.ProvideMode_Public, nil, []byte{2})
		time.Sleep(time.Minute)
		synctest.Wait()
		if received != 1 || len(links.links) != 2 {
			t.Fatalf("after the turn off %d received, %d links", received, len(links.links))
		}
	})
}
