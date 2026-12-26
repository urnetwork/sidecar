//go:build !ios_extension && !sidecar_http

// Where an enclave's default traffic goes under auto (DESIGN-COMPUTE §11.8): one of the Sidecar's auto links
// (fetch_egress_connect.go), a public exit of URnetwork's, opened while the mode holds and closed with it. ur tun hands
// it every packet that the overlay doesn't take, the containers' among them. It never leaves by the device's own stack:
// while no link stands there is no client, and the tun refuses the packet.

package sidecar

import (
	"context"
	"sync"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/protocol"
)

// What an EnclaveEgressDestination opens its links by.
type enclaveEgressDestinationArgs struct {
	links SidecarEgressLinks
	// Closes when a link opened now ends by itself, with the client generation that it was minted under.
	ends func() (<-chan struct{}, error)
	// How long until a link that didn't open is tried again.
	retry time.Duration
	clock Clock
	log   Logger
}

// The enclave's destination under auto, off until SetOn. Safe for concurrent use.
type EnclaveEgressDestination struct {
	args    enclaveEgressDestinationArgs
	cancel  context.CancelFunc
	done    chan struct{}
	changes *connect.CallbackList[func()]
	on      *connect.MonitorValue[bool]

	stateLock sync.Mutex
	client    connect.UserNatClient
	receive   connect.ReceivePacketFunction
}

// The destination over this Sidecar's own client generations, until ctx ends or Close.
func (self *Sidecar) NewEnclaveEgressDestination(ctx context.Context, settings *EnclaveEgressSettings) *EnclaveEgressDestination {
	if settings == nil {
		settings = DefaultEnclaveEgressSettings()
	}
	return newEnclaveEgressDestination(ctx, enclaveEgressDestinationArgs{
		links: &sidecarEgressConnectLinks{sidecar: self, log: self.log},
		ends: func() (<-chan struct{}, error) {
			generation, err := self.egressGeneration()
			if err != nil {
				return nil, err
			}
			return generation.ctx.Done(), nil
		},
		retry: settings.LinkRetryInterval, clock: self.clock, log: self.log,
	})
}

func newEnclaveEgressDestination(ctx context.Context, args enclaveEgressDestinationArgs) *EnclaveEgressDestination {
	args.clock, args.log = clockOrReal(args.clock), loggerOrDefault(args.log)
	ctx, cancel := context.WithCancel(ctx)
	self := &EnclaveEgressDestination{
		args: args, cancel: cancel, done: make(chan struct{}),
		changes: connect.NewCallbackList[func()](), on: connect.NewMonitorValue(false),
	}
	go self.run(ctx)
	return self
}

// Opens a link while on, and closes it before it answers a turn off, with every connection over it.
func (self *EnclaveEgressDestination) SetOn(on bool) {
	self.on.Set(on)
	if !on {
		self.swap(nil)
	}
}

// Where the replies go, ur tun's writer. Nil drops them.
func (self *EnclaveEgressDestination) SetReceive(receive connect.ReceivePacketFunction) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.receive = receive
}

// The client that carries default traffic now, nil for none.
func (self *EnclaveEgressDestination) Client() connect.UserNatClient {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.client
}

// Calls changed on each change of Client, never blocking. The answer removes it.
func (self *EnclaveEgressDestination) AddChangeCallback(changed func()) func() {
	id := self.changes.Add(changed)
	return func() { self.changes.Remove(id) }
}

func (self *EnclaveEgressDestination) Close() {
	self.cancel()
	<-self.done
}

// Puts client in force and ends the one before. A client that comes after a turn off is ended itself.
func (self *EnclaveEgressDestination) swap(client *enclaveEgressClient) {
	previous, changed := func() (connect.UserNatClient, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		previous := self.client
		var next connect.UserNatClient
		if client != nil {
			if on, _ := self.on.Get(); !on {
				return client, false
			}
			next = client
		}
		self.client = next
		return previous, previous != next
	}()
	if previous != nil {
		previous.Close()
	}
	if changed {
		for _, callback := range self.changes.Get() {
			connect.HandleError(callback)
		}
	}
}

func (self *EnclaveEgressDestination) run(ctx context.Context) {
	defer close(self.done)
	defer self.swap(nil)
	for ctx.Err() == nil {
		on, changed := self.on.Get()
		if !on {
			select {
			case <-ctx.Done():
			case <-changed:
			}
			continue
		}
		ended, err := self.args.ends()
		var link SidecarEgressLink
		if err == nil {
			link, err = self.args.links.OpenLink(ctx, nil, self.write)
		}
		if err != nil {
			self.args.log.Warningf("[enclave]no way out opened for auto: %v", err)
			select {
			case <-ctx.Done():
			case <-changed:
			case <-self.args.clock.After(self.args.retry):
			}
			continue
		}
		client := &enclaveEgressClient{link: link}
		self.swap(client)
		select {
		case <-ctx.Done():
		case <-changed:
		case <-ended:
		}
		// a mode set off and on again keeps nothing of the link before
		self.swap(nil)
		client.Close()
	}
}

// connect.ReceivePacketFunction for the link: borrows packet.
func (self *EnclaveEgressDestination) write(source connect.TransferPath, provideMode protocol.ProvideMode, ipPath *connect.IpPath, packet []byte) {
	self.stateLock.Lock()
	receive := self.receive
	if self.client == nil {
		// a reply past the turn off
		receive = nil
	}
	self.stateLock.Unlock()
	if receive != nil {
		receive(source, provideMode, ipPath, packet)
	}
}

// A link as ur tun sends into it: the link's own source and mode, whatever the tun names.
type enclaveEgressClient struct {
	link      SidecarEgressLink
	closeOnce sync.Once
}

func (self *enclaveEgressClient) SendPacket(_ connect.TransferPath, _ protocol.ProvideMode, packet []byte, timeout time.Duration) bool {
	return self.link.SendPacket(self.link.Source(), self.link.ProvideMode(), packet, timeout)
}

func (self *enclaveEgressClient) Close() { self.closeOnce.Do(self.link.Close) }

func (self *enclaveEgressClient) Shuffle() {}

func (self *enclaveEgressClient) SecurityPolicyStats(reset bool) connect.SecurityPolicyStats {
	return connect.SecurityPolicyStats{}
}

func (self *enclaveEgressClient) SetLocalSecurityBypass(localSecurityBypass bool) {}
