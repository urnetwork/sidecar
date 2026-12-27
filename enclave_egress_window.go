//go:build !ios_extension && !sidecar_http

// An enclave's default egress under auto (DESIGN-COMPUTE §11.8's Default egress row; D-ENC-3; ENC-1, IMP-10, IMP-11,
// PAR-15): the connect client's destination its daemon's tun sends default traffic to, the agents' container's and the
// daemon's own unmarked alike. It is one auto link of the Sidecar's (fetch_egress_connect.go): a window of one window
// client to a public exit, minted with the egress mark under the Sidecar's running client generation, its sessions
// post-quantum, its local NAT dialing nothing, so no packet it takes ever leaves from the provider's own network (IC-7,
// IC-8).
//
//	open      a link opens at once and again AutoOpenInterval after one failed to open or ended with its client
//	          generation, until Close
//	send      a packet goes out only while a link stands and names its exit; until then, and once closed, it is
//	          refused, so the tun drops it as a lost packet and never waits on a window that is still opening
//	receive   what the exit sends back goes to the caller's receive, the tun's writer, on the link's own goroutine
//
// The addresses it reaches are the exit's policy's to judge (connect/ip_security_cfaa.go), as any device's default
// traffic is: the address checks of web fetch's sessions are web fetch's. Only a Sidecar whose host installed an
// enclave's egress opens one (InstallWebFetchEnclaveEgress), so no member's own device sends its default traffic so.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"
)

// An enclave's destination under auto (the file header), until Close.
type EnclaveEgressWindow struct {
	settings *EnclaveEgressSettings
	clock    Clock
	log      Logger
	links    SidecarEgressLinks
	receive  connect.ReceivePacketFunction

	cancel context.CancelFunc
	done   chan struct{}
	// the link that stands, nil between two; a send reads it with no lock
	link atomic.Pointer[enclaveEgressWindowLink]
	// refused sends, and the sends a link took
	refusedCount atomic.Uint64
	sentCount    atomic.Uint64
	closeOnce    sync.Once
}

// The link that stands, boxed for its atomic swap.
type enclaveEgressWindowLink struct {
	link SidecarEgressLink
}

var _ connect.UserNatClient = (*EnclaveEgressWindow)(nil)

// Opens this enclave's destination under auto, its replies to receive. It ends with Close and with the Sidecar.
// Refused as ErrEnclaveEgressNotApplied on a Sidecar whose host installed no enclave's egress.
func (self *Sidecar) OpenEnclaveEgressWindow(receive connect.ReceivePacketFunction) (*EnclaveEgressWindow, error) {
	if receive == nil || !self.webFetchEnclave() {
		return nil, ErrEnclaveEgressNotApplied
	}
	var settings *EnclaveEgressSettings
	if self.settings.Enclave != nil {
		settings = self.settings.Enclave.Egress
	}
	return newEnclaveEgressWindow(self.ctx, settings, &sidecarEgressConnectLinks{sidecar: self, log: self.log}, receive, self.clock, self.log), nil
}

// The destination over links, opening its first at once.
func newEnclaveEgressWindow(ctx context.Context, settings *EnclaveEgressSettings, links SidecarEgressLinks, receive connect.ReceivePacketFunction, clock Clock, log Logger) *EnclaveEgressWindow {
	if settings == nil {
		settings = DefaultEnclaveEgressSettings()
	}
	if clock == nil {
		clock = RealClock{}
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	self := &EnclaveEgressWindow{
		settings: settings,
		clock:    clock,
		log:      loggerOrDefault(log),
		links:    links,
		receive:  receive,
		cancel:   cancel,
		done:     make(chan struct{}),
	}
	go self.run(cancelCtx)
	return self
}

// Keeps one link open until ctx ends.
func (self *EnclaveEgressWindow) run(ctx context.Context) {
	defer close(self.done)
	for ctx.Err() == nil {
		link, err := self.links.OpenLink(ctx, &SidecarEgressLinkArgs{}, self.receive)
		if err != nil {
			if self.log.V(1).Enabled() {
				self.log.Infof("[enclave]no link to a public exit opened: %v", err)
			}
		} else {
			self.hold(ctx, link)
		}
		select {
		case <-ctx.Done():
		case <-self.clock.After(self.settings.AutoOpenInterval):
		}
	}
}

// Sends over link until it or ctx ends, then closes it, no send reaching it once its close begins.
func (self *EnclaveEgressWindow) hold(ctx context.Context, link SidecarEgressLink) {
	defer link.Close()
	self.link.Store(&enclaveEgressWindowLink{link: link})
	defer self.link.Store(nil)
	// a link that cannot say when it ends holds until ctx does
	var ended <-chan struct{}
	if ending, ok := link.(interface{ Done() <-chan struct{} }); ok {
		ended = ending.Done()
	}
	select {
	case <-ctx.Done():
	case <-ended:
	}
}

// Whether a link stands and names its exit, so a packet sent now goes out.
func (self *EnclaveEgressWindow) Ready() bool {
	held := self.link.Load()
	if held == nil {
		return false
	}
	_, _, known, _ := held.link.Exit()
	return known
}

// See connect.UserNatClient: the packet out by the link that stands, from the link's own source in the link's own mode,
// never the caller's; false, the packet the caller's still, while none stands or none names its exit yet.
func (self *EnclaveEgressWindow) SendPacket(_ connect.TransferPath, _ connectprotocol.ProvideMode, packet []byte, timeout time.Duration) bool {
	if held := self.link.Load(); held != nil && self.Ready() && held.link.SendPacket(held.link.Source(), held.link.ProvideMode(), packet, timeout) {
		self.sentCount.Add(1)
		return true
	}
	self.refusedCount.Add(1)
	return false
}

// How many packets a link took and how many were refused.
func (self *EnclaveEgressWindow) Counts() (sentCount uint64, refusedCount uint64) {
	return self.sentCount.Load(), self.refusedCount.Load()
}

// Ends the destination and joins its link: no send goes out and nothing is received once it returns. Safe to repeat.
func (self *EnclaveEgressWindow) Close() {
	self.closeOnce.Do(func() {
		self.link.Store(nil)
		self.cancel()
	})
	<-self.done
}

// See connect.UserNatClient: the link keeps its one exit, so there is nothing to shuffle.
func (self *EnclaveEgressWindow) Shuffle() {
}

// See connect.UserNatClient: the exit's policy judges, so there are none here.
func (self *EnclaveEgressWindow) SecurityPolicyStats(reset bool) connect.SecurityPolicyStats {
	return connect.SecurityPolicyStats{}
}

// See connect.UserNatClient: refused, since nothing of an enclave's default traffic stays local (IC-8).
func (self *EnclaveEgressWindow) SetLocalSecurityBypass(localSecurityBypass bool) {
}
