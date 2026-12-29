//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The VPN can restrict an app's private outbound device connection,
// never originate it. The app signs its own link after independently
// compiling the same route. Only the ordinary SSH roster owns the dial.
package sidecar

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One read-only VPN witness. Current must verify the original private
// session and exact result. Watch reports policy changes and permanent
// loss of the tunnel or channel. No credential is held here.
type AppSshRoute struct {
	Agents  bool
	Sender  Id
	Address netip.AddrPort
	Link    *bridge.BridgeRuleLink
	Current func() bool
	Watch   func(changed func(), lost func()) func()
}

// One bounded set of private windows. Each window belongs to a single
// SSH connection so another caller cannot inherit a witness or session.
type appSshHost struct {
	page     *pageHarnessBinding
	app      bool
	ctx      context.Context
	core     *Sidecar
	links    PageOverlayLinks
	settings *PageOverlaySettings
	read     func(network, device Id, agents bool) (*AppSshRoute, error)
	count    atomic.Int64
}

// The host installs only an outbound dial for this enrollment. A binding
// ends on replacement, disconnect or removal of the forwarding device.
func (self *Sidecar) InstallAppSshRoster(ctx context.Context, links PageOverlayLinks, read func(network, device Id, agents bool) (*AppSshRoute, error), watch func(func()) func()) (func(), error) {
	if self == nil || ctx == nil || ctx.Err() != nil || links == nil || read == nil || watch == nil {
		return nil, ErrRemoteHarnessUnavailable
	}
	lifetime, cancel := context.WithCancel(ctx)
	host := &appSshHost{app: true, ctx: lifetime, core: self, links: links, settings: DefaultPageOverlaySettings(), read: read}
	remove, err := self.InstallSshRoster(host.dial, host.dialEnclave, watch)
	if err != nil {
		cancel()
		return nil, err
	}
	return func() { cancel(); remove() }, nil
}

// Wrap the app's own compile and delegation checks. Revalidate on
// every open, config change, sign, write and received result.
type appSshNetwork struct {
	pageOverlayNetwork
	target     Id
	route      *AppSshRoute
	authorized func() bool
}

// The current address must designate just one unshared direct link.
// Never infer a tagged or untagged role from a missing identity.
func (self *appSshNetwork) matches(compiled *BridgeCompiled) bool {
	route := self.route
	if route == nil || route.Link == nil || !route.Address.Addr().Is4() || !route.Address.Addr().IsGlobalUnicast() || route.Address.Port() != 22 ||
		compiled == nil || compiled.State == nil || self.target == (Id{}) || route.Sender == (Id{}) || self.target == route.Sender {
		return false
	}
	if route.Agents {
		address, link, err := dedicatedHarnessRoute(compiled, self.target)
		return err == nil && address == route.Address && pageOverlaySameLink(link, route.Link) && len(route.Link.GetTargetMemberId()) == 0
	}
	link, err := pageOverlayLink(compiled, self.target, route.Address.Addr())
	if err != nil || !pageOverlaySameLink(link, route.Link) || link.GetDrainUntil() != 0 || len(link.GetTargetNetworkId()) != 0 ||
		len(link.GetTargetMemberId()) != len(Id{}) || !bytes.Equal(link.GetTargetMemberId(), route.Link.GetTargetMemberId()) ||
		Id(link.GetTargetMemberId()) == (Id{}) || len(link.GetTargetClientId()) != len(Id{}) || Id(link.GetTargetClientId()) == (Id{}) ||
		len(link.GetTargetIdentityKeySha256()) != bridge.SigningKeyHashSize {
		return false
	}
	rules := &bridge.BridgeRules{}
	if proto.Unmarshal(compiled.State.GetRules(), rules) != nil {
		return false
	}
	octets := route.Address.Addr().As4()
	address := uint32(octets[0])<<24 | uint32(octets[1])<<16 | uint32(octets[2])<<8 | uint32(octets[3])
	matches := 0
	for _, entry := range rules.GetEntries() {
		if entry.GetPrefix().GetLength() == 32 && entry.GetPrefix().GetAddress() == address {
			if len(entry.GetLinks()) != 1 {
				return false
			}
			matches++
		}
	}
	return matches == 1
}

// The network a window opens and signs under. An error at any stage
// prevents even the first window client from being delegated.
func (self *appSshNetwork) Compile(ctx context.Context, device Id) (*BridgeCompiled, error) {
	identity := self.Identity()
	if identity == nil || self.route == nil || identity.SidecarId != self.route.Sender || device != (Id{}) && device != self.target || !self.authorized() || !self.route.Current() {
		return nil, ErrHarnessRpcRefused
	}
	compiled, err := self.pageOverlayNetwork.Compile(ctx, device)
	if err != nil || ctx.Err() != nil || !self.matches(compiled) || !self.authorized() || !self.route.Current() {
		return nil, ErrHarnessRpcRefused
	}
	return compiled, nil
}

// Reject an expired role, replaced identity or missing grant before
// opening a private window. SSH independently verifies both registered
// keys and holds the selected grant unchanged for the channel lifetime.
func (self *sshDeviceIdentity) appSshAuthorized(target Id, route *AppSshRoute) bool {
	if !self.active() || route.Sender != self.device || self.device == target || target == (Id{}) {
		return false
	}
	state, at := self.registry.current()
	if state == nil || state.NetworkId() != self.network || !bytes.Equal(bridgeCompileKeyHash(state.IdentityKey(target)), route.Link.GetTargetIdentityKeySha256()) {
		return false
	}
	acl, err := state.Acl()
	if err != nil {
		return false
	}
	source, destination := AclSidecarSubject(self.device), AclSidecarSubject(target)
	member, _ := acl.harnessAttachMember(destination, at)
	now := time.UnixMilli(at)
	return member != (Id{}) && bytes.Equal(member.Bytes(), route.Link.GetTargetMemberId()) &&
		(acl.AllowsDeviceHarnessAttach(source, destination, "agent", now) || acl.requestedManagement(source, destination, now, nil) != nil) &&
		sshKeyConfigState(self.registry.client) == state
}

// The ordinary device host cannot opt into a private route.
func (self *appSshNetwork) dedicatedTarget() Id {
	if self.route != nil && self.route.Agents {
		return self.target
	}
	return Id{}
}

// The desktop's private connector accepts only an already authorized
// request carried inside openSshEnclaveHarness.
func (self *Sidecar) NewEnclaveSshDial(ctx context.Context, links PageOverlayLinks, read func(network, device Id, agents bool) (*AppSshRoute, error)) SshDeviceDial {
	host := &appSshHost{ctx: ctx, core: self, links: links, settings: DefaultPageOverlaySettings(), read: read}
	return host.dialEnclave
}

// An ordinary app device does not consume a measured-host authorization.
func (self *appSshHost) dial(ctx context.Context, network, device Id) (net.Conn, error) {
	if ctx.Value(sshEnclaveWindowKey{}) != nil {
		return nil, ErrHarnessRpcRefused
	}
	return self.open(ctx, network, device, nil)
}

// Only a current grant, with verified incarnation and host key, can
// select the dedicated class. An incoming request cannot choose it.
func (self *appSshHost) dialEnclave(ctx context.Context, network, device Id) (net.Conn, error) {
	gate, _ := ctx.Value(sshEnclaveWindowKey{}).(*sshEnclaveWindow)
	if gate == nil || !bridgeSupportsDedicatedHarness(self.links) || gate.core != self.core || gate.network != network || gate.device != device || gate.allowed == nil || !gate.allowed() || self.page != nil && !self.page.current() {
		return nil, ErrHarnessRpcRefused
	}
	return self.open(ctx, network, device, gate)
}

// Keep a tunnel or authority change from racing a dial. The overlay
// closes on all failure paths and only a successful dial holds its slot.
func (self *appSshHost) open(ctx context.Context, network, device Id, gate *sshEnclaveWindow) (net.Conn, error) {
	if self.ctx == nil || self.links == nil || self.core == nil {
		return nil, ErrHarnessRpcRefused
	}
	if self.count.Add(1) > int64(self.settings.WindowMaxCount) || ctx.Err() != nil || self.ctx.Err() != nil {
		self.count.Add(-1)
		return nil, ErrHarnessRpcRefused
	}
	keep := false
	defer func() {
		if !keep {
			self.count.Add(-1)
		}
	}()
	identify := self.core.followedSshIdentity
	if gate != nil && gate.hostKey {
		identify = func(context.Context) (*sshDeviceIdentity, error) { return self.core.sshHostKeyIdentity() }
	}
	local, err := identify(ctx)
	if err != nil || local.network != network || local.device == device || device == (Id{}) {
		return nil, ErrHarnessRpcRefused
	}
	concrete := newPageOverlaySidecarNetwork(self.core, self.settings)
	concrete.app = self.app
	concrete.dedicated = gate != nil && bridgeSupportsDedicatedHarness(self.links)
	var base pageOverlayNetwork = concrete
	var route *AppSshRoute
	if self.page != nil && gate != nil {
		base = self.page.overlay.network
		compiled, compileErr := base.Compile(ctx, device)
		address, link, linkErr := dedicatedHarnessRoute(compiled, device)
		if compileErr != nil || linkErr != nil {
			return nil, ErrHarnessRpcRefused
		}
		route = &AppSshRoute{Agents: true, Sender: local.device, Address: address, Link: link, Current: self.page.current,
			Watch: func(changed, lost func()) func() {
				stop := context.AfterFunc(self.page.life, lost)
				return func() { stop() }
			}}
	} else if self.read != nil {
		route, err = self.read(network, device, gate != nil)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: the VPN component gives no route: %w", ErrHarnessRpcRefused, err)
	}
	if route == nil || route.Agents != (gate != nil) || route.Current == nil || route.Watch == nil || route.Sender != local.device {
		return nil, fmt.Errorf("%w: the VPN component's route is not this request's", ErrHarnessRpcRefused)
	}
	allowed := func() bool {
		if gate != nil {
			return local.active() && gate.allowed()
		}
		return local.appSshAuthorized(device, route)
	}
	if !allowed() {
		return nil, fmt.Errorf("%w: the config does not admit the device at the VPN component's route", ErrHarnessRpcRefused)
	}
	lifetime, cancel := context.WithCancel(self.ctx)
	proof := &appSshNetwork{pageOverlayNetwork: base, target: device, route: route, authorized: func() bool { return lifetime.Err() == nil && allowed() }}
	overlay, err := newPageOverlay(lifetime, self.core, proof, self.links, self.settings)
	if err != nil {
		cancel()
		return nil, err
	}
	remove := route.Watch(overlay.wakeWatch, cancel)
	stop := context.AfterFunc(ctx, cancel)
	conn, err := overlay.DialContext(ctx, "tcp4", device, route.Address)
	if !stop() || err != nil || conn == nil || !proof.authorized() || !route.Current() {
		cancel()
		if conn != nil {
			conn.Close()
		}
		remove()
		overlay.close()
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrHarnessRpcRefused, err)
		}
		return nil, fmt.Errorf("%w: the route changed during the dial", ErrHarnessRpcRefused)
	}
	keep = true
	bound := &appSshConn{Conn: conn, ctx: lifetime, proof: proof, close: func() {
		cancel()
		remove()
		overlay.close()
		self.count.Add(-1)
	}}
	context.AfterFunc(lifetime, func() { bound.Close() })
	return bound, nil
}

// Closing joins the private userspace stack exactly once, including
// after device loss or an interrupted read.
type appSshConn struct {
	net.Conn
	ctx   context.Context
	proof *appSshNetwork
	once  sync.Once
	close func()
}

// An answer on a stale route cannot be consumed by SSH.
func (self *appSshConn) Read(b []byte) (int, error) {
	n, err := self.Conn.Read(b)
	if n > 0 {
		if _, check := self.proof.Compile(self.ctx, Id{}); check != nil {
			clear(b[:n])
			self.Close()
			return 0, ErrHarnessRpcRefused
		}
	}
	return n, err
}

// Never send a new record after the route or caller has changed.
func (self *appSshConn) Write(b []byte) (int, error) {
	if _, err := self.proof.Compile(self.ctx, Id{}); err != nil {
		self.Close()
		return 0, ErrHarnessRpcRefused
	}
	return self.Conn.Write(b)
}

// Release the underlying connection, watchers and slot together.
func (self *appSshConn) Close() error {
	var err error
	self.once.Do(func() {
		err = self.Conn.Close()
		self.close()
	})
	return err
}
