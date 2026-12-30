//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// A device binding can recover a principal only on the connection it
// received. No socket address or parallel registration identifies it.

package sidecar

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Deny a raw pipe, an expired or foreign principal and another binding's
// connection even where the two services share an enrollment.
func TestSshDeviceFlowBoundToConnection(t *testing.T) {
	ctx := t.Context()
	network, client := NewId(), NewId()
	binding := &sshDeviceBridge{ctx: ctx, network: network}
	other := &sshDeviceBridge{ctx: ctx, network: network}
	raw, remote := net.Pipe()
	defer raw.Close()
	defer remote.Close()
	conn := &sshDeviceConn{Conn: raw, binding: binding, who: connect.BridgePrincipal{
		Network: connect.Id(network), Subject: connect.Id(client), NotAfter: time.Now().Add(time.Minute),
	}}
	if id, subject, err := binding.flow(ctx, conn); err != nil || id != network || subject.Kind != AclSubjectSidecar || subject.Id != client || subject.Deny != 0 {
		t.Fatalf("identity %+v, %v", subject, err)
	}
	if _, _, err := binding.flow(ctx, raw); err == nil {
		t.Fatal("raw connection supplied an identity")
	}
	if _, _, err := other.flow(ctx, conn); err == nil {
		t.Fatal("changed the connection's service")
	}
	for _, change := range []func(*connect.BridgePrincipal){
		func(p *connect.BridgePrincipal) { p.Network = connect.NewId() },
		func(p *connect.BridgePrincipal) { p.ShareId = connect.NewId() },
		func(p *connect.BridgePrincipal) { p.Subject = connect.Id{} },
		func(p *connect.BridgePrincipal) { p.NotAfter = time.Now() },
	} {
		candidate := *conn
		change(&candidate.who)
		if _, _, err := binding.flow(ctx, &candidate); err == nil {
			t.Fatal("invalid principal accepted")
		}
	}
}

// Put a bounded buffer between the peers, as on the real TCP bridge.
// Both SSH handshakes write their identification before reading it.
func testDeviceBridgePeer(t *testing.T, upstream net.Conn) net.Conn {
	t.Helper()
	caller, transport := NewHarnessAttachPipe(nil, nil)
	pump := func(dst, src io.ReadWriteCloser) {
		defer dst.Close()
		defer src.Close()
		_, _ = io.Copy(dst, src)
	}
	go pump(transport, upstream)
	go pump(upstream, transport)
	t.Cleanup(func() { caller.Close() })
	return &testSshDeviceConn{HarnessAttachLink: caller}
}

// The same key and signed origin are accepted only when the verified
// delegation on this very connection names that key's sidecar.
func TestSshDeviceBridgeAuthenticatesPeer(t *testing.T) {
	for _, same := range []bool{true, false} {
		world := newTestSshDevices(t)
		ctx, cancel := context.WithTimeout(t.Context(), world.local.settings.ExecTimeout)
		binding := &sshDeviceBridge{ctx: ctx, network: world.net.networkId, endpoint: world.server}
		world.server.flow = binding.flow
		principal := connect.BridgePrincipal{
			Subject: connect.Id(world.local.device), Network: connect.Id(world.net.networkId),
			NotAfter: time.Now().Add(time.Minute),
		}
		if !same {
			principal.Subject = connect.NewId()
		}
		upstream, err := binding.accept(ctx, principal)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		conn := testDeviceBridgePeer(t, upstream)
		_, err = world.local.openDeviceChannel(ctx, conn, world.desktop.sidecarId, Id{}, world.sign, HarnessPersonOrigin(), true)
		cancel()
		if same != (err == nil) {
			t.Fatalf("matching principal %t: %v", same, err)
		}
	}
}

// Another device's entry reaches this one as it opens its own key: on its way to another device, as it dials for an app, as its person asks another member for the agents on theirs, and as a session comes in. The key
// stands under that entry too, so each waits for it. None of them may tell the person that the key was refused.
func TestSshOwnKeyFollowsConfig(t *testing.T) {
	device, net, client, transport := newTestSshRegistration(t)
	keys := testSshComponent(t, device)
	laptop := net.admitRemoteHarnessDevice("laptop")
	if err := transport.publish(); err != nil {
		t.Fatal(err)
	}
	if err := keys.Register(t.Context(), SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	client.position = NewMonitorValue(net.n)
	client.stopped = NewMonitorValue[*ConfigForkError](nil)
	own := device.Identity().SidecarId
	for name, use := range map[string]func(ctx context.Context) error{
		"an attach": func(ctx context.Context) error {
			local, err := device.followedSshIdentity(ctx)
			if err == nil && local.device != own {
				t.Errorf("the key is %s's", local.device)
			}
			return err
		},
		"an app's dial": func(ctx context.Context) error {
			host := &appSshHost{ctx: ctx, core: device, links: struct{ PageOverlayLinks }{}, settings: DefaultPageOverlaySettings()}
			_, err := host.open(ctx, net.networkId, own, nil)
			return err
		},
		"a look at a request": func(ctx context.Context) error {
			_, err := device.AskHarnessManagement(ctx, laptop.sidecarId, time.Time{})
			return err
		},
		"a request": func(ctx context.Context) error {
			return device.RequestHarnessManagement(ctx, laptop.sidecarId, time.Now().Add(time.Hour))
		},
		"a granted request": func(ctx context.Context) error {
			_, _, err := device.requestedDeviceManagement(ctx, nil, "device:"+laptop.sidecarId.String())
			return err
		},
		"a session that comes in": func(ctx context.Context) error {
			binding := &sshDeviceBridge{ctx: ctx, network: net.networkId, owner: device}
			_, err := binding.accept(ctx, connect.BridgePrincipal{
				Subject: connect.Id(laptop.sidecarId), Network: connect.Id(net.networkId), NotAfter: time.Now().Add(time.Minute),
			})
			return err
		},
	} {
		used := make(chan error, 1)
		func() {
			// a check of the member's scope holds the enrollment for a moment, which this device's key waits for
			device.enrollLock.Lock()
			defer device.enrollLock.Unlock()
			go func() { used <- use(t.Context()) }()
			awaitTestParked(t, name+" while the enrollment is held", "select", "sidecar.recordLockContext", used)
			client.noteHint(net.n + 1)
		}()
		awaitTestParked(t, name+" while an entry is on its way", "select", "sidecar.(*ConfigClient).waitApplied", used)
		net.registerRemoteHarnessKey(laptop, name, bridge.KeyPurpose_KEY_PURPOSE_SSH)
		if err := transport.publish(); err != nil {
			t.Fatal(err)
		}
		client.position.Set(net.n)
		if err := <-used; errors.Is(err, ErrSshDeviceKeyRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A device that never made an SSH key reads an enclave's host key all the same, since nothing signs in on that connection,
// and makes none for it. The person's first cloud computer comes before any key. A connection that signs in takes the key.
func TestEnclaveHostKeyNeedsNoSshKey(t *testing.T) {
	device, net, client, _ := newTestSshRegistration(t)
	client.position = NewMonitorValue(net.n)
	client.stopped = NewMonitorValue[*ConfigForkError](nil)
	device.compute.Store(newSidecarComputeComponents(device, slices.DeleteFunc(slices.Clone(sidecarComputeRegistrations), func(registration *sidecarComputeRegistration) bool {
		return registration.name != sshKeysComponentName && registration.name != remoteHarnessComponentName
	})))
	keys, err := device.SshDeviceKeys()
	if err != nil {
		t.Fatal(err)
	}
	source := &enclaveBrokerSource{device: device}
	if route, err := source.hostKeyRoute(); route != nil || !errors.Is(err, ErrRemoteHarnessUnavailable) {
		t.Fatalf("a device with no way to a room: %+v, %v", route, err)
	}

	dialed := errors.New("dialed")
	host := &appSshHost{ctx: t.Context(), core: device, links: struct{ PageOverlayLinks }{}, settings: DefaultPageOverlaySettings(),
		read: func(Id, Id, bool) (*AppSshRoute, error) { return nil, dialed }}
	remove, err := device.InstallSshRoster(host.dial, host.dialEnclave, func(func()) func() { return func() {} })
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	route, err := source.hostKeyRoute()
	if err != nil || route.local.network != net.networkId || route.local.device != device.Identity().SidecarId || !route.local.active() {
		t.Fatalf("a device with no SSH key: %+v, %v", route, err)
	}
	room := NewId()
	for _, hostKey := range []bool{true, false} {
		window := &sshEnclaveWindow{core: device, network: net.networkId, device: room, hostKey: hostKey, allowed: func() bool { return true }}
		if _, err := host.open(t.Context(), net.networkId, room, window); !errors.Is(err, ErrHarnessRpcRefused) || errors.Is(err, dialed) != hostKey {
			t.Errorf("a connection for the host key alone, %t: %v", hostKey, err)
		}
	}
	if _, err := keys.readSigner(false); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Errorf("the read made this device an SSH key: %v", err)
	}
}
