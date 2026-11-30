// The daemon's exit parts (cmd_fetch_egress.go; DESIGN-COMPUTE §22.4, QD-1467): the daemon composes the exit
// component on a network's Sidecar beside its exit dialer, whose OpenExit refuses while no link to a policy's exit is
// built and whose ExitAddresses answers only what an exit answered on the link, nothing for a link naming no exit or an
// ask that ended; and the OS's interface addresses read as the component takes them.

package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// A link that carries nothing and names exitClientId once named.
type testUrExitLink struct {
	exitClientId sidecar.Id
	named        bool
}

func (self *testUrExitLink) Source() connect.TransferPath {
	return connect.SourceId(connect.Id(self.exitClientId))
}

func (self *testUrExitLink) ProvideMode() connectprotocol.ProvideMode {
	return connectprotocol.ProvideMode_Network
}

func (self *testUrExitLink) SendPacket(source connect.TransferPath, provideMode connectprotocol.ProvideMode, packet []byte, timeout time.Duration) bool {
	return false
}

func (self *testUrExitLink) Exit() (sidecar.Id, string, bool, <-chan struct{}) {
	return self.exitClientId, "", self.named, make(chan struct{})
}

func (self *testUrExitLink) Close() {
}

// The daemon composes both parts on a network's Sidecar: the exit component's name is taken, OpenExit refuses naming the
// link not built, and ExitAddresses answers nothing for no link, a link naming no exit, or an ask whose ctx ended.
func TestUrFetchExitsInstalled(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	engines := enginenet.NewEngines(t, net, nil)
	networkId := sidecar.NewId()
	engines.OpenNetwork(networkId)
	instance, err := net.StartInstance("exit", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	running, err := instance.AddSidecarIn(networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	installUrFetchExits(running, sidecar.NewNoopLogger())
	if remove, err := running.AddComponent(&testUrNamedComponent{name: "exit-addresses"}); err == nil {
		remove()
		t.Fatal("the daemon's composition added no exit component")
	}
	dialer := &urFetchExitDialer{running: running}
	if _, err := dialer.OpenExit(ctx, "tag:exit", nil); !errors.Is(err, errUrFetchExitLinkUnbuilt) {
		t.Errorf("OpenExit with no link built: %v", err)
	}
	if _, known := dialer.ExitAddresses(ctx, nil); known {
		t.Errorf("addresses for no link")
	}
	if _, known := dialer.ExitAddresses(ctx, &testUrExitLink{exitClientId: sidecar.NewId()}); known {
		t.Errorf("addresses for a link naming no exit")
	}
	ended, end := context.WithCancel(ctx)
	end()
	if _, known := dialer.ExitAddresses(ended, &testUrExitLink{exitClientId: sidecar.NewId(), named: true}); known {
		t.Errorf("addresses for an ask that ended")
	}
}

// The OS's interface addresses read without error, each valid, unzoned and unmapped, as the exit component takes them.
func TestUrExitInterfaceAddresses(t *testing.T) {
	addrs, err := urExitInterfaceAddresses()
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range addrs {
		if !addr.IsValid() || addr.Zone() != "" || addr != addr.Unmap() {
			t.Errorf("an interface address %v", addr)
		}
	}
}
