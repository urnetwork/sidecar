package main

import (
	"context"
	"net"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/harnesslink"
)

// The daemon cannot substitute its ordinary dialer for a missing
// enclave route or use an unrestricted caller to enter a private link.
func TestBridgeHarnessEnclaveDial(t *testing.T) {
	if (*urBridgeSink)(nil).SupportsDedicatedHarness() || (&urBridgeSink{}).SupportsDedicatedHarness() {
		t.Fatal("missing bridge accepted a private compile")
	}
	network, peer := sidecar.NewId(), sidecar.NewId()
	b := &urBridgeBackend{network: &urBridgeNetwork{networkId: network}}
	ctx := t.Context()
	reject := func(n, id sidecar.Id) {
		t.Helper()
		if conn, err := b.DialSshEnclave(ctx, n, id); err == nil || conn != nil {
			t.Fatal("unbound dial")
		}
	}
	reject(network, peer)
	called := false
	b.network.enclaveDial = func(context.Context, sidecar.Id, sidecar.Id) (net.Conn, error) {
		called = true
		return nil, sidecar.ErrRemoteHarnessUnavailable
	}
	reject(sidecar.NewId(), peer)
	reject(network, sidecar.Id{})
	if called {
		t.Fatal("private dial received an unbound target")
	}
	b.network.enclaveDial = (&sidecar.Sidecar{}).NewEnclaveSshDial(ctx, &harnesslink.Links{}, func(sidecar.Id, sidecar.Id, bool) (*sidecar.AppSshRoute, error) {
		called = true
		return nil, sidecar.ErrRemoteHarnessUnavailable
	})
	reject(network, peer)
	if called {
		t.Fatal("route requested without a verified admission")
	}
}
