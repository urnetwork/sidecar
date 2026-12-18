//go:build !ios_extension && !sidecar_http && !js

// A link authenticated for listing does not, by itself, disclose host data.
package sidecar

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"
)

// DUE-17. Verify both ends of a signed carried-origin link and revoke
// access between the read and disclosure of the next sample.
func TestHarnessHostsManageRechecksCurrentGrant(t *testing.T) {
	clock := newHarnessTestClock()
	h := &Harness{settings: DefaultHarnessSettings(), clock: clock}
	sample := testHarnessHostSample(clock, Id{2})
	var drop, revoked atomic.Bool
	source := HarnessHostSource{Local: true, SidecarId: sample.SidecarId,
		Allowed: func(context.Context) bool { return true },
		Sample: func(context.Context) (*HarnessHostSample, error) {
			if drop.Load() {
				revoked.Store(true)
			}
			return &sample, nil
		}}
	pool, err := NewHarnessHostPool(h.settings.Hosts, clock, source)
	if err != nil {
		t.Fatal(err)
	}
	h.hosts = pool
	header := testHarnessManageVerifiedHeader(t, HarnessAttachModeCarried, HarnessPersonOrigin())
	caller, receiver := NewHarnessAttachPipe(header, h.Settings())
	server, err := NewHarnessRpcServer(h, func(context.Context, HarnessAttachLink, Id, *Harness) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	server.AllowHosts(func(ctx context.Context, link HarnessAttachLink, peer Id, target *Harness) error {
		if peer != header.SidecarId || link != receiver || target != h || revoked.Load() {
			return ErrHarnessRpcRefused
		}
		return nil
	})
	done := make(chan error, 1)
	go func() { done <- server.ServeManage(t.Context(), receiver) }()
	defer func() { caller.Close(); <-done }()
	codec := NewHarnessRpcCodec(caller, HarnessRpcCaller, h.Settings())
	testHarnessManageHello(t, codec)
	response := testHarnessManageResponse(t, codec, NewHarnessRpcCommand("authorized", HarnessRpcHosts))
	var got HarnessHostSample
	if !response.Success || json.Unmarshal(response.Data, &got) != nil || !got.valid() || got.SidecarId != source.SidecarId {
		t.Fatalf("authorized response %+v", response)
	}
	drop.Store(true)
	response = testHarnessManageResponse(t, codec, NewHarnessRpcCommand("revoked", HarnessRpcHosts))
	if !revoked.Load() || response.Success || len(response.Data) != 0 || response.Error != harnessRpcManageRefusal {
		t.Fatalf("sample escaped revoked grant %+v", response)
	}
}

// Verify refusal with a genuine list-only grant. The session remains usable.
func TestHarnessHostsManageListAloneWithholdsSamples(t *testing.T) {
	h := &Harness{settings: DefaultHarnessSettings(), clock: newHarnessTestClock(), agents: map[Id]*harnessAgent{}}
	header := testHarnessManageVerifiedHeader(t, HarnessAttachModeCarried, HarnessPersonOrigin())
	caller, _, _ := testHarnessManageLink(t, t.Context(), h, header, func() error { return nil })
	testHarnessManageHello(t, caller)
	response := testHarnessManageResponse(t, caller, NewHarnessRpcCommand("no-grant", HarnessRpcHosts))
	if response.Success || len(response.Data) != 0 || response.Error != harnessRpcManageRefusal {
		t.Fatal(response)
	}
	if len(testHarnessManageList(t, caller, "still-listing")) != 0 {
		t.Fatal("unexpected agents")
	}
}
