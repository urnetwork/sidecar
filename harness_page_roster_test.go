//go:build !ios_extension && !sidecar_http && !js

// The page reads a signed local roster. Its events carry no names.
package sidecar

import (
	"context"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Read through the public Worker operation with an in-process signed
// member and a fake listener. No personal management calls are needed.
func TestPageRemoteHarnessesList(t *testing.T) {
	core, net := testRemoteHarnessController(t)
	device := net.admitRemoteHarnessDevice("desktop")
	net.registerRemoteHarnessKey(device, "desktop", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	var notify func()
	stops := 0
	detach, err := core.InstallRemoteHarnessHost(RemoteHarnessHost{
		Watch: func(callback func()) func() {
			notify = callback
			return func() { stops++ }
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer detach()
	world := newHarnessTestWorld(t, newHarnessScriptedRouter(t), nil, nil)
	port := newHarnessTestPagePort()
	reads := 0
	host, err := NewHarnessPageHost(&HarnessPageHostArgs{
		Harness: world.harness, Port: port,
		RemoteList: func(ctx context.Context) (*RemoteHarnessList, error) {
			reads++
			return core.RemoteHarnessList(ctx)
		},
		WatchRemote: core.WatchRemoteHarnesses,
	})
	if err != nil || notify == nil {
		t.Fatal("listener not installed", err)
	}
	defer host.Close()
	for _, request := range []string{
		`{"op":"harness_remote_list","id":"bad","text":"hi"}`,
		`{"op":"harness_remote_list","id":"bad","agent":"builder"}`,
		`{"op":"harness_remote_list","id":"bad","member":"another"}`,
		`{"op":"harness_remote_list","id":"bad","origin":"person"}`,
	} {
		if reply := harnessTestPageCall(t, host, request, nil); reply.Ok || reads != 0 {
			t.Fatal("accepted caller-supplied authority", reply)
		}
	}
	request := `{"op":"harness_remote_list","id":"roster"}`
	result := &RemoteHarnessList{}
	reply := harnessTestPageCall(t, host, request, result)
	if !reply.Ok || reply.Id != "roster" || reads != 1 || len(result.Harnesses) != 1 ||
		result.Harnesses[0].Id != "device:"+device.sidecarId.String() || result.Harnesses[0].Reach != RemoteHarnessReachUnknown {
		t.Fatal("verified remote roster", reply, reads, result)
	}
	notify()
	select {
	case event := <-port.messages:
		if !strings.Contains(string(event), "remote_harnesses_changed") || strings.Contains(string(event), device.sidecarId.String()) {
			t.Fatal("expected a nameless change notification", string(event))
		}
	default:
		t.Fatal("no invalidation")
	}
	host.Close()
	notify()
	if stops != 1 || len(port.messages) != 0 || harnessTestPageCall(t, host, request, nil).Ok || reads != 1 {
		t.Fatal("the closed page retained its roster")
	}
}

// A page with no installed reader must not invent a ready host.
func TestPageRemoteHarnessesUnavailable(t *testing.T) {
	world := newHarnessTestWorld(t, newHarnessScriptedRouter(t), nil, nil)
	host, _ := newHarnessTestPageHost(t, world)
	if reply := harnessTestPageCall(t, host, `{"op":"harness_remote_list","id":"empty"}`, nil); reply.Ok || reply.Code != harnessPageCodeUnavailable {
		t.Fatal("missing source", reply)
	}
}
