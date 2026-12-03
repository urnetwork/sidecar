//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's "map it" (LSTN-M14-01; DESIGN-COMPUTE §26.4's Enclaves, D-LSTN-9): listeners.map is a Confirm method,
// refused unconfirmed, from MCP and under a harness, refused where no root session is installed, and run over the one
// installed for an enclave the network names by its client name.

package sidecar_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

// listeners.map: a Confirm method on one network; the person's act alone; with no root session, as ur daemon has until
// SSH's client is installed, it refuses; with one, it runs the expose on the enclave its client name names.
func TestDaemonListenersMapRunsOverTheRootSession(t *testing.T) {
	world := newTestListenersSponsorWorld(t)
	component := testListenersSponsorComponent(t, world)
	viewer, err := component.Viewer()
	if err != nil {
		t.Fatal(err)
	}
	if err := viewer.Refresh(context.Background(), world.enclave.SidecarId); err != nil {
		t.Fatal(err)
	}
	harness := false
	methodsOver := func(session sidecar.ListenersRootSession) map[string]*sidecar.DaemonMethod {
		methods := map[string]*sidecar.DaemonMethod{}
		for _, method := range sidecar.NewDaemonListeners(&sidecar.DaemonListenersArgs{
			Component:       func(call *sidecar.DaemonCall) (*sidecar.ListenersComponent, error) { return component, nil },
			HarnessAncestor: func(ctx context.Context, call *sidecar.DaemonCall) bool { return harness },
			RootSession:     session,
		}).Methods() {
			methods[method.Name] = method
		}
		return methods
	}
	params := &sidecar.DaemonListenersMapParams{Device: "agents", Port: "8000"}
	unavailable := methodsOver(nil)[sidecar.DaemonMethodListenersMap]
	if unavailable == nil || !unavailable.Confirm || !unavailable.Network {
		t.Fatalf("listeners.map: %+v", unavailable)
	}
	if _, err := testListenersDaemonCall(t, unavailable, params, true, ""); !errors.Is(err, sidecar.ErrListenersMapUnavailable) {
		t.Fatalf("with no root session: %v", err)
	}
	session := &testListenersRootSession{calls: make(chan *testListenersRootCall, 4)}
	method := methodsOver(session)[sidecar.DaemonMethodListenersMap]
	if _, err := testListenersDaemonCall(t, method, params, false, ""); !errors.Is(err, sidecar.ErrListenersActRefused) {
		t.Errorf("unconfirmed: %v", err)
	}
	if _, err := testListenersDaemonCall(t, method, params, true, sidecar.DaemonModeMcp); !errors.Is(err, sidecar.ErrListenersActRefused) {
		t.Errorf("from MCP: %v", err)
	}
	harness = true
	if _, err := testListenersDaemonCall(t, method, params, true, ""); !errors.Is(err, sidecar.ErrListenersActRefused) {
		t.Errorf("under a harness: %v", err)
	}
	harness = false
	if _, err := testListenersDaemonCall(t, method, &sidecar.DaemonListenersMapParams{Device: "nobody", Port: "8000"}, true, ""); !errors.Is(err, sidecar.ErrListenersDeviceNotFound) {
		t.Errorf("a device the network does not name: %v", err)
	}
	if len(session.calls) != 0 {
		t.Fatal("a refused map ran a command")
	}
	type answered struct {
		reply any
		err   error
	}
	done := make(chan answered, 1)
	go func() {
		reply, err := testListenersDaemonCall(t, method, params, true, "")
		done <- answered{reply: reply, err: err}
	}()
	call := <-session.calls
	if call.enclaveId != world.enclave.SidecarId || !slices.Equal(call.argv, []string{"ur", "bridge", "expose", ":8000=10.88.0.2:8000"}) {
		t.Fatalf("the run: %v on %s", call.argv, call.enclaveId)
	}
	call.end <- &sidecar.ListenersRootRun{}
	result := <-done
	if reply, ok := result.reply.(*sidecar.DaemonListenersMapReply); result.err != nil || !ok || reply.ExitCode != 0 {
		t.Fatalf("the map: %+v", result)
	}
}
