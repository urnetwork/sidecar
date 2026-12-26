//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !windows

// Which daemon calls say that the person starts an act that lasts (owner decision 1472): the methods of the table, for a call
// that no agent's program made, asked at each call.

package sidecar

import (
	"context"
	"maps"
	"os"
	"slices"
	"testing"
)

// Every method of the table is one of the daemon's, and starts only what an unlock may approve for the person.
func TestEveryStartHasItsMethod(t *testing.T) {
	for name, presses := range daemonMethodPresses {
		if _, ok := daemonMethodRules[name]; !ok || len(presses) == 0 {
			t.Errorf("%s has no row among the daemon's methods, or presses nothing", name)
		}
	}
	kinds := map[SidecarActionKind]bool{}
	for _, start := range testStarts(t, NewId()) {
		kinds[SidecarActionKind(start.action.Action.GetKind())] = true
	}
	started := map[SidecarActionKind]bool{}
	for name, starts := range daemonMethodStarts {
		if _, ok := daemonMethodRules[name]; !ok {
			t.Errorf("%s has no row among the daemon's methods", name)
		}
		if len(starts) == 0 {
			t.Errorf("%s starts nothing", name)
		}
		for _, kind := range starts {
			if started[kind] = true; !kinds[kind] {
				t.Errorf("%s starts kind %d, which no unlock approves", name, kind)
			}
		}
	}
	for _, kind := range slices.Sorted(maps.Keys(kinds)) {
		if !started[kind] {
			t.Errorf("a person can't start kind %d with any call", kind)
		}
	}
}

// Over the daemon's own dispatch: a person's program starts the act, an agent's doesn't, nor a method outside the table, nor
// a caller that can't be told from an agent.
func TestADaemonCallStartsWhatItsPersonAsks(t *testing.T) {
	core, _, _ := newRecoveryBindWorld(t)
	started := startTestRecoveryDaemon(t, core.sidecar, nil)
	expose := &SidecarAction{Kind: SidecarActionExpose}
	for _, name := range []string{"bridge.expose", "bridge.close"} {
		if err := started.daemon.RegisterMethod(&DaemonMethod{Name: name, Network: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			return personStarts(ctx, expose), nil
		}}); err != nil {
			t.Fatal(err)
		}
	}
	client := dialTestDaemon(t, started, DaemonModeControl)
	for name, want := range map[string]bool{"bridge.expose": true, "bridge.close": false} {
		got := !want
		if err := client.Call(t.Context(), name, &DaemonRecoveryScope{}, true, &got); err != nil || got != want {
			t.Errorf("%s: %t, %v", name, got, err)
		}
	}
	call := func(hello *DaemonHello) *DaemonCall {
		return &DaemonCall{daemon: started.daemon, NetworkId: *core.sidecar.NetworkId(), Sidecar: core.sidecar, Confirmed: true, Hello: hello}
	}
	starts := func(ctx context.Context, call *DaemonCall) bool {
		return personStarts(started.daemon.personStartContext(ctx, "bridge.expose", call), expose)
	}
	pid := int64(os.Getpid())
	if !starts(t.Context(), call(&DaemonHello{Mode: DaemonModeControl, PeerPid: pid})) {
		t.Error("a person's call starts nothing")
	}
	linked, agents := call(&DaemonHello{Mode: DaemonModeControl, PeerPid: pid}), call(&DaemonHello{Mode: DaemonModeControl, PeerPid: pid})
	linked.linked, agents.Agent = true, &SidecarAgent{}
	for name, refused := range map[string]*DaemonCall{
		"no hello": call(nil), "no process": call(&DaemonHello{Mode: DaemonModeControl}), "a hook": call(&DaemonHello{Mode: DaemonModeHook, PeerPid: pid}),
		"an MCP session":     call(&DaemonHello{Mode: DaemonModeMcp, PeerPid: pid}),
		"an agent's session": call(&DaemonHello{Mode: DaemonModeControl, PeerPid: pid, Agent: "lead"}), "an agent": agents,
		"a container": call(&DaemonHello{Mode: DaemonModeControl, PeerPid: pid, fromContainer: true}), "another device": linked,
	} {
		if starts(t.Context(), refused) {
			t.Errorf("%s starts an act as the person", name)
		}
	}
	if starts(withSidecarProgramCaller(t.Context()), call(&DaemonHello{Mode: DaemonModeControl, PeerPid: pid})) {
		t.Error("a program that acts as itself starts an act as the person")
	}
	// what the person's press waited on goes with the call; a call that doesn't say leaves it open
	if err := started.daemon.RegisterMethod(&DaemonMethod{Name: "bridge.forward", Network: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		return map[string]any{"said": personWaits(ctx) != nil, "waits": personWaits(ctx)}, nil
	}}); err != nil {
		t.Fatal(err)
	}
	waited := NewId()
	for name, test := range map[string]struct {
		ctx   context.Context
		said  bool
		waits []Id
	}{
		"says nothing":     {ctx: t.Context()},
		"presses":          {ctx: WithPersonWaits(t.Context()), said: true},
		"waited on a yes":  {ctx: WithPersonWaits(t.Context(), waited), said: true, waits: []Id{waited}},
		"carried to a run": {ctx: carryPersonStart(WithPersonWaits(t.Context(), waited), context.Background()), said: true, waits: []Id{waited}},
	} {
		var got struct {
			Said  bool `json:"said"`
			Waits []Id `json:"waits"`
		}
		if err := client.Call(test.ctx, "bridge.forward", &DaemonRecoveryScope{}, true, &got); err != nil || got.Said != test.said || !slices.Equal(got.Waits, test.waits) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	runTestAgentHere(t, core.sidecar)
	if starts(t.Context(), call(&DaemonHello{Mode: DaemonModeControl, PeerPid: pid})) {
		t.Error("an agent's program starts an act as the person")
	}
}
