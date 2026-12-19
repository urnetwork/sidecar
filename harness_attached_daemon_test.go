//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

// A model cannot answer by calling the daemon directly, even with a claimed
// confirmation. A lost caller's switch cannot finish in the background.
func TestAttachedDaemonAdmission(t *testing.T) {
	under := true
	tainted := 0
	backend := &DaemonAgentsBackends{
		UnderHarness:   func(ctx context.Context, call *DaemonCall) bool { return under },
		TaintAncestors: func(ctx context.Context, call *DaemonCall) error { tainted++; return ErrAgentsTaintFirst },
	}
	methods := DaemonRunsMethods(backend)
	if len(methods) != 6 {
		t.Fatal("missing method")
	}
	for _, method := range methods {
		invoke := func(call *DaemonCall, want error) {
			t.Helper()
			if _, err := method.Handler(t.Context(), call); !errors.Is(err, want) {
				t.Fatalf("%s %v want %v", method.Name, err, want)
			}
		}
		if !method.Network || method.Confirm != (method.Name == "runs.answer") {
			t.Fatal(method.Name)
		}
		call := &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl}, Confirmed: true, Params: json.RawMessage(`{"network":"n","network":"n"}`)}
		invoke(call, errAttachedInput)
		call.Params = json.RawMessage(`{"network":"n","person":true}`)
		invoke(call, errAttachedInput)
		call.Params = json.RawMessage(`{"network":"n"}`)
		read := method.Name == "runs.offers" || method.Name == "runs.list"
		if read {
			invoke(call, ErrAgentsTaintFirst)
		} else {
			invoke(call, ErrDaemonAgentsUnconfirmed)
		}
		under = false
		call.Confirmed = false
		if !read {
			invoke(call, ErrDaemonAgentsUnconfirmed)
		}
		call.Confirmed = true
		invoke(call, ErrAgentsUnavailable)
		done := make(chan struct{})
		close(done)
		call.Sidecar = &Sidecar{}
		call.SessionDone = done
		invoke(call, context.Canceled)
		call.Hello = nil
		invoke(call, ErrDaemonAgentsUnconfirmed)
		under = true
	}
	if tainted != 2 {
		t.Fatalf("untrusted reads %d", tainted)
	}
}

// No principal or service restriction may disappear between a daemon
// command, its approval and the matching outward effect.
func TestAttachedDaemonBinding(t *testing.T) {
	one, two := testConfigId("first run"), testConfigId("second run")
	initial := &AgentsAncestorRun{Bound: true, Runs: []Id{one, two}, Tainted: true, RunId: one}
	clean := func(Id) bool { return false }
	if !attachedDaemonBinding(initial, initial, clean) {
		t.Fatal("same live runs")
	}
	if attachedDaemonBinding(initial, initial, func(id Id) bool { return id == two }) {
		t.Fatal("limited ancestor ignored")
	}
	for _, current := range []*AgentsAncestorRun{nil, {}, {Bound: true, Runs: []Id{one}, RunId: one, Tainted: true},
		{Bound: true, Runs: initial.Runs, RunId: two, Tainted: true}, {Bound: true, Runs: initial.Runs}} {
		if attachedDaemonBinding(initial, current, clean) {
			t.Fatal(current)
		}
	}
}
