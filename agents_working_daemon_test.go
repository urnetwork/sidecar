//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// One watch serves every ask, from memory, and ends once nobody has asked for a while. The next ask starts another.
func TestDaemonAgentsWorkingKeepsOneWatch(t *testing.T) {
	clock := newHarnessTestClock()
	starts, stops := 0, 0
	var say func(now AgentsWorking)
	hub := newDaemonAgentsWorkingHub()
	hub.clock = func(*Sidecar) Clock { return clock }
	hub.watch = func(_ *Sidecar, changed func(now AgentsWorking)) func() {
		starts, say = starts+1, changed
		return func() { stops += 1 }
	}
	network := &Sidecar{}
	ask := func() bool {
		t.Helper()
		reply, err := hub.method().Handler(t.Context(), &DaemonCall{Sidecar: network, Params: json.RawMessage(`{"network":"n"}`)})
		if err != nil {
			t.Fatal(err)
		}
		return reply.(*DaemonAgentsWorkingReply).Working
	}
	if ask() || starts != 1 {
		t.Fatalf("the first ask: %d watches", starts)
	}
	say(AgentsWorking{Working: true})
	for range 30 {
		clock.Advance(time.Second)
		if !ask() {
			t.Fatal("the answer is lost")
		}
	}
	say(AgentsWorking{NeedsYou: true})
	reply, err := hub.method().Handler(t.Context(), &DaemonCall{Sidecar: network, Params: json.RawMessage(`{"network":"n"}`)})
	if err != nil {
		t.Fatal(err)
	}
	if answer := *reply.(*DaemonAgentsWorkingReply); answer != (DaemonAgentsWorkingReply{NeedsYou: true}) {
		t.Fatalf("one that waits for the person: %+v", answer)
	}
	say(AgentsWorking{})
	clock.Advance(agentsWorkingKeepInterval - time.Nanosecond)
	if ask() || starts != 1 || stops != 0 {
		t.Fatalf("%d watches started and %d ended", starts, stops)
	}
	clock.Advance(agentsWorkingKeepInterval)
	if stops != 1 || clock.TimerCount() != 0 {
		t.Fatalf("%d watches ended, %d timers left", stops, clock.TimerCount())
	}
	if ask() || starts != 2 {
		t.Fatal("an ask after the end started no watch")
	}
}

func TestDaemonAgentsWorkingRefusesOtherParams(t *testing.T) {
	method := newDaemonAgentsWorkingHub().method()
	if !method.Network || method.Confirm {
		t.Fatal("the method's rules")
	}
	for _, params := range []string{`{"network":"n","agent":"fix"}`, `{"network":"n"}`} {
		if _, err := method.Handler(t.Context(), &DaemonCall{Params: json.RawMessage(params)}); !errors.Is(err, ErrDaemonAgentsParams) {
			t.Fatalf("%s: %v", params, err)
		}
	}
}
