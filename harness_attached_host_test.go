//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// The two clocks advance together. No real harness process, grant, session
// or release row is needed to exercise publication and withdrawal.
func TestAttachedOfferLifecycle(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	writer, reader := testAttachedVault(t, env.laptop), testAttachedVault(t, env.phone)
	clock := newHarnessTestClock()
	ctx := t.Context()
	networkId := testConfigId("network")
	process := ProcessIdentity{Pid: 13, StartMillis: 5}
	relay := &AttachedHarnessRelay{NetworkId: networkId, Binary: "claude", Agent: "base", Client: "claude-code", Version: "2.1.334", Process: process}
	hook := &AttachedHarnessHook{NetworkId: networkId, Binary: relay.Binary, Session: "thread", Version: relay.Version, Process: process,
		Project: "project", Model: "opus", Effort: "max", Permission: "ask", Paths: []string{"hook"}, Start: true, Idle: true}
	allowed := true
	count := 0
	host := &AttachedHarnessHost{sessions: map[string]*attachedHostSession{}, clock: clock,
		vault: func() (*attachedVault, error) { return writer, nil },
		register: func(ctx context.Context, v *attachedVault, r *AttachedHarnessRelay, h *AttachedHarnessHook) (AgentName, error) {
			count++
			return env.fix.Name, nil
		},
		eligible: func(ctx context.Context, v *attachedVault, r *AttachedHarnessRelay) error {
			if !allowed {
				return errAttachedStale
			}
			return nil
		},
	}
	read := func(n int) time.Time {
		t.Helper()
		offers, err := reader.offers(ctx)
		if err != nil || len(offers) != n {
			t.Fatalf("offers %d, want %d, err %v", len(offers), n, err)
		}
		if n == 0 {
			return time.Time{}
		}
		if offers[0].session.Agent != env.fix.Name || offers[0].session.Session != hook.Session {
			t.Fatal("unregistered target")
		}
		return offers[0].updated
	}
	for _, change := range []func(*AttachedHarnessHook){
		func(h *AttachedHarnessHook) { h.Process.StartMillis++ },
		func(h *AttachedHarnessHook) { h.NetworkId = testConfigId("elsewhere") },
		func(h *AttachedHarnessHook) { h.Paths = []string{"mod"} },
		func(h *AttachedHarnessHook) { h.Start = false },
		func(h *AttachedHarnessHook) { h.Version = "2.1.335" },
	} {
		other := *hook
		change(&other)
		if host.Observe(ctx, relay, &other) == nil {
			t.Fatal("wrong binding")
		}
	}
	if count != 0 {
		t.Fatal("an ineligible session registered a card")
	}
	if err := host.Observe(ctx, relay, hook); err != nil {
		t.Fatal(err)
	}
	first := read(1)
	advance := func(d time.Duration) { env.world.clock.Set(env.world.clock.Now().Add(d)); clock.Advance(d) }
	advance(30*time.Minute - time.Second)
	if !read(1).Equal(first) {
		t.Fatal("early refresh")
	}
	advance(time.Second)
	if !read(1).Equal(first.Add(30 * time.Minute)) {
		t.Fatal("refresh missed")
	}
	update := *hook
	update.Start = false
	update.Model = "sonnet"
	if err := host.Observe(ctx, relay, &update); err != nil || count != 1 {
		t.Fatal(err, count)
	}
	if models, err := reader.offers(ctx); err != nil || len(models) != 1 || models[0].session.Models[0].Id != "sonnet" {
		t.Fatal("old model", err)
	}
	if err := host.CloseRelay(ctx, relay); err != nil {
		t.Fatal(err)
	}
	read(0)
	advance(time.Hour)
	read(0)
	if err := host.Observe(ctx, relay, hook); err != nil {
		t.Fatal(err)
	}
	allowed = false
	advance(30 * time.Minute)
	read(0)
	if err := host.Observe(ctx, relay, hook); err == nil {
		t.Fatal("admission survived revocation")
	}
}

// One session's pipe can close while the device still writes the file its end
// changed. That end is no other session's: the ones still open stay offered,
// and the closed one leaves the file at once (BOT-6).
func TestAttachedOfferOutlivesClosingSession(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	writer, reader := testAttachedVault(t, env.laptop), testAttachedVault(t, env.phone)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	networkId := testConfigId("network")
	checked := make(chan struct{}, 1)
	host := &AttachedHarnessHost{sessions: map[string]*attachedHostSession{}, clock: newHarnessTestClock(),
		vault: func() (*attachedVault, error) { return writer, nil },
		register: func(context.Context, *attachedVault, *AttachedHarnessRelay, *AttachedHarnessHook) (AgentName, error) {
			return env.fix.Name, nil
		},
		eligible: func(ctx context.Context, _ *attachedVault, _ *AttachedHarnessRelay) error {
			if ctx.Err() == nil {
				select {
				case checked <- struct{}{}:
				default:
				}
			}
			return ctx.Err()
		},
	}
	open := func(session string, pid int) (*AttachedHarnessRelay, *AttachedHarnessHook) {
		process := ProcessIdentity{Pid: pid, StartMillis: 5}
		relay := &AttachedHarnessRelay{NetworkId: networkId, Binary: "claude", Agent: "base", Client: "claude-code", Version: "2.1.334", Process: process}
		hook := &AttachedHarnessHook{NetworkId: networkId, Binary: relay.Binary, Session: session, Version: relay.Version, Process: process,
			Project: "project", Model: "opus", Effort: "max", Permission: "ask", Paths: []string{"hook"}, Start: true, Idle: true}
		if err := host.Observe(ctx, relay, hook); err != nil {
			t.Fatal(err)
		}
		return relay, hook
	}
	read := func() []string {
		offers, err := reader.offers(ctx)
		if err != nil {
			t.Fatal(err)
		}
		names := []string{}
		for _, offer := range offers {
			names = append(names, offer.session.Session)
		}
		return names
	}
	open("stays", 13)
	relay, hook := open("closes", 14)
	if names := read(); !slices.Equal(names, []string{"closes", "stays"}) {
		t.Fatalf("the device offers %v", names)
	}
	<-checked
	end := *hook
	end.Start, end.End = false, true
	pipe, closePipe := context.WithCancel(ctx)
	closePipe()
	if err := host.Observe(pipe, relay, &end); !errors.Is(err, context.Canceled) {
		t.Fatalf("a write its pipe cut short answers %v", err)
	}
	select {
	case <-checked:
	case <-ctx.Done():
		t.Fatal("the device never wrote its open sessions again")
	}
	// the write goes on under the host's lock
	host.stateLock.Lock()
	count := len(host.sessions)
	host.stateLock.Unlock()
	if names := read(); count != 1 || !slices.Equal(names, []string{"stays"}) {
		t.Fatalf("after one of two sessions closed the device holds %d and offers %v", count, names)
	}
}
