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

// A session ends as its process does, and the relay it came by goes while the end waits for another session's
// registration to be written. Its context is over by then, which withdraws that session alone: the device's other one
// stays offered, and the retry writes what the caller had no time for.
func TestAttachedSessionEndKeepsOtherSessions(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	writer, reader := testAttachedVault(t, env.laptop), testAttachedVault(t, env.phone)
	clock := newHarnessTestClock()
	networkId := testConfigId("network")
	host := &AttachedHarnessHost{sessions: map[string]*attachedHostSession{}, clock: clock,
		vault: func() (*attachedVault, error) { return writer, nil },
		register: func(context.Context, *attachedVault, *AttachedHarnessRelay, *AttachedHarnessHook) (AgentName, error) {
			return env.fix.Name, nil
		},
		eligible: func(ctx context.Context, v *attachedVault, r *AttachedHarnessRelay) error { return ctx.Err() },
	}
	offered := func() []string {
		t.Helper()
		offers, err := reader.offers(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		names := []string{}
		for _, offer := range offers {
			names = append(names, offer.session.Session)
		}
		slices.Sort(names)
		return names
	}
	observe := func(ctx context.Context, name string, pid int, end bool) error {
		process := ProcessIdentity{Pid: pid, StartMillis: 5}
		relay := &AttachedHarnessRelay{NetworkId: networkId, Binary: "claude", Agent: "base", Client: "claude-code", Version: "2.1.334", Process: process}
		if row := host.sessions[name]; row != nil {
			relay = row.relay
		}
		return host.Observe(ctx, relay, &AttachedHarnessHook{NetworkId: networkId, Binary: relay.Binary, Session: name, Version: relay.Version, Process: process,
			Project: "project", Model: "opus", Effort: "max", Permission: "ask", Paths: []string{"hook"}, Start: !end, End: end, Idle: true})
	}
	for i, name := range []string{"kept", "left"} {
		if err := observe(t.Context(), name, 13+i, false); err != nil {
			t.Fatal(err)
		}
	}
	if names := offered(); !slices.Equal(names, []string{"kept", "left"}) {
		t.Fatalf("offered %v", names)
	}
	over, cancel := context.WithCancel(t.Context())
	cancel()
	if err := observe(over, "left", 14, true); !errors.Is(err, context.Canceled) {
		t.Fatalf("an end whose caller left: %v", err)
	}
	if host.sessions["kept"] == nil || host.sessions["left"] != nil {
		t.Fatalf("the end of one session left the device %d", len(host.sessions))
	}
	clock.Advance(writer.agents.settings.WatchRetryWait)
	if names := offered(); !slices.Equal(names, []string{"kept"}) {
		t.Fatalf("after the retry offered %v", names)
	}
}
