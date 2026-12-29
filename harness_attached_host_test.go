//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"encoding/json"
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
// registration to be written, so its context is over by then. That withdraws that session, at once, and the device's
// other one stays offered. So it does where a write runs out of time, which the retry then makes good.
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
	check := func(stage string, want ...string) {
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
		if !slices.Equal(names, want) {
			t.Fatalf("%s: offered %v, want %v", stage, names, want)
		}
	}
	relays := map[string]*AttachedHarnessRelay{}
	observe := func(ctx context.Context, name string, end bool) error {
		if relays[name] == nil {
			relays[name] = &AttachedHarnessRelay{NetworkId: networkId, Binary: "claude", Agent: "base", Client: "claude-code", Version: "2.1.334",
				Process: ProcessIdentity{Pid: 13 + len(relays), StartMillis: 5}}
		}
		relay := relays[name]
		return host.Observe(ctx, relay, &AttachedHarnessHook{NetworkId: networkId, Binary: relay.Binary, Session: name, Version: relay.Version, Process: relay.Process,
			Project: "project", Model: "opus", Effort: "max", Permission: "ask", Paths: []string{"hook"}, Start: !end, End: end, Idle: true})
	}
	for _, name := range []string{"kept", "late", "left"} {
		if err := observe(t.Context(), name, false); err != nil {
			t.Fatal(err)
		}
	}
	check("all open", "kept", "late", "left")
	over, cancel := context.WithCancel(t.Context())
	cancel()
	if err := observe(over, "left", true); err != nil {
		t.Fatal(err)
	}
	check("one ended as its relay went", "kept", "late")

	settings := &writer.agents.settings.Attached
	timeout := settings.WatchTimeout
	settings.WatchTimeout = 0
	if err := observe(t.Context(), "late", true); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("an end with no time to write: %v", err)
	}
	if host.sessions["kept"] == nil || host.sessions["late"] != nil {
		t.Fatalf("a write out of time left the device %d sessions", len(host.sessions))
	}
	settings.WatchTimeout = timeout
	clock.Advance(writer.agents.settings.WatchRetryWait)
	check("after the retry", "kept")
}

// A hook that gives up during the check of its own session's policy says
// nothing about the session, which stays open with the task that waits in it.
func TestAttachedCheckThatEndsWithItsHookKeepsTheSession(t *testing.T) {
	d := newTestAttachedDispatch(t)
	if d.next(t, false) != nil {
		t.Fatal("a busy session started its task")
	}
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	eligible := d.host.eligible
	d.host.eligible = func(ctx context.Context, vault *attachedVault, relay *AttachedHarnessRelay) error {
		leave()
		return ctx.Err()
	}
	if route, err := d.host.Route(ctx, d.relay, "session"); route != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("a hook that gave up was told the route %+v, %v", route, err)
	}
	d.host.eligible = eligible
	if d.host.sessions["session"] != d.session {
		t.Fatal("the session closed with its hook's check")
	}
	if d.next(t, true) == nil {
		t.Fatalf("the task that waited reads %+v", d.card(t))
	}
}

// The first agent that a person has anywhere is the session of a harness of theirs: their device makes the agents repo for it,
// once, and offers the session.
func TestAttachedSessionMakesTheFirstAgentsRepo(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	writer, reader := testAttachedVault(t, env.laptop), testAttachedVault(t, env.phone)
	networkId, process := testConfigId("network"), ProcessIdentity{Pid: 13, StartMillis: 5}
	relay := &AttachedHarnessRelay{NetworkId: networkId, Binary: "claude", Agent: "base", Client: "claude-code", Version: "2.1.334", Process: process}
	hook := &AttachedHarnessHook{NetworkId: networkId, Binary: relay.Binary, Session: "thread", Version: relay.Version, Process: process,
		Project: "project", Model: "opus", Effort: "max", Permission: "ask", Paths: []string{"hook"}, Start: true, Idle: true}
	opened := 0
	host := &AttachedHarnessHost{sessions: map[string]*attachedHostSession{}, clock: newHarnessTestClock(),
		vault: func() (*attachedVault, error) {
			if opened == 0 {
				return nil, ErrAgentsRepoAbsent
			}
			return writer, nil
		},
		open: func(context.Context) error {
			opened++
			return nil
		},
		register: func(context.Context, *attachedVault, *AttachedHarnessRelay, *AttachedHarnessHook) (AgentName, error) {
			return env.fix.Name, nil
		},
		eligible: func(context.Context, *attachedVault, *AttachedHarnessRelay) error { return nil },
	}
	later := *hook
	later.Start = false
	if host.Observe(t.Context(), relay, &later) == nil || opened != 0 {
		t.Fatalf("a session that never started here made %d repos", opened)
	}
	for range 2 {
		if err := host.Observe(t.Context(), relay, hook); err != nil {
			t.Fatal(err)
		}
	}
	if opened != 1 {
		t.Errorf("the agents repo was made %d times", opened)
	}
	if offers, err := reader.offers(t.Context()); err != nil || len(offers) != 1 {
		t.Errorf("%d offers: %v", len(offers), err)
	}
}

// Before a person has any agent, what they sent to a harness and the open sessions read as none, and nothing else is answered.
func TestAttachedReadsBeforeTheFirstAgent(t *testing.T) {
	for _, each := range []struct {
		method, input, shown string
		err                  error
	}{
		{method: "runs.list", shown: "[]"},
		{method: "runs.offers", shown: "[]"},
		{method: "runs.offers", input: `{"model":"opus"}`, err: errAttachedSession},
		{method: "runs.list", input: `{}`, err: errAttachedInput},
		{method: "runs.start", input: `{}`, err: ErrAgentsRepoAbsent},
	} {
		if shown, err := attachedReadBeforeAgents(each.method, json.RawMessage(each.input), ErrAgentsRepoAbsent); string(shown) != each.shown || err != each.err {
			t.Errorf("%s of %q answers %s, %v", each.method, each.input, shown, err)
		}
	}
}
