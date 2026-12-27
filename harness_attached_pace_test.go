//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"testing"
	"time"
)

// A device's offers in a network that keeps every version of a file: a phone
// reads them, a session that opens or closes is written at once, its work at a
// pace, and nothing new only before the file reads stale.
func TestAttachedOffersKept(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	ctx := t.Context()
	writer, reader := testAttachedVault(t, env.laptop), testAttachedVault(t, env.phone)
	writer.repo.(*testAttachedVaultRepo).kept, reader.repo.(*testAttachedVaultRepo).kept = true, true
	repo := writer.repo.(*testAttachedVaultRepo).AgentsRepoAccess.(*testAgentsRepoAs).repo
	settings := &env.laptop.settings.Attached
	clock := newHarnessTestClock()
	networkId := testConfigId("network")
	process := ProcessIdentity{Pid: 13, StartMillis: 5}
	relay := &AttachedHarnessRelay{NetworkId: networkId, Binary: "claude", Agent: "base", Client: "claude-code", Version: "2.1.334", Process: process}
	hook := AttachedHarnessHook{NetworkId: networkId, Binary: relay.Binary, Session: "one", Version: relay.Version, Process: process,
		Project: "project", Model: "opus", Effort: "max", Permission: "ask", Paths: []string{"hook"}, Idle: true}
	host := &AttachedHarnessHost{sessions: map[string]*attachedHostSession{}, clock: clock,
		vault: func() (*attachedVault, error) { return writer, nil },
		register: func(ctx context.Context, v *attachedVault, r *AttachedHarnessRelay, h *AttachedHarnessHook) (AgentName, error) {
			return env.fix.Name, nil
		},
		eligible: func(ctx context.Context, v *attachedVault, r *AttachedHarnessRelay) error { return nil },
	}
	advance := func(d time.Duration) { env.world.clock.Set(env.world.clock.Now().Add(d)); clock.Advance(d) }
	written := func(want int, what string) {
		t.Helper()
		env.world.stateLock.Lock()
		defer env.world.stateLock.Unlock()
		if got := len(repo.paths[attachedFilePath(env.world.laptop)]); got != want {
			t.Fatalf("%s: the file was written %d times, want %d", what, got, want)
		}
	}
	observe := func(session string, idle bool, start bool) {
		t.Helper()
		event := hook
		event.Session, event.Idle, event.Start = session, idle, start
		if err := host.Observe(ctx, relay, &event); err != nil {
			t.Fatal(err)
		}
	}
	offered := func(want int, idle bool) {
		t.Helper()
		offers, err := reader.offers(ctx)
		if err != nil || len(offers) != want || 0 < want && (offers[0].stale || offers[0].session.Idle != idle) {
			t.Fatalf("a phone reads %d offers, want %d: %v", len(offers), want, err)
		}
	}

	observe("one", true, true)
	written(1, "a session opened")
	offered(1, true)
	observe("one", true, false)
	advance(settings.OfferKeptWorkMinInterval)
	written(1, "a hook with nothing new")

	// its work: at once a minute after the last write, and not before
	observe("one", false, false)
	written(2, "it works")
	offered(1, false)
	observe("one", true, false)
	written(2, "it rests within the minute")
	advance(settings.OfferKeptWorkMinInterval)
	written(3, "it rests")
	offered(1, true)

	// nothing new: written again before it reads stale
	advance(settings.OfferKeptRefresh - time.Second)
	written(3, "nothing new")
	advance(time.Second)
	written(4, "the refresh")
	offered(1, true)

	// a second session opens and closes at once
	observe("two", true, true)
	written(5, "a second session")
	offered(2, true)
	event := hook
	event.Session, event.End = "two", true
	if err := host.Observe(ctx, relay, &event); err != nil {
		t.Fatal(err)
	}
	written(6, "it closed")
	offered(1, true)

	// the day's changes of its work are used up: one in OfferKeptWorkInterval
	advance(settings.OfferKeptWorkMinInterval)
	idle := true
	count := 6
	for len(host.offers.workTimes) < settings.OfferKeptWorkDayCount {
		idle = !idle
		observe("one", idle, false)
		advance(settings.OfferKeptWorkMinInterval)
		count++
		written(count, "a change of its work")
	}
	idle = !idle
	observe("one", idle, false)
	advance(settings.OfferKeptWorkInterval - settings.OfferKeptWorkMinInterval - time.Second)
	written(count, "past the day's changes")
	advance(time.Second)
	count++
	written(count, "past the day's changes, after the longer interval")
	offered(1, idle)

	// whoever goes by the file has a waiting change written first
	idle = !idle
	observe("one", idle, false)
	written(count, "a change that waits")
	host.stateLock.Lock()
	err := host.publishWaiting(ctx)
	host.stateLock.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	count++
	written(count, "a waiting change that is needed now")
	offered(1, idle)

	// the last relay closes: an empty file, and nothing after it
	if err := host.CloseRelay(ctx, relay); err != nil {
		t.Fatal(err)
	}
	count++
	written(count, "the relay closed")
	offered(0, false)
	advance(24 * time.Hour)
	written(count, "a day with no session")
}

// Whoever reads offers takes both forms: a device whose network was let into
// format 2 meanwhile replaces its kept file.
func TestAttachedOffersReadInBothForms(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	writer, reader := testAttachedVault(t, env.laptop), testAttachedVault(t, env.phone)
	for _, kept := range []bool{true, false, true} {
		writer.repo.(*testAttachedVaultRepo).kept, reader.repo.(*testAttachedVaultRepo).kept = kept, kept
		if err := writer.publish(t.Context(), "laptop", []*attachedSession{testAttachedSession()}); err != nil {
			t.Fatal(kept, err)
		}
		if offers, err := reader.offers(t.Context()); err != nil || len(offers) != 1 {
			t.Fatalf("kept %t: %d offers, %v", kept, len(offers), err)
		}
	}
}
