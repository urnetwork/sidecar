//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"testing"
	"time"
)

// The count uses the verified push age across the member's harnesses, including an explicitly offline status.
func TestAgentsStateCountsFreshMemberStatuses(t *testing.T) {
	world := newTestAgentCardsWorld(t)
	world.settings.OfflineAfter = time.Minute
	laptop := world.client(world.laptop)
	startedAt := world.now()
	register := func(client *AgentsClient, name AgentName, state AgentState) {
		t.Helper()
		if _, err := client.Register(world.ctx, &AgentRegisterArgs{Name: string(name), Harness: "ur-harness 1.0", Model: "local-gemma"}); err != nil {
			t.Fatal(err)
		}
		if state == "" {
			return
		}
		status := &AgentStatus{State: state, Updated: startedAt.Add(time.Hour)}
		if err := client.WriteStatus(world.ctx, &AgentStatusWrite{Name: name, Status: status}); err != nil {
			t.Fatal(err)
		}
	}
	register(laptop, "expires", AgentStateWorking)
	world.clock.Set(startedAt.Add(time.Nanosecond))
	register(world.client(world.phone), "waiting", AgentStateWaiting)
	boundary := startedAt.Add(15 * time.Minute)
	world.clock.Set(boundary.Add(-time.Nanosecond))
	register(world.client(world.cloud), "ended", AgentStateOffline)
	register(world.client(world.otherDevice), "other-member", AgentStateWorking)
	register(laptop, "statusless", "")
	register(laptop, "wrong-writer", "")
	register(laptop, "retired", AgentStateIdle)
	if _, err := laptop.Retire(world.ctx, "retired"); err != nil {
		t.Fatal(err)
	}
	if _, err := laptop.RegisterMe(world.ctx, nil); err != nil {
		t.Fatal(err)
	}
	forged, err := EncodeAgentStatus(&AgentStatus{State: AgentStateWorking, Updated: world.now()}, world.settings)
	if err != nil {
		t.Fatal(err)
	}
	repo := world.agentsRepo()
	func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		repo.put(world.phone, agentStatusPath("wrong-writer"), forged)
	}()

	checks := []struct {
		at        time.Time
		wantCount int64
	}{
		{at: boundary.Add(-time.Nanosecond), wantCount: 3},
		{at: boundary, wantCount: 2},
		{at: boundary.Add(time.Nanosecond), wantCount: 1},
	}
	for _, check := range checks {
		world.clock.Set(check.at)
		state, err := laptop.State(world.ctx)
		if err != nil || state == nil || state.Version != 1 || state.ActiveCount != check.wantCount {
			t.Fatalf("at %s, want %d active agents, got %+v, %v", check.at, check.wantCount, state, err)
		}
	}
}

// At the name scan's limit, filtering retired and statusless cards can hide that a later active agent was left out.
func TestAgentsStateRefusesCappedCardScan(t *testing.T) {
	world := newTestAgentCardsWorld(t)
	world.settings.CardListMaxCount = 2
	laptop := world.client(world.laptop)
	for _, name := range []string{"a-retired", "b-statusless", "z-fresh"} {
		if _, err := laptop.Register(world.ctx, &AgentRegisterArgs{Name: name, Harness: "ur-harness 1.0", Model: "local-gemma"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := laptop.Retire(world.ctx, "a-retired"); err != nil {
		t.Fatal(err)
	}
	status := &AgentStatus{State: AgentStateWorking, Updated: world.now()}
	if err := laptop.WriteStatus(world.ctx, &AgentStatusWrite{Name: "z-fresh", Status: status}); err != nil {
		t.Fatal(err)
	}
	if state, err := laptop.State(world.ctx); state != nil || !errors.Is(err, errAgentsStateIncomplete) {
		t.Fatalf("the capped scan gave %+v, %v", state, err)
	}
}
