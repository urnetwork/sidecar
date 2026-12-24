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

// A withheld card could belong to an active agent whose identity the reader cannot establish.
func TestAgentsStateRefusesWithheldCardHistory(t *testing.T) {
	world := newTestAgentCardsWorld(t)
	laptop := world.client(world.laptop)
	registration, err := laptop.Register(world.ctx, &AgentRegisterArgs{Name: "builder", Harness: "ur-harness 1.0", Model: "local-gemma"})
	if err != nil {
		t.Fatal(err)
	}
	status := &AgentStatus{State: AgentStateWorking, Updated: world.now()}
	if err := laptop.WriteStatus(world.ctx, &AgentStatusWrite{Name: registration.Name, Status: status}); err != nil {
		t.Fatal(err)
	}
	world.forge(world.laptop, registration.Card)
	world.forge(world.laptop, registration.Card)
	world.settings.CardHistoryMaxCount = 1
	reader := world.client(world.phone)
	if state, err := reader.State(world.ctx); state != nil || !errors.Is(err, errAgentsStateIncomplete) {
		t.Fatalf("the withheld card gave %+v, %v", state, err)
	}
	// the next counts read on, a version each, down to the card's first and up again, and then hold its status
	var state *AgentsState
	for range 6 {
		if state, err = reader.State(world.ctx); err == nil {
			break
		}
	}
	if err != nil || state.ActiveCount != 1 {
		t.Fatalf("the card read to its first version gave %+v, %v", state, err)
	}
}

// A fresh status beyond the status reader's bound must never look like a proved absence.
func TestAgentsStateRefusesCappedRecentStatusHistory(t *testing.T) {
	world := newTestAgentCardsWorld(t)
	world.settings.SummaryHistoryMaxCount = 1
	laptop := world.client(world.laptop)
	registration, err := laptop.Register(world.ctx, &AgentRegisterArgs{Name: "builder", Harness: "ur-harness 1.0", Model: "local-gemma"})
	if err != nil {
		t.Fatal(err)
	}
	status := &AgentStatus{State: AgentStateWorking, Updated: world.now()}
	forged, err := EncodeAgentStatus(status, world.settings)
	if err != nil {
		t.Fatal(err)
	}
	repo := world.agentsRepo()
	putWrongWriter := func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		repo.put(world.phone, agentStatusPath(registration.Name), forged)
	}
	putWrongWriter()
	if state, err := laptop.State(world.ctx); err != nil || state == nil || state.ActiveCount != 0 {
		t.Fatalf("the fully examined status history gave %+v, %v", state, err)
	}
	if err := laptop.WriteStatus(world.ctx, &AgentStatusWrite{Name: registration.Name, Status: status}); err != nil {
		t.Fatal(err)
	}
	if state, err := laptop.State(world.ctx); err != nil || state == nil || state.ActiveCount != 1 {
		t.Fatalf("the newest verified status gave %+v, %v", state, err)
	}
	putWrongWriter()
	if state, err := laptop.State(world.ctx); state != nil || !errors.Is(err, errAgentsStateIncomplete) {
		t.Fatalf("the capped history gave %+v, %v", state, err)
	}
}

// A status needs the prefix through its own version. Proving absence needs every version and its judgment.
func TestAgentsStateRequiresVerifiedStatusPrefix(t *testing.T) {
	status := &AgentStatus{State: AgentStateWorking}
	checks := []struct {
		name     string
		versions []*EvsHistoryVersion
		whole    bool
		read     *AgentStatusRead
		resolved bool
	}{
		{
			name:     "limit below the selected status",
			versions: []*EvsHistoryVersion{{Version: 3}, {Version: 2}},
			read:     &AgentStatusRead{Status: status, Version: 2, PassedOver: []uint64{3}},
			resolved: true,
		},
		{
			name:     "creation followed by its removal and earlier file",
			versions: []*EvsHistoryVersion{{Version: 4, Created: true}, {Version: 3, Removed: true}, {Version: 2}},
			read:     &AgentStatusRead{Status: status, Version: 2, PassedOver: []uint64{4, 3}},
			resolved: true,
		},
		{
			name:     "creation followed by a file instead of a removal",
			versions: []*EvsHistoryVersion{{Version: 3, Created: true}, {Version: 2}},
			read:     &AgentStatusRead{Status: status, Version: 2, PassedOver: []uint64{3}},
		},
		{
			name:     "newest status above a gap",
			versions: []*EvsHistoryVersion{{Version: 3, Created: true}, {Version: 1}},
			read:     &AgentStatusRead{Status: status, Version: 3},
			resolved: true,
		},
		{
			name:     "replacement followed by a removal instead of a file",
			versions: []*EvsHistoryVersion{{Version: 4}, {Version: 3, Removed: true}, {Version: 2}},
			read:     &AgentStatusRead{Status: status, Version: 2, PassedOver: []uint64{4, 3}},
		},
		{
			name:     "whole history across a creation with a newer base",
			versions: []*EvsHistoryVersion{{Version: 4, Created: true}, {Version: 2, Removed: true}, {Version: 1, Created: true}},
			whole:    true,
			read:     &AgentStatusRead{Status: status, Version: 1, PassedOver: []uint64{4, 2}},
			resolved: true,
		},
		{
			name:     "gap above the selected status",
			versions: []*EvsHistoryVersion{{Version: 3}, {Version: 1}},
			read:     &AgentStatusRead{Status: status, Version: 1, PassedOver: []uint64{3}},
		},
		{
			name:     "unread older versions",
			versions: []*EvsHistoryVersion{{Version: 3}},
			read:     &AgentStatusRead{PassedOver: []uint64{3}},
		},
		{
			name:     "listed version with unavailable contents",
			versions: []*EvsHistoryVersion{{Version: 2}, {Version: 1}},
			whole:    true,
			read:     &AgentStatusRead{PassedOver: []uint64{2}},
		},
	}
	for _, check := range checks {
		source := &agentsStateStatusRepo{history: &EvsHistory{Versions: check.versions, Whole: check.whole}}
		if got := source.resolved(check.read); got != check.resolved {
			t.Errorf("%s resolved = %t, want %t", check.name, got, check.resolved)
		}
	}
}
