//go:build !ios_extension && !sidecar_http && !js

// A device refresh may race with a hint or repeat a page after reconnect.
package sidecar

import (
	"slices"
	"testing"
	"time"
)

// Duplicate and stale views must neither clear a pause nor prompt twice.
// A kept provider emits at most one event per UTC date.
func TestComputeOverrunEventsAndStaleReads(t *testing.T) {
	host := &testComputeHost{events: make(chan SidecarEvent, 10)}
	client := &ComputeClient{host: host}
	network := NewId()
	now := time.Date(2026, time.December, 10, 22, 0, 0, 0, time.UTC)
	item := &ComputeOverrunItem{Provider: 3, ChargeId: NewId(), SettleTimeMs: now.UnixMilli()}
	status := &ComputeProviderStatus{Provider: "saygm", State: "paused", Open: true, Revision: 2}
	view := &ComputeOverrunsView{CanAnswer: true, Providers: []*ComputeProviderStatus{status}, Overruns: []*ComputeOverrunItem{item}}
	client.observeOverruns(view, network)
	client.observeOverruns(view, network)
	client.observeOverruns(&ComputeOverrunsView{Providers: []*ComputeProviderStatus{{Provider: "saygm", State: "in_use", Revision: 1}}}, network)
	if !slices.Equal(client.pausedProviders, []string{"saygm"}) || len(host.events) != 1 {
		t.Fatalf("pause %v notices %d", client.pausedProviders, len(host.events))
	}
	status.State = "kept"
	status.Open = false
	status.Revision++
	status.AnswerTimeMs = now.UnixMilli()
	for _, delay := range []time.Duration{0, time.Minute, 2 * time.Minute, 3 * time.Minute, 3 * time.Hour} {
		item.ChargeId = NewId()
		item.SettleTimeMs = now.Add(delay).UnixMilli()
		client.observeOverruns(view, network)
	}
	if len(host.events) != 3 || len(client.pausedProviders) != 0 {
		t.Fatalf("kept notices %d pauses %v", len(host.events), client.pausedProviders)
	}
	for len(host.events) > 0 {
		event := <-host.events
		if event.Kind != SidecarEventComputeOverrun || event.Outcome != "saygm" {
			t.Fatalf("unexpected event %+v", event)
		}
	}
}

// An answer lifts the provider's pause on the device that gave it, ahead of its next read, and a read of the question
// as it stood before the answer brings neither the pause nor its notice back. Another provider's pause stands.
func TestComputeOverrunAnswerLiftsThePauseHere(t *testing.T) {
	host := &testComputeHost{events: make(chan SidecarEvent, 10)}
	client := &ComputeClient{host: host}
	paused := func(provider string) *ComputeProviderStatus {
		return &ComputeProviderStatus{Provider: provider, State: "paused", Open: true, Revision: 2}
	}
	view := &ComputeOverrunsView{CanAnswer: true, Providers: []*ComputeProviderStatus{paused("engy"), paused("saygm")}}
	network := NewId()
	client.observeOverruns(view, network)
	notices := len(host.events)
	client.answeredOverrun("saygm", 3)
	if !slices.Equal(client.pausedProviders, []string{"engy"}) {
		t.Fatalf("the answered provider still waits here: %v", client.pausedProviders)
	}
	client.observeOverruns(view, network)
	if !slices.Equal(client.pausedProviders, []string{"engy"}) || len(host.events) != notices {
		t.Fatalf("an earlier read left pauses %v and %d notices, want %d", client.pausedProviders, len(host.events), notices)
	}
	// An older answer lifts nothing.
	client.answeredOverrun("engy", 1)
	if !slices.Equal(client.pausedProviders, []string{"engy"}) {
		t.Fatalf("an older answer lifted a pause: %v", client.pausedProviders)
	}
}

// A device that starts again holds no cursor. Its first read says nothing of a kept provider's overrun on an earlier day,
// tells of one from today, and the next overrun notifies as before.
func TestComputeOverrunKeptIsNotToldAgainAfterAStart(t *testing.T) {
	clock := newTestComputeClock()
	// noon
	now := clock.Now()
	for _, step := range []struct {
		name    string
		settled time.Duration
		notices int
	}{{name: "yesterday", settled: -13 * time.Hour, notices: 0}, {name: "today", settled: -time.Hour, notices: 1}} {
		host := &testComputeHost{events: make(chan SidecarEvent, 10)}
		client := &ComputeClient{host: host, clock: clock}
		item := &ComputeOverrunItem{Provider: 3, ChargeId: NewId(), SettleTimeMs: now.Add(step.settled).UnixMilli()}
		status := &ComputeProviderStatus{Provider: "saygm", State: "kept", Revision: 3, AnswerTimeMs: now.Add(-48 * time.Hour).UnixMilli()}
		view := &ComputeOverrunsView{CanAnswer: true, Providers: []*ComputeProviderStatus{status}, Overruns: []*ComputeOverrunItem{item}}
		network := NewId()
		client.observeOverruns(view, network)
		if len(host.events) != step.notices {
			t.Errorf("an overrun of %s raised %d notices at a start, want %d", step.name, len(host.events), step.notices)
		}
		item.ChargeId, item.SettleTimeMs = NewId(), now.Add(24*time.Hour).UnixMilli()
		client.observeOverruns(view, network)
		if len(host.events) != step.notices+1 {
			t.Errorf("after %s's, the next day's overrun left %d notices, want %d", step.name, len(host.events), step.notices+1)
		}
	}
}

// A compute host whose notices are kept in a store, on a network whose config says whose each device is.
type testComputeNoticeHost struct {
	*testComputeHost
	store   SidecarStore
	members map[Id]Id
}

// See computeNoticeHost.
func (self *testComputeNoticeHost) computeNoticeStore() (SidecarStore, error) { return self.store, nil }

// See computeMemberHost.
func (self *testComputeNoticeHost) sidecarMember(sidecarId Id) *Id {
	memberId, ok := self.members[sidecarId]
	if !ok {
		return nil
	}
	return &memberId
}

// A kept provider's overruns are told once a day, however often the device starts that day: each start reads the day of
// the last notice from the device's own store. The next day's overrun is told by the first start that reads it.
func TestComputeOverrunKeptIsToldOnceADayAcrossStarts(t *testing.T) {
	clock, backend, keyStore, network := newTestComputeClock(), NewSidecarMemoryBackend(), newFakeKeyStore(), NewId()
	status := &ComputeProviderStatus{Provider: "saygm", State: "kept", Revision: 3, AnswerTimeMs: clock.Now().Add(-time.Hour).UnixMilli()}
	for index, step := range []struct {
		name    string
		later   time.Duration
		notices int
	}{
		{name: "the day's first overrun", later: 0, notices: 1},
		{name: "a second one after a start", later: time.Hour, notices: 0},
		{name: "a third one after another start", later: time.Hour, notices: 0},
		{name: "the next day's after a start", later: 22 * time.Hour, notices: 1},
		{name: "that day's second after a start", later: time.Hour, notices: 0},
	} {
		clock.advance(step.later)
		instance := newInstanceOn(t, backend, keyStore)
		if err := instance.Unlock(nil); err != nil {
			t.Fatal(err)
		}
		if index == 0 {
			enrollTestNetwork(t, instance, network)
		}
		host := &testComputeNoticeHost{testComputeHost: &testComputeHost{events: make(chan SidecarEvent, 10)}, store: storeOf(t, instance, network, computeNoticeStoreName)}
		client := &ComputeClient{host: host, clock: clock, log: loggerOrDefault(nil)}
		item := &ComputeOverrunItem{Provider: 3, ChargeId: NewId(), SettleTimeMs: clock.Now().UnixMilli()}
		client.observeOverruns(&ComputeOverrunsView{CanAnswer: true, Providers: []*ComputeProviderStatus{status}, Overruns: []*ComputeOverrunItem{item}}, network)
		if len(host.events) != step.notices {
			t.Errorf("%s raised %d notices, want %d", step.name, len(host.events), step.notices)
		}
		instance.Close()
	}
}

// Model providers names the person who kept or stopped a provider, whichever of their devices they answered on. A device
// the config names no person for is named itself, and one it does not name at all is unknown.
func TestComputeOverrunIsAnsweredByAPerson(t *testing.T) {
	world := newTestComputeLabelWorld()
	danaId, laptopId, phoneId, runnerId := NewId(), NewId(), NewId(), NewId()
	world.members[danaId] = "dana@example.com"
	world.sidecars[laptopId], world.sidecars[runnerId] = "dana-laptop", "runner"
	client := &ComputeClient{host: &testComputeNoticeHost{testComputeHost: &testComputeHost{}, members: map[Id]Id{laptopId: danaId, phoneId: danaId}}}
	for _, want := range []struct {
		sidecarId Id
		text      string
		trust     ComputeNameTrust
	}{
		{sidecarId: laptopId, text: "dana@example.com", trust: ComputeNamePlain},
		{sidecarId: phoneId, text: "dana@example.com", trust: ComputeNamePlain},
		{sidecarId: runnerId, text: "runner", trust: ComputeNamePlain},
		{sidecarId: NewId(), text: "unknown", trust: ComputeNameUnknown},
	} {
		if name := client.answererName(world.labeler(), want.sidecarId); name.Text != want.text || name.Trust != want.trust {
			t.Errorf("the answer is %+v's, want %s", name, want.text)
		}
	}
}

// An admin's device names the agent of another member's call by its member, since it reads only its own person's agent
// cards, and the member's own device names the agent.
func TestComputeOverrunNamesAnotherMembersAgent(t *testing.T) {
	world := newTestComputeLabelWorld()
	memberId, agentId := NewId(), NewId()
	world.members[memberId] = "cleo"
	item := &ComputeOverrunItem{Provider: 3, AgentId: &agentId, MemberId: &memberId, AmountNanoUsd: 2_000_000_000, OverrunNanoUsd: 1_950_000_000, BindingBudget: "agent_day"}
	for _, want := range []string{"agent of cleo", "build-helper"} {
		item.nameBy(world.labeler())
		if item.ProviderSlug != "saygm" || item.AgentName == nil || item.AgentName.Text != want || item.AgentName.Trust != ComputeNamePlain {
			t.Errorf("the overrun is %s's, %+v, want %s", item.ProviderSlug, item.AgentName, want)
		}
		if text := item.DirectCharge().Text(); text != "SayGM charged $2.00: $1.95 past "+want+"'s daily budget." {
			t.Errorf("the overrun reads %q", text)
		}
		world.members[memberId] = "you"
		world.agents[agentId] = &ComputeAgentCard{Name: "build-helper", MemberId: &memberId, Trusted: true}
	}
}
