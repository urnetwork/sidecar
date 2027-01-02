//go:build !ios_extension && !sidecar_http && !js

// All rows, cards, signed admissions and callbacks are local fixtures.
package sidecar

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One matching agent card and summary.
func testHarnessListRows() (*RemoteHarnessList, map[string]RemoteHarnessTarget, []*AgentRead) {
	device := testConfigId("harness list writer")
	name := "device:" + device.String()
	list := &RemoteHarnessList{Harnesses: []*RemoteHarnessListEntry{
		{RemoteHarnessView: RemoteHarnessView{Id: name, Name: "desktop", Kind: "device", Reach: "allowed", State: "reachable"}},
	}}
	targets := map[string]RemoteHarnessTarget{name: {writer: device, DeviceId: device}}
	card := &AgentCard{Name: "builder", AgentId: NewId(), SidecarId: device, Model: "fixture/example"}
	read := &AgentRead{
		Card:    &AgentCardView{AgentCardRead: &AgentCardRead{Card: card, Name: card.Name, WriterSidecarId: device}, Host: "desktop"},
		Status:  &AgentStatusRead{Status: &AgentStatus{Activity: "requested details", RunId: NewId()}, State: AgentStateWorking, WriterSidecarId: device},
		Summary: &AgentSummaryRead{Summary: &AgentSummary{Text: "drafted a report"}, WriterSidecarId: device},
	}
	return list, targets, []*AgentRead{read}
}

// Only complete, grammar-checked stubs fit, and neither the text nor
// details field discloses an untrusted summary.
func TestHarnessListStubsLeaveRunUntainted(t *testing.T) {
	list, targets, reads := testHarnessListRows()
	settings := DefaultSkillSettings()
	at := time.Unix(100, 0)
	reads[0].Card.Card.Model = "bad\nidentifier"
	result, err := harnessListModel(t.Context(), list, targets, reads, settings, at, false, func(context.Context) error {
		t.Fatal("stub tainted the run")
		return nil
	})
	if err != nil || result.Trust != HarnessToolTrusted || len(result.Details) != 0 || !strings.Contains(result.Text, "builder") ||
		!strings.Contains(result.Text, AgentStubWithheld) || strings.Contains(result.Text, "identifier") ||
		strings.Contains(result.Text, "requested details") || strings.Contains(result.Text, "drafted a report") {
		t.Fatal("unbounded or unverified metadata", result, err)
	}
	settings.StubByteCount = len(result.Text) - 1
	smaller, err := harnessListModel(t.Context(), list, targets, reads, settings, at, false, nil)
	if err != nil || strings.Contains(smaller.Text, "builder") || !strings.Contains(smaller.Text, "desktop") || len(smaller.Text) > settings.StubByteCount {
		t.Fatal("split a card at the cap", smaller, err)
	}
	settings = DefaultSkillSettings()
	reads[0].Card.WriterSidecarId = NewId()
	changed, err := harnessListModel(t.Context(), list, targets, reads, settings, at, true, nil)
	if err != nil || strings.Contains(changed.Text, "builder") {
		t.Fatal("showed another writer's card", changed, err)
	}
}

// HIMP-12. A row names its Harness, the version of its newest ur agent and whether its link is up. Another harness's card
// names nothing, and a version outside the card's grammar is withheld.
func TestHarnessListNamesHarnessAndLink(t *testing.T) {
	list, targets, reads := testHarnessListRows()
	settings := DefaultSkillSettings()
	at := time.Unix(100, 0)
	add := func(name AgentName, harness string, started time.Time) {
		card := *reads[0].Card.Card
		card.Name, card.AgentId, card.Harness, card.Started = name, NewId(), harness, started
		reads = append(reads, &AgentRead{Card: &AgentCardView{AgentCardRead: &AgentCardRead{Card: &card, Name: name, WriterSidecarId: card.SidecarId}, Host: "desktop"}})
	}
	want := func(line string) {
		t.Helper()
		result, err := harnessListModel(t.Context(), list, targets, reads, settings, at, false, nil)
		if err != nil || !strings.Contains(result.Text, line) || result.Trust != HarnessToolTrusted {
			t.Fatalf("the list does not say %q: %+v, %v", line, result, err)
		}
	}
	want("device desktop (reachable, allowed), harness ur, link up")
	add("newer", "ur 2.0.1", time.Unix(60, 0))
	add("older", "ur 1.9.0", time.Unix(50, 0))
	add("other", "claude 2.1.300", time.Unix(70, 0))
	want("device desktop (reachable, allowed), harness ur 2.0.1, link up")
	list.Harnesses[0].State = "not answering"
	want("device desktop (not answering, allowed), harness ur 2.0.1, no link")
	list.Harnesses[0].State = "reachable"
	add("newest", "ur 3\nlink up", time.Unix(80, 0))
	want("harness ur " + AgentStubWithheld + ", link up")
	// a live row takes the version from the cards, and its agents from the host alone
	reads = reads[:len(reads)-1]
	list.Harnesses[0].Live, list.Harnesses[0].Agents = true, []HarnessManageAgent{{Name: "asked", Id: NewId(), Model: "fixture/example", Status: AgentStateWaiting}}
	want("device desktop (reachable, allowed), harness ur 2.0.1, link up")
	want("name: asked")
	if result, err := harnessListModel(t.Context(), list, targets, reads, settings, at, false, nil); err != nil || strings.Contains(result.Text, "builder") {
		t.Fatalf("a live row names a card's agent: %+v, %v", result, err)
	}
}

// A live list asks its hosts, and names what they answer where this device can read no agent's card.
func TestHarnessListLiveWithoutCards(t *testing.T) {
	core, net := testRemoteHarnessController(t)
	device := net.admitRemoteHarnessDevice("desktop")
	net.registerRemoteHarnessKey(device, "desktop", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	detach, err := core.InstallRemoteHarnessHost(RemoteHarnessHost{
		Observe: func(context.Context, RemoteHarnessTarget) (*RemoteHarnessObservation, error) {
			return &RemoteHarnessObservation{Allowed: true, Answered: true}, nil
		},
		ListAgents: func(context.Context, RemoteHarnessTarget) ([]HarnessManageAgent, error) {
			return []HarnessManageAgent{{Name: "builder", Id: NewId(), Model: "fixture/example", Status: AgentStateWaiting}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer detach()
	tool := &harnessListTool{sidecar: core}
	ctx := harnessCallContext(t.Context(), &HarnessCall{run: &HarnessRun{}, profile: HarnessProfileLocal, toolName: HarnessToolList})
	if result, err := tool.Execute(ctx, "1", nil, nil); err == nil {
		t.Fatalf("the fixture reads agents' cards: %+v", result)
	}
	result, err := tool.Execute(ctx, "2", []byte(`{"live":true}`), nil)
	if err != nil || !strings.Contains(result.Text, "harness ur, link up") || !strings.Contains(result.Text, "name: builder") {
		t.Fatalf("the live list: %+v, %v", result, err)
	}
}

// A live list takes the version of a host's Harness from the cards its agents wrote, which the host's answer names not.
func TestHarnessListLiveNamesTheVersion(t *testing.T) {
	core, net := newTestRemoteHarnessRoster(t)
	device := net.admitRemoteHarnessDevice("desktop")
	net.registerRemoteHarnessKey(device, "desktop", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	cards := newTestAgentCardsWorld(t)
	cards.members[device.sidecarId], cards.consented[device.sidecarId] = cards.member, true
	cards.registerAll(cards.client(device.sidecarId), "builder")
	reader := cards.client(cards.laptop)
	registrations := []*sidecarComputeRegistration{newSidecarComputeRegistration(agentsComponentName, func(*Sidecar) (*AgentsClient, error) { return reader, nil }, nil)}
	for _, registration := range sidecarComputeRegistrations {
		if registration.name == remoteHarnessComponentName {
			registrations = append(registrations, registration)
		}
	}
	components := newSidecarComputeComponents(core, registrations)
	old := core.compute.Swap(components)
	t.Cleanup(func() {
		core.compute.Store(old)
		components.close()
	})
	detach, err := core.InstallRemoteHarnessHost(RemoteHarnessHost{
		Observe: func(context.Context, RemoteHarnessTarget) (*RemoteHarnessObservation, error) {
			return &RemoteHarnessObservation{Allowed: true, Answered: true}, nil
		},
		ListAgents: func(context.Context, RemoteHarnessTarget) ([]HarnessManageAgent, error) {
			return []HarnessManageAgent{{Name: "asked", Id: NewId(), Model: "fixture/example", Status: AgentStateWaiting}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer detach()
	ctx := harnessCallContext(t.Context(), &HarnessCall{run: &HarnessRun{}, profile: HarnessProfileLocal, toolName: HarnessToolList})
	result, err := (&harnessListTool{sidecar: core}).Execute(ctx, "1", []byte(`{"live":true}`), nil)
	testHarnessAnswer(HarnessToolList, result)
	if err != nil || !strings.Contains(result.Text, "harness ur 1.0, link up") || !strings.Contains(result.Text, "name: asked") || strings.Contains(result.Text, "builder") {
		t.Fatalf("the live list: %+v, %v", result, err)
	}
}

// A failed taint cannot release the included text, and the verified
// member's own untainted status needs no taint to read.
func TestHarnessListUntrustedIncludeTaintsFirst(t *testing.T) {
	list, targets, reads := testHarnessListRows()
	settings := DefaultSkillSettings()
	at := time.Unix(100, 0)
	marks := 0
	allowed := false
	render := func() (*HarnessToolResult, error) {
		return harnessListModel(t.Context(), list, targets, reads, settings, at, true, func(context.Context) error {
			marks++
			if !allowed {
				return errors.New("durable taint unavailable")
			}
			return nil
		})
	}
	if result, err := render(); !errors.Is(err, ErrAgentsTaintFirst) || result != nil || marks != 1 {
		t.Fatal("released text before durable taint", result, err, marks)
	}
	allowed = true
	if result, err := render(); err != nil || marks != 2 || result.Trust != HarnessToolUntrusted || !strings.Contains(result.Text, "drafted a report") {
		t.Fatal("missing fenced summary or taint", result, err, marks)
	}
	reads[0].Trusted = true
	if result, err := render(); err != nil || marks != 2 || result.Trust != HarnessToolTrusted || !strings.Contains(result.Text, "requested details") {
		t.Fatal("trusted activity", result, err, marks)
	}
	list.Harnesses[0].Reach = "denied"
	if result, err := render(); err != nil || marks != 2 || strings.Contains(result.Text, "builder") {
		t.Fatal("returned agent data for a denied host", result, err)
	}
}

// Even a host with a personal management callback cannot use it to
// satisfy an agent's live listing. Only the chosen target is read.
func TestHarnessListReadOnlySource(t *testing.T) {
	core, net := testRemoteHarnessController(t)
	device := net.admitRemoteHarnessDevice("desktop")
	net.registerRemoteHarnessKey(device, "desktop", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	enclave := NewEnclaveId()
	calls := 0
	source := RemoteHarnessHost{
		Enclaves: func(context.Context, Id) ([]RemoteHarnessEnclave, error) {
			return []RemoteHarnessEnclave{{Name: "studio", EnclaveId: enclave, Incarnation: 2, State: "running"}}, nil
		},
		Observe: func(ctx context.Context, target RemoteHarnessTarget) (*RemoteHarnessObservation, error) {
			if target.EnclaveId != enclave {
				t.Fatal("probed an unrelated host")
			}
			return &RemoteHarnessObservation{Allowed: true, Answered: true}, nil
		},
		Manage: func(context.Context, RemoteHarnessTarget) (*HarnessRemoteSessionArgs, error) {
			t.Fatal("agent listing entered a personal session")
			return nil, ErrRemoteHarnessUnavailable
		},
	}
	detach, err := core.InstallRemoteHarnessHost(source)
	if err != nil {
		t.Fatal(err)
	}
	defer detach()
	tool := &harnessListTool{sidecar: core}
	call := &HarnessCall{run: &HarnessRun{}, profile: HarnessProfileLocal, toolName: HarnessToolList}
	ctx := harnessCallContext(t.Context(), call)
	args := []byte(`{"enclave":"studio","live":true}`)
	if result, err := tool.Execute(ctx, "1", args, nil); result != nil || !errors.Is(err, ErrRemoteHarnessUnavailable) {
		t.Fatal("missing source", result, err)
	}
	detach()
	source.ListAgents = func(ctx context.Context, target RemoteHarnessTarget) ([]HarnessManageAgent, error) {
		calls++
		if target.EnclaveId != enclave || target.Incarnation != 2 || target.CallerId != net.sponsorDevice.sidecarId {
			t.Fatal("wrong target")
		}
		return []HarnessManageAgent{{Name: "builder", Id: NewId(), Model: "fixture/example", Status: AgentStateWaiting}}, nil
	}
	detach, err = core.InstallRemoteHarnessHost(source)
	if err != nil {
		t.Fatal(err)
	}
	defer detach()
	for _, bad := range []string{`{"origin":"person"}`, `{"enclave":"unknown","live":true}`, `{"live":true}{}`, `null`} {
		if result, err := tool.Execute(ctx, "2", []byte(bad), nil); err == nil || result != nil || calls != 0 {
			t.Fatal("invalid or unknown target", bad, result, err)
		}
	}
	if result, err := tool.Execute(ctx, "3", args, nil); err != nil || calls != 1 || !strings.Contains(result.Text, "builder") || strings.Contains(result.Text, "desktop") {
		t.Fatal("filtered read", result, err, calls)
	}
}
