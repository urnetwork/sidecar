//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A single scripted tool answer, followed by the existing session fixture's
// normal reply. The native tool registry and record writers run unchanged.
type testWorkHistoryRouter struct {
	*testSessionRouter
	first chan []*sidecar.InferEvent
}

// Provides the tool answer once.
func (self *testWorkHistoryRouter) Infer(ctx context.Context, request *sidecar.InferRequest) (<-chan *sidecar.InferEvent, error) {
	select {
	case events := <-self.first:
		stream := make(chan *sidecar.InferEvent, len(events))
		for _, event := range events {
			stream <- event
		}
		close(stream)
		return stream, nil
	default:
		return self.testSessionRouter.Infer(ctx, request)
	}
}

// Scripts the work calls of the next prompt.
func (self *testWorkHistoryRouter) report(calls ...*sidecar.InferToolCall) {
	events := []*sidecar.InferEvent{{Kind: sidecar.InferEventStart}}
	for _, call := range calls {
		events = append(events,
			&sidecar.InferEvent{Kind: sidecar.InferEventToolCallStart, ToolCall: call},
			&sidecar.InferEvent{Kind: sidecar.InferEventToolCallEnd, ToolCall: call})
	}
	self.first <- append(events, &sidecar.InferEvent{Kind: sidecar.InferEventEnd})
}

// Runs the production native tools, recording through the fixture's sealed vault.
func newTestWorkHistoryHarness(t *testing.T, world *testRecordWorld, host *testSessionHarnessHost) (*sidecar.Harness, sidecar.HarnessAgent, *testWorkHistoryRouter) {
	t.Helper()
	router := &testWorkHistoryRouter{testSessionRouter: host.router, first: make(chan []*sidecar.InferEvent, 1)}
	sources := sidecar.NewSessionHarnessSources(&sidecar.SessionHarnessSourcesArgs{
		Journal: host.journal, Writer: host.record.Writer(), Runs: host.runs, Clock: world.clock,
		Catalog: router.Catalog, Version: "1.0.0",
	})
	harness, err := sidecar.NewHarness(&sidecar.HarnessArgs{
		Clock: world.clock, Router: router, Journal: sources.Journal, Observer: sources.Observer, Skill: testSessionSkill{},
		Runs: host.runs, TurnHooks: map[string]sidecar.HarnessTurnHook{}, WorkspaceParent: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(harness.Close)
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	sources.Bind(harness)
	agent, err := harness.NewAgent(t.Context(), &sidecar.HarnessAgentSpec{
		Name: "planner", Model: testSessionContinueModel, Tools: []string{sidecar.AgentToolWorkPlan, sidecar.AgentToolWorkItems},
	})
	if err != nil {
		t.Fatal(err)
	}
	return harness, agent, router
}

// A consented device opens the original tool-call history, including a prior
// goal's full item pages. The stored stream is sealed and a deposit-only
// device cannot obtain those pages.
func TestHarnessWorkHistoryUsesExistingEncryptedSessionRecord(t *testing.T) {
	world := newTestRecordWorld(t)
	host := newTestSessionHarnessHost(t, world, false)
	ctx := t.Context()
	goal, itemName := "Review private delivery schedule", "Private delivery reference"
	items := make([]sidecar.AgentWorkItem, 105)
	for i := range items {
		items[i] = sidecar.AgentWorkItem{
			Id: fmt.Sprintf("delivery-%03d", i), Name: fmt.Sprintf("%s %d", itemName, i), State: sidecar.AgentWorkDone,
			Note: strings.Repeat("Details.", 24),
		}
	}
	secret := "urn" + "_syntheticFixtureValue123"
	items[0].Note = "Private delivery credential " + secret
	report, err := json.Marshal(map[string]any{"step": "deliveries", "items": items})
	if err != nil {
		t.Fatal(err)
	}
	harness, agent, router := newTestWorkHistoryHarness(t, world, host)
	router.report(
		&sidecar.InferToolCall{Id: "plan-first", Name: sidecar.AgentToolWorkPlan,
			Arguments: `{"goal":"` + goal + `","done":"Report every delivery","first_pass":["deliveries"],"deadline":"in an hour","steps":[{"id":"deliveries","title":"Deliveries","state":"doing"}]}`},
		&sidecar.InferToolCall{Id: "report-items", Name: sidecar.AgentToolWorkItems, Arguments: string(report)},
	)
	host.prompt(agent, "Review the deliveries.")
	router.report(
		&sidecar.InferToolCall{Id: "plan-next", Name: sidecar.AgentToolWorkPlan,
			Arguments: `{"goal":"Check tomorrow","steps":[{"id":"new","title":"Tomorrow","state":"todo"}]}`},
	)
	host.prompt(agent, "Start a new goal for tomorrow.")
	runId := agent.Run().Id()
	if live, err := harness.WorkState(agent.Id(), runId); err != nil || live == nil || live.Revision != 3 {
		t.Fatalf("live work did not accept all three reports: %+v, %v", live, err)
	}
	if err := host.record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	phone := world.device(true)
	phoneRecord := phone.open()
	session, err := sidecar.NewSessionContinue(&sidecar.SessionContinueArgs{Reader: phoneRecord.SessionReader()})
	if err != nil {
		t.Fatal(err)
	}
	history, err := session.WorkHistory(ctx, runId, 0)
	if err != nil || history.Current == nil || history.Current.Revision != 3 || history.Current.Work.Goal != "Check tomorrow" ||
		len(history.Earlier) != 1 || history.Earlier[0].Goal != goal {
		t.Fatalf("work history: %+v, %v", history, err)
	}
	goalRevision := history.Earlier[0].GoalRevision
	query := sidecar.HarnessWorkItemQuery{Step: "deliveries", State: sidecar.AgentWorkDone}
	first, err := session.WorkItems(ctx, runId, goalRevision, query)
	if err != nil || len(first.Items) != 100 || first.Cursor == "" || first.Summary.Total != 105 || first.Items[0].Name != itemName+" 0" {
		t.Fatalf("first history page: %+v, %v", first, err)
	}
	if note := first.Items[0].Note; !strings.HasPrefix(note, "Private delivery credential ") || strings.Contains(note, secret) || note == items[0].Note {
		t.Fatal("the recorded work argument did not preserve the note with its credential redacted")
	}
	query.Cursor = first.Cursor
	next, err := session.WorkItems(ctx, runId, goalRevision, query)
	if err != nil || len(next.Items) != 5 || next.Cursor != "" || next.Items[0].Id != "delivery-100" {
		t.Fatalf("next history page: %+v, %v", next, err)
	}
	if history, err := session.WorkHistory(ctx, runId, goalRevision); err != nil || len(history.Earlier) != 0 {
		t.Fatalf("earlier page cursor repeated the goal: %+v, %v", history, err)
	}
	entries := phoneRecord.Reader().Entries(world.vaultId)
	calls, blobs := 0, 0
	for _, entry := range entries {
		if !bytes.Equal(entry.Header.Header.GetRunId(), runId.Bytes()) {
			continue
		}
		switch entry.Kind() {
		case sidecar.RecordKindToolCall:
			calls++
		case sidecar.RecordKindSessionBlob:
			blobs++
		}
	}
	if calls != 3 || blobs == 0 {
		t.Fatalf("expected the three ordinary tool calls and existing session blobs, got %d and %d", calls, blobs)
	}
	stream := world.streams.For(phone.sidecarId)
	versions, err := stream.ReadStream(ctx, world.vaultId, host.device.sidecarId, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range versions {
		for _, body := range version.Bodies {
			sealed, err := stream.ReadBody(ctx, world.vaultId, host.device.sidecarId, version.Version, body.Path)
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := sidecar.RecordStreamBytes(sealed)
			sealed.Close()
			if err != nil || bytes.Contains(encoded, []byte(goal)) || bytes.Contains(encoded, []byte(itemName)) {
				t.Fatalf("the stream body was unreadable or exposed work text: %v", err)
			}
		}
	}
	restricted, err := sidecar.NewSessionContinue(&sidecar.SessionContinueArgs{Reader: world.device(false).open().SessionReader()})
	if err != nil {
		t.Fatal(err)
	}
	if page, err := restricted.WorkItems(ctx, runId, goalRevision, query); page != nil || !errors.Is(err, sidecar.ErrRecordNotReader) {
		t.Fatalf("deposit-only device had access to work items: %+v, %v", page, err)
	}
}

// A separate device paging an explicit goal observes the same 24 hour aging
// through the public API whether the goal is active or has just closed.
func TestHarnessWorkHistoryExplicitGoalAgesThroughPublicViews(t *testing.T) {
	world := newTestRecordWorld(t)
	host := newTestSessionHarnessHost(t, world, false)
	harness, agent, router := newTestWorkHistoryHarness(t, world, host)
	ctx, runId := t.Context(), agent.Run().Id()
	router.report(
		&sidecar.InferToolCall{Id: "open", Name: sidecar.AgentToolWorkPlan,
			Arguments: `{"goal":"Check mail","done":"Report each letter","first_pass":["mail"],"deadline":"in an hour","open_ended":true,"steps":[{"id":"mail","title":"Mailbox","state":"doing"}]}`},
		&sidecar.InferToolCall{Id: "items", Name: sidecar.AgentToolWorkItems,
			Arguments: `{"step":"mail","items":[{"id":"letter","name":"Letter","state":"done"}]}`},
		&sidecar.InferToolCall{Id: "finish", Name: sidecar.AgentToolWorkPlan,
			Arguments: `{"goal":"Check mail","done":"Report each letter","first_pass":["mail"],"deadline":"in an hour","open_ended":true,"steps":[{"id":"mail","title":"Mailbox","state":"done"}]}`},
	)
	host.prompt(agent, "Update mailbox duty.")
	if err := host.record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	phone := world.device(true).open()
	session, err := sidecar.NewSessionContinue(&sidecar.SessionContinueArgs{Reader: phone.SessionReader(), Harness: harness})
	if err != nil {
		t.Fatal(err)
	}
	query := sidecar.HarnessWorkItemQuery{Step: "mail"}
	history, err := session.WorkHistory(ctx, runId, 0)
	if err != nil || history == nil || history.Current == nil || history.Current.Work == nil {
		t.Fatalf("active history: %+v, %v", history, err)
	}
	goalRevision := history.Current.Work.GoalRevision
	world.clock.Advance(24*time.Hour - time.Millisecond)
	page, err := session.WorkItems(ctx, runId, goalRevision, query)
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("the active goal's item disappeared early: %+v, %v", page, err)
	}
	world.clock.Advance(time.Millisecond)
	if page, err := session.WorkItems(ctx, runId, goalRevision, query); page != nil || !errors.Is(err, sidecar.ErrAgentToolArguments) {
		t.Fatalf("the active goal's item remained at expiry: %+v, %v", page, err)
	}
	router.report(&sidecar.InferToolCall{Id: "next", Name: sidecar.AgentToolWorkPlan,
		Arguments: `{"goal":"Next shift","steps":[]}`})
	host.prompt(agent, "Move to the next shift.")
	if err := host.record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	history, err = session.WorkHistory(ctx, runId, 0)
	if err != nil || len(history.Earlier) != 1 || !history.Earlier[0].ClosedAt.Equal(world.clock.Now()) {
		t.Fatalf("closed history: %+v, %v", history, err)
	}
	if page, err := session.WorkItems(ctx, runId, goalRevision, query); page != nil || !errors.Is(err, sidecar.ErrAgentToolArguments) {
		t.Fatalf("the closed goal resurrected an expired item: %+v, %v", page, err)
	}
}
