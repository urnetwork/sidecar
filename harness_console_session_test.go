//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

// A console opened again: its history and its count of working agents (harness_console_session.go).

import (
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A console's history holds what the person typed, newest first. The answer the Harness relays for them, a job's result and
// another agent's prompt are user turns of the same run, and none of them is the person's.
func TestHarnessConsoleHistoryIsThePersons(t *testing.T) {
	settings := DefaultHarnessConsoleSettings()
	start := time.UnixMilli(1_700_000_000_000)
	node := func(minute int, text string, origin *HarnessOrigin) *SessionReadNode {
		at := start.Add(time.Duration(minute) * time.Minute)
		message := NewHarnessPiUserMessage(text, nil, at.UnixMilli())
		harnessStampPerson(message, origin)
		item, err := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), "", at, message).Json()
		if err != nil {
			t.Fatal(err)
		}
		return &SessionReadNode{Source: RecordSourceObserved, TimeMillis: at.UnixMilli(), Body: &protocol.SessionEntryBody{Item: item}}
	}
	person, run := &HarnessOrigin{Kind: HarnessOriginPerson}, HarnessRunOrigin(NewId(), NewId(), false)
	flagged := node(5, "A prompt the record flagged.", person)
	flagged.Flagged = true
	prompts := settings.prompts([]*SessionReadNode{
		node(1, "Plan the week.", person),
		node(2, "[sidecar] The person answered: Which week?: This one", run),
		node(4, "Draft the \x1b[31mnotes.", person),
		node(3, "The helper is done.", run),
		flagged,
	})
	if want := []string{HarnessSanitize("Draft the \x1b[31mnotes."), "Plan the week."}; !slices.Equal(prompts, want) {
		t.Fatalf("the history holds %q, want %q", prompts, want)
	}
}

// A console that opens again says how many agents are at work: the ones in a turn, and no idle one.
func TestHarnessConsoleCountsWorkingAgents(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	release := make(chan struct{})
	world.router.script(&harnessScriptedCall{events: harnessTextCall("Done.").events, release: release})
	agents := []HarnessAgent{}
	for _, name := range []string{"worker", "idle"} {
		agent, err := world.harness.NewAgent(t.Context(), &HarnessAgentSpec{Name: name, Model: harnessTestModel})
		if err != nil {
			t.Fatal(err)
		}
		defer agent.Close()
		agents = append(agents, agent)
	}
	if err := agents[0].Prompt(t.Context(), "a long task", nil); err != nil {
		t.Fatal(err)
	}
	<-world.router.called
	if count := world.harness.workingCount(); count != 1 {
		t.Fatalf("%d agents are at work, want the one in a turn", count)
	}
	close(release)
	if err := agents[0].WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if count := world.harness.workingCount(); count != 0 {
		t.Fatalf("%d agents are at work after the turn settled", count)
	}
}
