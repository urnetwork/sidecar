//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A person's acts on a run from another of their devices (harness_remote_person.go).

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// DUE-8. A person moves a run's deadline, reads its card and finds a question
// it asked before they looked, from another of their devices, past the same
// checks as beside the run.
func TestHarnessRemotePersonActs(t *testing.T) {
	core, devices, name, _, _ := testHarnessRemoteControl(t)
	world := newHarnessTestWorld(t, nil, testHarnessAskTools(), nil)
	devices.server.target = world.harness
	agent := world.agent(t, nil).(*harnessAgent)
	runId := agent.run.Id()
	t.Cleanup(world.harness.UiBroker().AttachPerson(runId))
	world.router.script(harnessToolsCall([3]string{"ask", HarnessToolAskPerson, testHarnessAskArguments}), harnessTextCall("Going on."))
	harnessPromptIdle(t, agent, "Prepare the report in 20 minutes")
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}

	phone := core.NewHarnessRemoteControl(t.Context())
	defer phone.Close()
	view, err := phone.Call(t.Context(), &HarnessRemoteParams{Operation: "manage", Harness: name})
	if err != nil {
		t.Fatal(err)
	}
	send := func(operation, params string, reading any) error {
		t.Helper()
		body, err := json.Marshal(&HarnessRemotePersonAct{Agent: agent.id.String(), Params: json.RawMessage(params)})
		if err != nil {
			t.Fatal(err)
		}
		reply, err := phone.Call(t.Context(), &HarnessRemoteParams{Operation: operation, Harness: name, View: view.View, Body: body})
		if err != nil || reading == nil {
			return err
		}
		return json.Unmarshal(reply.Reading, reading)
	}
	encode := func(value any) string {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	due := agent.deadlineSnapshot(world.clock.Now()).Due
	clock := &HarnessDeadline{}
	if err := send(HarnessRpcDeadline, encode(&HarnessDeadlineParams{Agent: agent.id.String()}), clock); err != nil || !clock.Due.Equal(due) || clock.Run != runId {
		t.Fatalf("the phone read %+v, %v", clock, err)
	}
	extend := &HarnessDeadlineParams{Agent: agent.id.String(), Run: runId, Change: &HarnessDeadlineChange{Revision: clock.Revision, Extend: 15 * time.Minute}}
	if err := send(HarnessRpcDeadline, encode(extend), clock); err != nil || !clock.Due.Equal(due.Add(15*time.Minute)) {
		t.Fatalf("the phone moved the deadline to %+v, %v", clock, err)
	}
	card := &HarnessRunCard{}
	if err := send(HarnessRpcDeadline, encode(&HarnessDeadlineParams{Agent: agent.id.String(), Card: true}), card); err != nil || card.Agent != agent.id || !card.Clock.Due.Equal(clock.Due) {
		t.Fatalf("the phone's card %+v, %v", card, err)
	}

	question, err := json.Marshal(&HarnessRemoteQuestion{Agent: agent.id, Run: runId})
	if err != nil {
		t.Fatal(err)
	}
	asked, err := phone.Call(t.Context(), &HarnessRemoteParams{Operation: "questions", Harness: name, View: view.View, Body: question})
	if err != nil || len(asked.Questions) != 1 || asked.Questions[0].RunId != runId {
		t.Fatalf("the phone found %+v, %v", asked, err)
	}

	raw, err := json.Marshal(&HarnessRunQuestions{Run: NewId()})
	if err != nil {
		t.Fatal(err)
	}
	refused, err := agent.remotePersonAct(t.Context(), harnessTestQuestions(t, agent.id, raw))
	if !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatalf("another run's questions read %+v, %v", refused, err)
	}

	// a stale revision, another run, another agent and anything the act does not have change nothing
	foreign := *extend
	foreign.Run, foreign.Change = NewId(), &HarnessDeadlineChange{Revision: clock.Revision, Extend: time.Minute}
	other := foreign
	other.Run, other.Agent = runId, NewId().String()
	for _, refused := range [][2]string{
		{HarnessRpcDeadline, encode(extend)},
		{HarnessRpcDeadline, encode(&foreign)},
		{HarnessRpcDeadline, encode(&other)},
		{HarnessRpcDeadline, `{"agent":"` + agent.id.String() + `","network":"other"}`},
		{HarnessRpcDeadline, `{"agent":"` + agent.id.String() + `","origin":"person"}`},
		{HarnessRpcDeadline, `[]`},
	} {
		if err := send(refused[0], refused[1], nil); err == nil {
			t.Fatalf("%s took %s", refused[0], refused[1])
		}
	}
	if got := agent.deadlineSnapshot(world.clock.Now()); !got.Due.Equal(clock.Due) || got.Revision != clock.Revision {
		t.Fatalf("a refused act moved the deadline to %+v", got)
	}

	phone.Close()
	if err := send(HarnessRpcDeadline, encode(&HarnessDeadlineParams{Agent: agent.id.String()}), nil); !errors.Is(err, ErrHarnessRpcRefused) && err == nil {
		t.Fatal("a closed view still reads the run")
	}
}

// A read of an agent's questions as another device of the person's sends it.
func harnessTestQuestions(t testing.TB, agentId Id, params json.RawMessage) *HarnessRpcCommand {
	t.Helper()
	command := NewHarnessRpcCommand("questions", HarnessRpcQuestions)
	if command.SetField("agent", agentId.String()) != nil || command.SetField("params", params) != nil {
		t.Fatal("the command doesn't encode")
	}
	return command
}
