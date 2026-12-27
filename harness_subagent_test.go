//go:build !ios_extension && !sidecar_http && !js

// Sidecar's Harness as a connected harness's subagent, on this device (DESIGN-MCP.md §51.11; D-AG-24; AGENT-28's steps
// 1 to 3 and AGENT-30's step 3, on the Harness's own test world): the run starts at once, tainted, its file naming the
// asking session; its task reaches the model fenced, naming the connected harness; its calls bill the session's agent;
// a wait reads the tools it started and its result; a stop ends it before its step finishes; and a model the network
// can't use under the asking session's run is refused before anything starts.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestHarnessSubagentStartsTaintedNamingItsAsker(t *testing.T) {
	ctx := context.Background()
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, nil)
	askerAgentId, askerRunId := NewId(), NewId()
	asker := &RunAsker{Agent: "builder", AgentId: &askerAgentId, Harness: "claude", RunId: &askerRunId, Depth: 1}
	if err := world.runs.Create(ctx, &RunFile{RunId: askerRunId, Harness: "claude"}); err != nil {
		t.Fatal(err)
	}
	if err := world.runs.Mark(ctx, askerRunId, HarnessMarkPrivate.Names()[0]); err != nil {
		t.Fatal(err)
	}

	release := make(chan struct{})
	router.script(&harnessScriptedCall{events: harnessTextCall("the summary").events, release: release})
	subagent, err := world.harness.StartSubagent(ctx, &HarnessSubagentStart{Asker: asker, Model: harnessTestModel,
		Task: "summarize the release notes"})
	if err != nil {
		t.Fatal(err)
	}
	// it is held to what its asker has read
	if marks, err := world.runs.Marks(subagent.RunId()); err != nil || HarnessMarkOf(marks) != HarnessMarkPrivate {
		t.Fatalf("the subagent's marks: %v, %v", marks, err)
	}

	// its run starts tainted, whatever its asker's taint, and its file names the asking session
	file, err := world.runs.Get(subagent.RunId())
	if err != nil {
		t.Fatal(err)
	}
	if !file.Tainted || !slices.Contains(file.TaintReasons, RunTaintMcpSubagent) {
		t.Fatalf("the subagent's run: tainted %t, %v", file.Tainted, file.TaintReasons)
	}
	if file.Asker == nil || file.Asker.Agent != "builder" || file.Asker.Harness != "claude" || file.Asker.Depth != 1 ||
		file.Asker.AgentId == nil || *file.Asker.AgentId != askerAgentId || file.Asker.RunId == nil || *file.Asker.RunId != askerRunId {
		t.Fatalf("the run file's asker: %+v", file.Asker)
	}

	// the task reaches the model between the markers, naming the connected harness; the call bills the asker's agent
	request := <-router.called
	last := request.Messages[len(request.Messages)-1]
	if !strings.HasPrefix(last.Text(), HarnessUntrustedBegin+" (from the connected harness claude, agent builder)") ||
		!strings.Contains(last.Text(), "summarize the release notes") {
		t.Fatalf("the task as the model reads it: %q", last.Text())
	}
	if billing := request.agentForBilling(); billing == nil || *billing != askerAgentId {
		t.Fatalf("the call bills %v, not the asking session's agent", billing)
	}

	close(release)
	progress, err := subagent.Wait(ctx, 10*time.Second)
	for err == nil && progress.State == HarnessSubagentWorking {
		progress, err = subagent.Wait(ctx, 10*time.Second)
	}
	if err != nil {
		t.Fatal(err)
	}
	if progress.State != HarnessSubagentDone || progress.Result != "the summary" {
		t.Fatalf("the settled run: %+v", progress)
	}
	if err := subagent.Steer(ctx, "", false); !errors.Is(err, ErrHarnessSubagentInvalid) {
		t.Fatalf("an empty steer: %v", err)
	}
	subagent.Stop()
	subagent.Stop()
}

// A second run is stopped before its first step ends: the stop answers stopped, and a steer after it is refused.
func TestHarnessSubagentStopsBeforeItsStepEnds(t *testing.T) {
	ctx := context.Background()
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, nil)
	release := make(chan struct{})
	defer close(release)
	router.script(&harnessScriptedCall{events: harnessTextCall("never read").events, release: release})
	subagent, err := world.harness.StartSubagent(ctx, &HarnessSubagentStart{Asker: &RunAsker{Agent: "builder", Depth: 1},
		Model: harnessTestModel, Task: "a long task"})
	if err != nil {
		t.Fatal(err)
	}
	<-router.called
	subagent.Stop()
	progress, err := subagent.Wait(ctx, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if progress.State != HarnessSubagentStopped || progress.Result != "" {
		t.Fatalf("the stopped run: %+v", progress)
	}
	if err := subagent.Steer(ctx, "go on", false); !errors.Is(err, ErrHarnessSubagentInvalid) {
		t.Fatalf("a steer after the stop: %v", err)
	}
}

// The model check runs under the asking session's run and refuses what the router refuses there, before anything
// starts; a start with no task, model or asker is refused.
func TestHarnessSubagentModelCheckUnderTheAskersRun(t *testing.T) {
	ctx := context.Background()
	router := newHarnessScriptedRouter(t)
	askerRunId := NewId()
	router.check = func(request *InferRequest) error {
		if request.RunId != nil && *request.RunId == askerRunId && request.Model == "plan-chatgpt" {
			return &InferError{Code: InferErrorModelRefused, Reason: "limited_use", Model: request.Model, Message: "a limited_use run"}
		}
		return nil
	}
	world := newHarnessTestWorld(t, router, nil, nil)
	asker := &RunAsker{Agent: "builder", RunId: &askerRunId, Depth: 1}
	refused := &HarnessLaunchError{}
	if err := world.harness.SubagentModelCheck(ctx, asker, "plan-chatgpt"); !errors.As(err, &refused) ||
		refused.Code != HarnessLaunchModelRefused {
		t.Fatalf("a limited_use run's plan model: %v", err)
	}
	if err := world.harness.SubagentModelCheck(ctx, asker, harnessTestModel); err != nil {
		t.Fatal(err)
	}
	for _, start := range []*HarnessSubagentStart{
		{Asker: asker, Model: harnessTestModel},
		{Asker: asker, Task: "t"},
		{Model: harnessTestModel, Task: "t"},
	} {
		if _, err := world.harness.StartSubagent(ctx, start); !errors.Is(err, ErrHarnessSubagentInvalid) {
			t.Errorf("%+v: %v", start, err)
		}
	}
	if world.harness.SubagentDepthMax() != DefaultHarnessSubagentDepthMax {
		t.Errorf("the default depth: %d", world.harness.SubagentDepthMax())
	}
}
