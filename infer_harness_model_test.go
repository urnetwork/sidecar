//go:build !ios_extension && !sidecar_http && !js

// Check when a task model can serve a harness request.
package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// Count broker reads even when the broker offers no model.
type inferHarnessTestCatalog struct {
	reads int
}

// See InferRemoteCatalog.
func (self *inferHarnessTestCatalog) Entries(ctx context.Context) ([]*InferCatalogEntry, error) {
	self.reads++
	return nil, nil
}

// The caller can act on the code and guidance without disclosing any session data.
func checkHarnessModelRefusal(t *testing.T, err error) {
	t.Helper()
	failure := &InferError{}
	if !errors.As(err, &failure) || failure.Code != "harness_model" || failure.Model != "" || inferCanFailOver(failure) {
		t.Fatalf("expected a private harness_model refusal, got %v", err)
	}
	words := strings.Fields(strings.ReplaceAll(failure.Message, ",", ""))
	for _, name := range []string{"harness_models", "harness_run", "harness_run_wait", "harness_run_steer", "harness_run_stop"} {
		if !slices.Contains(words, name) {
			t.Errorf("missing %s in %q", name, failure.Message)
		}
	}
	if strings.Contains(err.Error(), "private-task") {
		t.Fatalf("repeated the requested model in %v", err)
	}
}

// Both preflight and dispatch reject a task destination before reading a catalog or choosing a path.
func TestInferHarnessModelRefusedBeforeRouting(t *testing.T) {
	world := newTestInferRouterWorld(t, nil)
	catalog := &inferHarnessTestCatalog{}
	world.router.remoteCatalog = catalog
	for _, binary := range []string{"claude", "codex", "agy", "grok", "gemini", "copilot"} {
		request := &InferRequest{Model: "harness/" + binary + "/private-task"}
		listed, err := inferCatalogForModel(t.Context(), world.router, request.Model)
		checkHarnessModelRefusal(t, err)
		if listed != nil {
			t.Fatal("read a catalog for a task")
		}
		checkHarnessModelRefusal(t, world.router.Check(t.Context(), request))
		events, err := world.router.Infer(t.Context(), request)
		checkHarnessModelRefusal(t, err)
		if events != nil {
			t.Fatal("opened a stream")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := world.router.Check(ctx, &InferRequest{Model: "harness/claude/private-task"}); InferErrorCodeOf(err) != InferErrorCanceled {
		t.Fatalf("lost cancellation: %v", err)
	}
	if catalog.reads != 0 || len(world.engine.called())+len(world.direct.called())+len(world.tee.called()) != 0 {
		t.Fatal("a task selection reached the broker or a model")
	}
	for _, model := range []string{"harness/claude/", "harness/not-a-binary/private-task", "harness/claude/a/b", "harness:codex", "search/parallel/fast"} {
		if err := world.router.Check(t.Context(), &InferRequest{Model: model}); InferErrorCodeOf(err) != InferErrorModelRefused {
			t.Fatalf("%q: %v", model, err)
		}
	}
}

// A refused SetModel leaves an earlier accepted choice and the current model intact.
func TestHarnessSetModelRefusesTask(t *testing.T) {
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortLow, InferEffortHigh))
	world := newHarnessLaunchTestWorld(t, router, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	const next = "engy-glm-5.2-low"
	if err := agent.SetModel(next); err != nil {
		t.Fatal(err)
	}
	router.check = func(request *InferRequest) error {
		t.Errorf("checked %q", request.Model)
		return nil
	}
	checkHarnessModelRefusal(t, agent.SetModel("harness/claude/private-task"))
	if agent.currentModel() != harnessTestModel || agent.pendingModel != next || agent.pendingChangedBy != HarnessModelChangedByPerson {
		t.Fatal("changed the agent's current or pending model")
	}
}

// Local, device and enclave launches all refuse before asking a router or registering a child.
func TestHarnessAgentLaunchRefusesTask(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessLaunchTestWorld(t, router, nil)
	parent := world.agent(t, &HarnessAgentSpec{Name: "lead"})
	log := harnessCollect(t, parent)
	router.check = func(request *InferRequest) error {
		t.Errorf("checked %q", request.Model)
		return &InferError{Code: InferErrorModelRefused}
	}
	for _, where := range []string{"local", "device:desktop", "enclave:private"} {
		args := `{"name":"helper","model":"harness/codex/private-task","where":"` + where + `"}`
		result, err := harnessAgentToolCall(t, world, parent, HarnessToolAgentLaunch, args)
		if result != nil || harnessLaunchRefusal(t, err).Code != "harness_model" {
			t.Fatalf("%s: got %v, %v", where, result, err)
		}
		checkHarnessModelRefusal(t, err)
	}
	if len(world.skill.registrations) != 1 || len(world.harness.agents) != 1 || len(log.drain()) != 0 || len(router.made()) != 0 {
		t.Fatal("a refused launch registered, announced or ran a child")
	}
}
