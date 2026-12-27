//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The budget an import's calls spend (program_import_billing.go).

import (
	"errors"
	"testing"
)

// Every call an import's enclave makes, whichever agent of its own it names and whichever path takes it, spends the
// budget of the import's one billing agent; the caller's own request still names its agent and no other.
func TestImportEnclaveCallsSpendTheImportsBudget(t *testing.T) {
	world := newTestInferRouterWorld(t, nil)
	importId, childId, ownId := NewId(), NewId(), NewId()
	request := testInferRequest("chutes-qwen3.8-27b-tee-high", "")
	request.AgentId = &ownId
	send := func(request *InferRequest) {
		t.Helper()
		events, err := world.router.Infer(t.Context(), request)
		if err != nil {
			t.Fatal(err)
		}
		testInferDrain(t, events)
	}
	send(request)
	if calls := world.tee.called(); len(calls) != 1 || *calls[0].Request.agentForBilling() != ownId {
		t.Fatal("a call of a device that holds no import is not its own agent's")
	}
	if err := world.router.bindImportBilling(importId); err != nil {
		t.Fatal(err)
	}
	send(request)
	child := testInferRequest("engy-glm-5.2-low", "")
	child.AgentId, child.billingAgentId = &ownId, &childId
	send(child)
	for path, calls := range map[string][]*InferCall{"tee": world.tee.called()[1:], "direct": world.direct.called()} {
		if len(calls) != 1 || *calls[0].Request.agentForBilling() != importId || *calls[0].Request.AgentId != ownId {
			t.Errorf("the %s path took %d calls of the import, none or not on its budget", path, len(calls))
		}
	}
	if request.billingAgentId != nil || *child.billingAgentId != childId {
		t.Error("the caller's own request was changed")
	}
}

// An enclave holds one import: the same agent binds again, another does not, and a device that is no enclave binds none.
func TestImportBillingBindsOneImport(t *testing.T) {
	world := newTestInferRouterWorld(t, nil)
	importId := NewId()
	for range 2 {
		if err := world.router.bindImportBilling(importId); err != nil {
			t.Fatal(err)
		}
	}
	if err := world.router.bindImportBilling(NewId()); !errors.Is(err, ErrProgramImportBilling) {
		t.Fatalf("a second import bound: %v", err)
	}
	if bound := world.router.importBillingAgentId.Load(); *bound != importId {
		t.Fatal("the refused import took the first one's place")
	}
	device := &Sidecar{settings: DefaultSidecarSettings()}
	if err := device.BindImportBilling(importId); !errors.Is(err, ErrProgramImportChanged) {
		t.Fatalf("a person's own device bound an import: %v", err)
	}
}
