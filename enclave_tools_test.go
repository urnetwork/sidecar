//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
)

// No shape change or price increase is necessary to require kind 19.
func TestEnclaveToolStartIsKind19(t *testing.T) {
	test := newTestEnclaveLaunch(t, false)
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
	file.Provider, file.Label = EnclaveProviderCathedral, ""
	data, err := MarshalEnclaveSettingsFile(file, DefaultEnclaveSettings())
	if err != nil {
		t.Fatal(err)
	}
	test.vault.save(t, test.net.sponsorDevice.sidecarId, file.EnclaveId, file.Name)
	test.vault.put(EnclaveSettingsPath(file.EnclaveId), test.net.sponsorDevice.sidecarId, data)
	test.quote.StoppedIncarnation = file.Incarnations[0].Incarnation
	spec := EnclaveLaunchSpec{Name: file.Name, StartId: file.EnclaveId}
	req, err := test.launch.toolLaunch(t.Context(), spec, nil)
	if err != nil || req.Kind != SidecarActionEnclaveCreate || req.PolicyRisk != SidecarRiskHigh || req.Uses != 1 ||
		req.Action.Action.GetEnclave().GetIncarnation() != test.quote.StoppedIncarnation+1 || test.request != nil || test.done != nil {
		t.Fatal("not the normal launch gate", err)
	}
	again, err := test.launch.toolLaunch(t.Context(), spec, []*StoredCanonicalAction{req.Action})
	if err != nil || !bytes.Equal(again.Action.Bytes, req.Action.Bytes) {
		t.Fatal("changed sealed approval", err)
	}
	if _, err := req.Effect.Run(t.Context(), make([]byte, sha256.Size)); !errors.Is(err, ErrSidecarEffectNotDone) || test.done != nil {
		t.Fatal("tool invoked a provider without a decision", err)
	}
	test.quote.HourNanoUsd++
	again, err = test.launch.toolLaunch(t.Context(), spec, []*StoredCanonicalAction{req.Action})
	if err != nil || bytes.Equal(again.Action.Bytes, req.Action.Bytes) {
		t.Fatal("old decision reached a new price", err)
	}
	same, err := test.launch.toolLaunch(t.Context(), spec, []*StoredCanonicalAction{again.Action, req.Action})
	if err != nil || !bytes.Equal(same.Action.Bytes, again.Action.Bytes) {
		t.Fatal("did not select the one exact approval", err)
	}
	if _, err := test.launch.toolLaunch(t.Context(), spec, []*StoredCanonicalAction{again.Action, again.Action}); !errors.Is(err, ErrEnclaveLaunchChanged) {
		t.Fatal("ambiguous approval", err)
	}
}

// A create has no role in its schema or in its accepted argument set.
// The only role enters the approval from the verified device itself.
func TestEnclaveToolCreateTakesNoRole(t *testing.T) {
	var in EnclaveToolCreate
	for _, body := range []string{`{"name":"studio","shape":"cpu-1","role":"indexer"}`, `{"name":"studio","shape":"cpu-1","role":"agents"}`,
		`{"name":"studio","shape":"cpu-1","Role":"agents"}`, `{"name":"studio","shape":"cpu-1","store":true}`} {
		if sshControlFields([]byte(body), &in, "name", "shape", "provider", "egress", "reserve_month") {
			t.Fatal("role accepted", body)
		}
	}
	test := newTestEnclaveLaunch(t, false)
	spec := EnclaveToolCreate{Name: "studio", Shape: "cpu-1"}.spec()
	request, err := test.launch.toolLaunch(t.Context(), spec, nil)
	if err != nil {
		t.Fatal(err)
	}
	detail, err := OpenCanonicalActionDetail5(request.Action, test.net.networkId, func(generation uint64) *EvsRepoKey { return testConfigSealKey(generation) })
	if err != nil || detail.GetRole() != approvalComputeDetailRoleAgents || detail.GetName() != "studio" || test.done != nil {
		t.Fatal("role", err)
	}
}

// The same role check protects status, stop, start and removal. A
// launch request cannot name an indexer even on an admin device.
func TestEnclaveToolsRefuseIndexer(t *testing.T) {
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
	read := &EnclaveSettingsRead{EnclaveId: file.EnclaveId, File: file, Version: 2, base: 2}
	file.Role = "agents"
	if !enclaveToolFile(read, file.EnclaveId, file.Name) {
		t.Fatal("agents not admitted")
	}
	file.Role = "indexer"
	if enclaveToolFile(read, file.EnclaveId, file.Name) {
		t.Fatal("indexer admitted")
	}
	file.Role = "agents"
	read.base++
	if enclaveToolFile(read, file.EnclaveId, file.Name) {
		t.Fatal("stale role admitted")
	}
	test := newTestEnclaveLaunch(t, true)
	spec := EnclaveLaunchSpec{Name: "studio", Shape: "cpu-1", Role: "indexer"}
	if _, err := test.launch.toolLaunch(t.Context(), spec, nil); err == nil || test.request != nil || test.done != nil {
		t.Fatal("launched indexer")
	}
}

// The actual K-30 queue parks the call and compares its private
// witness on resume. No RPC can answer it or consume a later question.
func TestEnclaveToolTaintedStopWaitsForPerson(t *testing.T) {
	var applied atomic.Int32
	var generation atomic.Uint32
	generation.Store(1)
	tool := harnessLoopTool("enclave_stop", "", HarnessToolTierWrite, func(ctx context.Context, _ []byte) (*HarnessToolResult, error) {
		call, _ := HarnessCallFromContext(ctx)
		request := &HarnessUiRequest{Method: HarnessUiConfirm, Title: "Stop an enclave?", Message: "Stop the selected enclave?",
			stopWitness: sha256.Sum256([]byte{byte(generation.Load())})}
		if err := enclaveStopConfirm(ctx, call, request); err != nil {
			return nil, err
		}
		applied.Add(1)
		return &HarnessToolResult{Text: "requested", Trust: HarnessToolTrusted}, nil
	})
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{"enclave_stop": tool}, nil)
	agent := world.agent(t, nil)
	if err := agent.Run().Taint(t.Context(), RunTaintWebTool); err != nil {
		t.Fatal(err)
	}
	log := harnessCollect(t, agent)
	broker := world.harness.UiBroker()
	t.Cleanup(broker.AttachPerson(agent.Run().Id()))
	world.router.script(harnessToolsCall([3]string{"stop", "enclave_stop", `{"name":"studio"}`}), harnessTextCall("waiting"), harnessTextCall("finished"))
	harnessPromptIdle(t, agent, "stop the enclave")
	events := log.until(t, HarnessEventAgentSettled)
	if !slices.ContainsFunc(events, func(event *HarnessEvent) bool {
		parked := event.ParkedCall()
		return parked != nil && parked.Row == "K-30"
	}) {
		t.Fatal("stop did not park")
	}
	if !slices.ContainsFunc(events, func(event *HarnessEvent) bool { return event.Type == HarnessEventUiRequest }) {
		log.until(t, HarnessEventUiRequest)
	}
	respond := func() {
		pending := broker.Pending(agent.Run().Id())
		if len(pending) != 1 || harnessRelayedDialog(pending[0]) != nil || applied.Load() != 0 {
			t.Fatal("not a protected prompt")
		}
		yes := true
		reply := &HarnessUiResponse{Id: pending[0].Id, Confirmed: &yes}
		if broker.Respond(reply) == nil || broker.RespondOnDevice(NewId().String(), reply) == nil {
			t.Fatal("unbound response accepted")
		}
		if err := broker.RespondOnDevice(agent.Id().String(), reply); err != nil {
			t.Fatal(err)
		}
		if broker.RespondOnDevice(agent.Id().String(), reply) == nil {
			t.Fatal("confirmation used twice")
		}
	}
	generation.Store(2)
	respond()
	log.until(t, HarnessEventUiRequest)
	respond()
	log.until(t, HarnessEventCallResumed)
	log.until(t, HarnessEventAgentSettled)
	if applied.Load() != 1 {
		t.Fatal("stale or duplicate stop", applied.Load())
	}
}
