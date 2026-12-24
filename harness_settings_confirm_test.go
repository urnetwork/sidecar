//go:build !js && !ios_extension && !sidecar_http

// A run whose models wait for the person's settings (harness_settings_confirm.go): asked once where the person attends,
// and kept waiting in Needs you where no one does.

package sidecar

import (
	"encoding/json"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

func testSettingsToConfirm() *harnessScriptedCall {
	return &harnessScriptedCall{refuse: &InferError{Code: InferErrorModelRefused, Reason: string(ComputeModelRuleToConfirm), Model: harnessTestModel,
		Message: "check your model settings and confirm them"}}
}

func TestHarnessAsksForTheSettingsOnce(t *testing.T) {
	router, phone := newHarnessScriptedRouter(t), NewId()
	router.key = func() *HarnessModelsKeyRead {
		return &HarnessModelsKeyRead{Unreadable: true, ToConfirm: true, Config: &MemberHarnessConfigRead{Unconfirmed: []*MemberHarnessConfigUnconfirmed{
			{Name: "approvals", Value: json.RawMessage(`{"mode":"ask"}`)}, {Name: "models.allow", Value: json.RawMessage(`["local-*"]`), Ask: true, Reason: MemberSettingWritten, SidecarId: &phone},
			{Name: "models.tee_only", Ask: true, Reason: MemberSettingUnread},
		}, PassedOverDevices: []*MemberHarnessConfigPassedOver{{SidecarId: phone}}}}
	}
	world := newHarnessTestWorld(t, router, nil, nil)
	agent := world.agent(t, nil)
	defer world.harness.UiBroker().AttachPerson(agent.Run().Id())()
	log := harnessCollect(t, agent)
	router.script(testSettingsToConfirm(), harnessTextCall("done"))
	agent.Prompt(t.Context(), "go", nil)
	var request *HarnessUiRequest
	for _, event := range log.until(t, HarnessEventUiRequest) {
		if asked := event.UiRequest(); asked != nil {
			request = asked
		}
	}
	if request == nil || request.Purpose != HarnessUiPurposeSettings || !slices.Equal(request.Options, []string{HarnessSettingsConfirmed, HarnessSettingsStop}) ||
		!strings.Contains(request.Message, `models.allow  ["local-*"]`) || !strings.Contains(request.Message, "models.tee_only  the default") ||
		!strings.Contains(request.Message, "Set on "+phone.String()+", which was removed.") || !strings.Contains(request.Message, "Not all older versions") ||
		request.Facts == nil || len(request.Facts.Settings) != 2 || request.Facts.Settings[0].Name != "models.allow" || request.Facts.Settings[1].Reason != MemberSettingUnread ||
		request.Facts.SettingsDevice == nil || *request.Facts.SettingsDevice != phone {
		t.Fatalf("asked: %+v, %+v", request, request.Facts)
	}
	confirmed := HarnessSettingsConfirmed
	if err := world.harness.UiBroker().Respond(&HarnessUiResponse{Id: request.Id, Value: &confirmed}); err != nil {
		t.Fatal(err)
	}
	events := log.until(t, HarnessEventAgentSettled)
	if harnessStopReason(events[len(events)-1]) != HarnessStopEnded || len(router.made()) != 2 {
		t.Fatalf("after the answer: %q, %d calls", harnessStopReason(events[len(events)-1]), len(router.made()))
	}
}

func TestHarnessKeepsAnUnattendedRunForTheSettings(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	var isAnswered atomic.Bool
	asked := make(chan struct{}, 16)
	router.key = func() *HarnessModelsKeyRead {
		defer func() { asked <- struct{}{} }()
		return &HarnessModelsKeyRead{Unreadable: !isAnswered.Load(), ToConfirm: !isAnswered.Load()}
	}
	world := newHarnessTestWorld(t, router, nil, nil)
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	router.script(testSettingsToConfirm(), harnessTextCall("done"))
	agent.Prompt(t.Context(), "go", nil)
	look := func() {
		t.Helper()
		// the poll's own timer, among those of the run
		if err := world.clock.AwaitTimerAt(t.Context(), world.clock.Now().Add(world.harness.settings.SettingsPollInterval)); err != nil {
			t.Fatal(err)
		}
		world.clock.Advance(world.harness.settings.SettingsPollInterval)
		<-asked
	}
	look()
	activity, err := world.harness.WorkActivity(agent.(*harnessAgent).id, agent.Run().Id())
	if err != nil {
		t.Fatal(err)
	}
	if activity.Busy != AgentStateWaiting || activity.NeedsYou != 1 || activity.Oldest == nil || activity.Oldest.Kind != AgentWorkAttentionSettings ||
		!strings.Contains(activity.Activity, "confirm") {
		t.Fatalf("while it waits: %+v", activity)
	}
	if len(router.made()) != 1 {
		t.Fatalf("%d calls before the answer", len(router.made()))
	}
	isAnswered.Store(true)
	look()
	events := log.until(t, HarnessEventAgentSettled)
	if harnessStopReason(events[len(events)-1]) != HarnessStopEnded || len(router.made()) != 2 {
		t.Fatalf("after the answer: %q, %d calls", harnessStopReason(events[len(events)-1]), len(router.made()))
	}
	if activity, err = world.harness.WorkActivity(agent.(*harnessAgent).id, agent.Run().Id()); err == nil && activity.NeedsYou != 0 {
		t.Fatalf("still in Needs you: %+v", activity)
	}
}
