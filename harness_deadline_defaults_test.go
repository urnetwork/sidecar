//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// DUE-1, DUE-2 and Q-DUE-7. A preference edit survives the native vault
// and affects a new run, while an old editor never overwrites a later one.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// The app's confirmed preferences travel over the same signed member path
// as its instructions, with an independent compare-and-set.
func TestHarnessDeadlineDefaultsVault(t *testing.T) {
	world, server := newTestSafetyApprovalWriter(t, `{"version":1,"future":[1.00],"instructions":"write short answers"}`)
	before, err := world.core.HarnessInstructions(t.Context())
	if err != nil || before.Deadline == nil || *before.Deadline != (HarnessDeadlineDefaults{DefaultMinutes: 60, ProposalCapMinutes: 240, NotifyFirstPass: true}) {
		t.Fatalf("initial settings %+v: %v", before, err)
	}
	after := HarnessDeadlineDefaults{DefaultMinutes: 12, ProposalCapMinutes: 24, NotifyFirstPass: false}
	save := func(args *MemberHarnessConfigUpdateArgs, id Id) error {
		return world.core.SetHarnessDeadlineDefaults(t.Context(), args, id, *before.Deadline, after)
	}
	for _, args := range []*MemberHarnessConfigUpdateArgs{{}, {Origin: SidecarActConfirmed, HarnessAncestor: true}} {
		if !errors.Is(save(args, before.VaultId), ErrHarnessConfigRefused) {
			t.Fatal("wrote without personal confirmation")
		}
	}
	if !errors.Is(save(testMemberConfigConfirmed, NewId()), ErrHarnessInstructionsChanged) {
		t.Fatal("editor wrote to a different vault")
	}
	if err := save(testMemberConfigConfirmed, before.VaultId); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(save(testMemberConfigConfirmed, before.VaultId), ErrHarnessInstructionsChanged) || len(server.postedStatements) != 1 {
		t.Fatal("stale deadline preference change wrote twice")
	}
	current, err := world.core.HarnessInstructions(t.Context())
	if err != nil || current.Text != before.Text || current.Deadline == nil || *current.Deadline != after {
		t.Fatalf("updated preferences %+v: %v", current, err)
	}
	runs, agentValue := newHarnessWorkEventWorld(t, nil)
	agent := agentValue.(*harnessAgent)
	agent.deadlineDefaults = *current.Deadline
	agent.startDeadline(&harnessInput{requested: runs.clock.Now()})
	if settings := agent.deadlineSettings(); settings.NotifyFirstPass || settings.ProposalCap != 24*time.Minute || !agent.deadlineSnapshot(runs.clock.Now()).Due.Equal(runs.clock.Now().Add(12*time.Minute)) {
		t.Fatal("run ignored the saved deadline defaults")
	}
	const plan = `{"goal":"Sort notes","done":"Notes are in folders","first_pass":["sort"],"deadline":"propose","estimate":120,"steps":[{"id":"sort","title":"File notes","state":"doing","estimate":120,"makes":["folders"]}]}`
	harnessWorkPrompt(t, runs, agent, [3]string{"plan", AgentToolWorkPlan, plan})
	clock := agent.deadlineSnapshot(runs.clock.Now())
	if clock.Source != HarnessDeadlineProposal || clock.Due.Sub(clock.Requested) != 24*time.Minute {
		t.Fatalf("proposal escaped the person's cap: %+v", clock)
	}
}

// A malformed, partial or ambiguous edit cannot reset a saved cap.
func TestHarnessDeadlineDefaultsRefusal(t *testing.T) {
	for _, input := range []string{
		`{"default_minutes":0,"proposal_cap_minutes":1,"notify_first_pass":true}`,
		`{"default_minutes":1,"proposal_cap_minutes":9223372036854775807,"notify_first_pass":true}`,
		`{"default_minutes":2,"proposal_cap_minutes":5,"notify_first_pass":null}`,
		`{"default_minutes":2,"proposal_cap_minutes":5,"notify_first_pass":true,"notify_first_pass":false}`,
		`{"default_minutes":2,"proposal_cap_minutes":5,"notify_first_pass":true,"remove":true}`,
	} {
		var fields HarnessDeadlineDefaults
		if json.Unmarshal([]byte(input), &fields) == nil {
			t.Fatalf("accepted %s", input)
		}
	}
	for _, method := range HarnessInstructionsDaemonMethods(func(context.Context, *DaemonCall) bool { return false }) {
		if method.Name != HarnessDaemonMethodInstructionsSet {
			continue
		}
		const valid = `{"default_minutes":2,"proposal_cap_minutes":5,"notify_first_pass":true}`
		params := `{"vault":"` + NewId().String() + `","before":"old","text":"new","before_deadline":` + valid + `,"deadline":` + valid + `}`
		_, err := method.Handler(t.Context(), &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 42}, Sidecar: &Sidecar{}, Confirmed: true, Params: json.RawMessage(params)})
		if !errors.Is(err, errHarnessInstructionsDaemonParams) {
			t.Fatalf("mixed edit: %v", err)
		}
		return
	}
	t.Fatal("missing confirmed preference method")
}
