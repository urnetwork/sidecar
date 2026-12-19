//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// T34. A setting changes only the choice a sender omitted and cannot
// grant permission to start work or to bypass the device queue.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

// Verify the signed input, exact editor, personal defaults and overrides.
func TestHarnessParallelDefaults(t *testing.T) {
	world, server := newTestSafetyApprovalWriter(t, `{"version":1,"future":[1.00],"instructions":"keep it short"}`)
	initial, err := world.core.HarnessInstructions(t.Context())
	if err != nil || initial.Parallel == nil || *initial.Parallel != (HarnessParallelDefaults{Hedge: HarnessHedgeAuto, WhenBusy: HarnessWhenBusyAuto}) {
		t.Fatalf("initial %+v, %v", initial, err)
	}
	next := HarnessParallelDefaults{Hedge: HarnessHedgeOff, WhenBusy: HarnessWhenBusyQueue}
	save := func(args *MemberHarnessConfigUpdateArgs, id Id) error {
		return world.core.SetHarnessParallelDefaults(t.Context(), args, id, *initial.Parallel, next)
	}
	for _, args := range []*MemberHarnessConfigUpdateArgs{{}, {Origin: SidecarActConfirmed, HarnessAncestor: true}} {
		if !errors.Is(save(args, initial.VaultId), ErrHarnessConfigRefused) {
			t.Fatal("accepted an unconfirmed edit")
		}
	}
	if !errors.Is(save(testMemberConfigConfirmed, NewId()), ErrHarnessInstructionsChanged) {
		t.Fatal("changed the wrong vault")
	}
	if err := save(testMemberConfigConfirmed, initial.VaultId); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(save(testMemberConfigConfirmed, initial.VaultId), ErrHarnessInstructionsChanged) || len(server.postedStatements) != 1 {
		t.Fatal("stale editor overwrote the saved preference")
	}
	current, err := world.core.HarnessInstructions(t.Context())
	if err != nil || current.Parallel == nil || *current.Parallel != next || current.Text != initial.Text ||
		current.Deadline == nil || *current.Deadline != *initial.Deadline {
		t.Fatalf("updated %+v, %v", current, err)
	}
	original := &HarnessAgentSpec{}
	active, err := current.withHedge(original)
	if err != nil || active.Hedge != HarnessHedgeOff || original.Hedge != "" || active.Hedge.enabled(true) {
		t.Fatal("hedging preference ignored or shared")
	}
	original.Hedge = HarnessHedgeAuto
	active, err = current.withHedge(original)
	if err != nil || !active.Hedge.enabled(true) || active.Hedge.enabled(false) {
		t.Fatal("overrode explicit Auto")
	}
	for _, choice := range []HarnessWhenBusy{"", HarnessWhenBusyNew, HarnessWhenBusyAuto, HarnessWhenBusyQueue} {
		want := choice
		if want == "" {
			want = HarnessWhenBusyQueue
		}
		if got, err := current.SessionChoice(choice); err != nil || got != want {
			t.Fatalf("session choice %q: %q, %v", choice, got, err)
		}
	}
	if _, err := current.SessionChoice("new"); !errors.Is(err, ErrHarnessBusyChoice) {
		t.Fatal("accepted the CLI spelling on the wire")
	}
}

// Reject ambiguous and composite changes before reaching the vault.
func TestHarnessParallelDefaultsRefusal(t *testing.T) {
	for _, input := range []string{
		`{"hedge":"on"}`, `{"when_busy":"auto"}`, `{"hedge":"auto","when_busy":"new"}`,
		`{"hedge":"on","when_busy":"queue","hedge":"off"}`,
		`{"hedge":"off","when_busy":"auto","remove":true}`,
		`{"hedge":"sometimes","when_busy":"auto"}`,
	} {
		var defaults HarnessParallelDefaults
		if json.Unmarshal([]byte(input), &defaults) == nil {
			t.Fatalf("accepted %s", input)
		}
	}
	for _, method := range HarnessInstructionsDaemonMethods(func(context.Context, *DaemonCall) bool { return false }) {
		if method.Name != HarnessDaemonMethodInstructionsSet {
			continue
		}
		const choices = `{"hedge":"on","when_busy":"auto"}`
		params := `{"vault":"` + NewId().String() + `","before":"a","text":"b","before_parallel":` + choices + `,"parallel":` + choices + `}`
		_, err := method.Handler(t.Context(), &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 42}, Sidecar: &Sidecar{}, Confirmed: true, Params: json.RawMessage(params)})
		if !errors.Is(err, errHarnessInstructionsDaemonParams) {
			t.Fatalf("mixed edit: %v", err)
		}
		return
	}
	t.Fatal("missing personal instructions method")
}
