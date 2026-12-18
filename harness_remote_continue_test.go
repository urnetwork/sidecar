//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"strings"
	"testing"
)

// Both peers rederive all fields except the old model's local availability.
func TestHarnessRemoteContinuationReview(t *testing.T) {
	review := &SessionEnclaveReview{Target: SessionEnclaveTarget{EnclaveId: NewEnclaveId(), SidecarId: NewId(), SponsorId: NewId(), Incarnation: 1, Name: "studio", Role: "agents", Egress: EnclaveEgressAuto}, ConfirmationId: NewId(), AgentName: "room"}
	plan := SessionContinuePlan{Enclave: review, RunId: NewId(), Act: SessionContinueActFork, NodeId: NewId(), EntryId: NewId(), WriterSidecarId: NewId(), AgentId: NewId(), Model: "reviewed", PreviousModelHere: true, NodeCount: 2, Tainted: true, FlaggedCount: 1}
	cmd, err := harnessContinuationCommand(plan)
	if err != nil || cmd.Origin != nil || len(cmd.fields) != 5 || !strings.HasPrefix(cmd.Id, "ur:continue:1:"+review.ConfirmationId.String()+":") {
		t.Fatalf("command %v %v", cmd, err)
	}
	data, err := cmd.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	decoded, _, err := ParseHarnessRpcCommand(data)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := harnessContinuationSpec(decoded); err == nil {
		t.Fatal("accepted a line without a carried person")
	}
	decoded.Origin = &HarnessOrigin{Kind: HarnessOriginPerson}
	spec, id, err := harnessContinuationSpec(decoded)
	if err != nil || id != review.ConfirmationId || spec.Name != review.AgentName || spec.RunId != plan.RunId || spec.At != plan.NodeId.String() || spec.Act != plan.Act || spec.Model != plan.Model {
		t.Fatalf("wrong selectors %v %v", spec, err)
	}
	plan.PreviousModelHere = false
	if other, err := harnessContinuationStamp(plan); err != nil || other != cmd.Id {
		t.Fatal("old catalog availability changed the reviewed continuation")
	}
	for i, edit := range []func(*SessionContinuePlan){
		func(p *SessionContinuePlan) { p.Enclave.Target.Incarnation++ },
		func(p *SessionContinuePlan) { p.Enclave.Target.ReachesListeners = true },
		func(p *SessionContinuePlan) { p.Enclave.Target.SponsorId = NewId() },
		func(p *SessionContinuePlan) { p.Enclave.AgentName += "x" },
		func(p *SessionContinuePlan) { p.Enclave.ConfirmationId = NewId() },
		func(p *SessionContinuePlan) { p.NodeId = NewId() },
		func(p *SessionContinuePlan) { p.EntryId = NewId() },
		func(p *SessionContinuePlan) { p.AgentId = NewId() },
		func(p *SessionContinuePlan) { p.Model += "x" },
		func(p *SessionContinuePlan) { p.Act = SessionContinueActContinue },
		func(p *SessionContinuePlan) { p.FlaggedCount-- },
		func(p *SessionContinuePlan) { p.Tainted = false },
		func(p *SessionContinuePlan) { p.Live = true },
		func(p *SessionContinuePlan) { p.LimitedUse = true },
	} {
		changed := plan
		copyReview := *review
		changed.Enclave = &copyReview
		edit(&changed)
		if stamp, err := harnessContinuationStamp(changed); err == nil && stamp == cmd.Id {
			t.Fatalf("substitution %d retained stamp", i)
		}
	}
	for _, stamp := range []string{"", "ur:continue:1:", strings.Replace(cmd.Id, ":1:", ":2:", 1), cmd.Id + "f", cmd.Id[:len(cmd.Id)-1] + "Z"} {
		decoded.Id = stamp
		if _, _, err := harnessContinuationSpec(decoded); err == nil {
			t.Fatal("accepted an invalid stamp")
		}
	}
	decoded.Id = cmd.Id
	agent, run := NewId(), NewId()
	decoded.Origin = &HarnessOrigin{Kind: HarnessOriginRun, AgentId: &agent, RunId: &run}
	if _, _, err := harnessContinuationSpec(decoded); err == nil {
		t.Fatal("accepted a run")
	}
	decoded.Origin = &HarnessOrigin{Kind: HarnessOriginPerson}
	if decoded.SetField("confirmation", id) != nil {
		t.Fatal("unable to inject legacy argument")
	}
	if _, _, err := harnessContinuationSpec(decoded); err == nil {
		t.Fatal("accepted approval in command fields")
	}
	if _, err := (&Harness{}).continuationReceiver(t.Context(), nil, NewId()); err == nil {
		t.Fatal("accepted an unverified host")
	}
}
