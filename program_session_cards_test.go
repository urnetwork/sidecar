//go:build !ios_extension && !sidecar_http && !js

// The card a registration writes names its agent's program (DESIGN-COMPUTE §29.5; PROG-M13-03 (6), (7)): a Harness
// session's agent and the child it launches name it through the sidecar skill, read on another device of the member;
// an agent of a Harness that records no programs, and one an external harness registers through MCP, name none, and no
// item a harness's request carried names one.

package sidecar

import (
	"errors"
	"testing"
)

// A new session's agent and its launched child carry the session's program onto their cards through the sidecar skill,
// which another of the member's devices reads; an agent of a Harness that records no programs names none.
func TestHarnessCardsNameTheirProgram(t *testing.T) {
	env := newTestAgentToolsEnv(t)
	ctx := env.world.ctx
	world := newTestAgentsHarness(t, env.laptop)
	world.harness.programs = &testHarnessPrograms{}
	lead, err := world.harness.NewAgent(ctx, &HarnessAgentSpec{Name: "lead", Model: harnessTestModel})
	if err != nil {
		t.Fatal(err)
	}
	program := lead.(*harnessAgent).spec.Program
	if program == nil || *program == (Id{}) {
		t.Fatal("a new session's agent took no program")
	}
	child, err := world.harness.Launch(ctx, lead.Id(), &HarnessLaunchSpec{Name: "helper", Model: harnessTestModel})
	if err != nil {
		t.Fatal(err)
	}
	for _, agent := range []HarnessAgent{lead, child} {
		view, err := env.phone.Card(ctx, AgentName(agent.Name()))
		if err != nil || view.Card.Program != *program {
			t.Fatalf("%s's card on another device: %+v, %v", agent.Name(), view, err)
		}
	}

	plain := newTestAgentsHarness(t, env.cloud)
	agent, err := plain.harness.NewAgent(ctx, &HarnessAgentSpec{Name: "plain", Model: harnessTestModel})
	if err != nil {
		t.Fatal(err)
	}
	if view, err := env.phone.Card(ctx, AgentName(agent.Name())); err != nil || view.Card.Program != (Id{}) {
		t.Fatalf("the card of a Harness that records no programs: %+v, %v", view, err)
	}
}

// An external harness's agent belongs to no program (§29.5): registered through MCP's agent_register, or by a write
// of a session with no agent, its card names none; and the journal refuses a program on an item a harness's request
// carried, the gateway's, as on any node but a native run's root.
func TestGatewayAndMcpSessionsHaveNoProgram(t *testing.T) {
	env := newTestAgentToolsEnv(t)
	ctx := env.world.ctx
	session := &testAgentsCaller{}
	answer, err := env.tools.Register(ctx, session.caller(""), &AgentRegisterToolArgs{Name: "reviewer"})
	if err != nil {
		t.Fatal(err)
	}
	bare := session.caller("")
	bare.DefaultName = "auditor"
	if _, err := env.tools.Summary(ctx, bare, &AgentSummaryToolArgs{Text: "## Completed\n- nothing yet"}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []AgentName{AgentName(answer.Data.(*AgentRegisterToolResult).Name), "auditor"} {
		if view, err := env.phone.Card(ctx, name); err != nil || view.Card.Program != (Id{}) {
			t.Fatalf("%s's card: %+v, %v", name, view, err)
		}
	}

	program, zero := NewId(), Id{}
	item := []byte(`{"role":"user","content":"a harness's prompt"}`)
	if err := (&SessionNode{Key: "root", Type: SessionNodeMessage, Item: item, ProgramId: &program}).check(); err != nil {
		t.Fatalf("a native root naming its program: %v", err)
	}
	for _, node := range []*SessionNode{
		{Key: "gateway", Type: SessionNodeMessage, Item: item, FromHarness: true, ProgramId: &program},
		{Key: "later", ParentKey: "root", Type: SessionNodeMessage, Item: item, ProgramId: &program},
		{Key: "zero", Type: SessionNodeMessage, Item: item, ProgramId: &zero},
	} {
		if err := node.check(); !errors.Is(err, ErrSessionNodeRefused) {
			t.Errorf("node %s naming a program: %v", node.Key, err)
		}
	}
}
