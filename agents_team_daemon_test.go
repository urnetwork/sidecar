//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"errors"
	"testing"
)

func TestDaemonTeamBroadcastPreservesCallerConsent(t *testing.T) {
	env := newTestAgentsCrossEnv(t)
	world := env.world
	team := &testAgentsTeamInbox{world: world, team: true}
	team.bind(env.a, world.laptop)
	caller := &testDaemonAgentsCaller{}
	send := testDaemonAgentsMethod(t, caller.methods(env.a), DaemonMethodAgentsSend)
	params := &DaemonAgentsSendParams{Broadcast: true, Scope: AgentFindScopeTeam, Body: "Team fixture"}
	writes := world.writeCount
	if _, err := send.Handler(world.ctx, testDaemonAgentsCall(t, params, false, "")); !errors.Is(err, ErrDaemonAgentsUnconfirmed) ||
		team.createCount != 0 || world.writeCount != writes {
		t.Fatalf("unconfirmed Team broadcast: %v, %d creates, %d writes", err, team.createCount, world.writeCount-writes)
	}
	answer, err := send.Handler(world.ctx, testDaemonAgentsCall(t, params, true, ""))
	if err != nil {
		t.Fatal(err)
	}
	reply := answer.(*DaemonAgentsSendReply)
	if !reply.Person || reply.Repo != agentCardIdText(world.teamInbox) || team.createCount != 1 {
		t.Fatalf("confirmed Team broadcast: %+v", reply)
	}
	caller.underHarness = true
	writes = world.writeCount
	call := testDaemonAgentsCall(t, params, true, "alice")
	// a run's broadcast is scanned with its person's redactions first, and refused where they cannot be read
	call.Sidecar, _, _ = testPinSession(t, Id{7})
	if _, err := send.Handler(world.ctx, call); !errors.Is(err, ErrAgentSendOutward) ||
		team.createCount != 1 || world.writeCount != writes {
		t.Fatalf("terminal confirmation substituted for kind 24: %v, %d writes", err, world.writeCount-writes)
	}
}
