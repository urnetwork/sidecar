//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The secrets check of an agent's message that other people's agents read.

import (
	"bytes"
	"errors"
	"testing"
)

// An agent's message that other people's agents read is a shared write (DESIGN-COMPUTE §37.21's shared row): one with a
// value its person hides is refused before it is written or anyone is asked, and one to the person's own agents is theirs.
func TestAgentMessagesToOthersAreScanned(t *testing.T) {
	env := newTestAgentsCrossEnv(t)
	world := env.world
	hidden := "blue-harbor-4417"
	var scanErr error
	scan := func(text []byte) ([]RedactMatch, error) {
		if scanErr != nil {
			return nil, scanErr
		}
		if start := bytes.Index(text, []byte(hidden)); 0 <= start {
			return []RedactMatch{{Rule: "listed", Start: start, End: start + len(hidden)}}, nil
		}
		return nil, nil
	}
	tools := func(client *AgentsClient) *AgentsTools {
		made, err := NewAgentsTools(&AgentsToolsArgs{Client: func() (*AgentsClient, error) { return client, nil }, ScanSharedWrite: scan})
		if err != nil {
			t.Fatal(err)
		}
		return made
	}
	team := &testAgentsTeamInbox{world: world, team: true}
	team.bind(env.a, world.laptop)
	if _, err := env.a.EnsureTeamInbox(world.ctx); err != nil {
		t.Fatal(err)
	}
	opened, err := env.a.Send(world.ctx, &AgentSendArgs{From: "alice", ToAddress: env.bobAddress(), Body: "run the suite"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.b.IngestDeposits(world.ctx, &AgentIngestArgs{Agents: []AgentName{"bob"}}); err != nil {
		t.Fatal(err)
	}
	gate := &testAgentsGate{}
	clean, tainted := (&testAgentsCaller{}).caller("alice"), (&testAgentsCaller{tainted: true}).caller("alice")
	tainted.Authorize = gate.authorize
	broadcast := func(caller *AgentsToolCaller, scope string, subject string, body string) error {
		_, err := tools(env.a).Broadcast(world.ctx, caller, &AgentBroadcastToolArgs{Scope: scope, Subject: subject, Body: body})
		return err
	}
	reply := func(body string, refs ...*AgentToolRef) error {
		_, err := tools(env.b).Send(world.ctx, (&testAgentsCaller{}).caller("bob"), &AgentSendToolArgs{Thread: opened.Message.Thread.String(), Body: body, Refs: refs})
		return err
	}
	writes := world.writeCount
	for name, err := range map[string]error{
		"a Team broadcast":                broadcast(clean, AgentFindScopeTeam, "", "it stops at "+hidden),
		"a Team broadcast's subject":      broadcast(clean, AgentFindScopeTeam, hidden, "it stops"),
		"a tainted run's Team broadcast":  broadcast(tainted, AgentFindScopeTeam, "", "it stops at "+hidden),
		"a reply to another member's one": reply("it stops at " + hidden),
		"a reply's path":                  reply("read this", &AgentToolRef{Repo: agentCardIdText(opened.RepoId), Path: "notes/" + hidden + ".md"}),
	} {
		if !errors.Is(err, ErrAgentMessageSecret) {
			t.Errorf("%s: %v", name, err)
		}
	}
	scanErr = ErrSidecarStoreLocked
	if err := reply("it stops"); !errors.Is(err, ErrAgentMessageSecret) {
		t.Errorf("a reply no list read: %v", err)
	}
	if world.writeCount != writes || len(gate.presented) != 0 {
		t.Errorf("the refused messages wrote %d times and asked %d times", world.writeCount-writes, len(gate.presented))
	}
	// to the member's own agents, whatever the list says
	if err := broadcast(clean, AgentFindScopeMine, "", "it stops at "+hidden); err != nil {
		t.Errorf("a broadcast to the member's own agents: %v", err)
	}
	scanErr = nil
	if err := reply("it stops"); err != nil {
		t.Errorf("a plain reply: %v", err)
	}
	if err := broadcast(clean, AgentFindScopeTeam, "", "it stops"); err != nil {
		t.Errorf("a plain Team broadcast: %v", err)
	}
}
