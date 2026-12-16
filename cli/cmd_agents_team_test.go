package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestAgentsBroadcastTeamConfirmsTheSelectedAudience(t *testing.T) {
	fake, cli, _, stderr := testUrAgentsWorld(t, false)
	tty := &testTty{lines: []string{"yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := testUrRun(cli, "agents", "broadcast", "--team", "Team fixture"); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	calls := fake.callsOf(sidecar.DaemonMethodAgentsSend)
	params := &sidecar.DaemonAgentsSendParams{}
	if len(calls) != 1 || !calls[0].confirmed || json.Unmarshal(calls[0].params, params) != nil || !params.Broadcast ||
		params.Scope != sidecar.AgentFindScopeTeam || !strings.Contains(tty.written.String(), "every agent on this Team") {
		t.Fatalf("Team broadcast: %+v, params %+v, prompt %q", calls, params, tty.written.String())
	}
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"no"}}, nil }
	if code := testUrRun(cli, "agents", "broadcast", "Team fixture", "--team"); code == urExitOk || len(fake.callsOf(sidecar.DaemonMethodAgentsSend)) != 1 {
		t.Fatal("a declined Team broadcast reached the daemon")
	}
}
