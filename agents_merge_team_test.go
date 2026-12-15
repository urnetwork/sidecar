//go:build !ios_extension && !sidecar_http && !js

// An island merge's note against a Team broadcast, on the Team inbox fixture, which builds where the native Team does.
package sidecar

import (
	"strings"
	"testing"
)

// A Team broadcast lands in the Team's inbox, no island's: its answer carries no island note, where the member's own
// broadcast from the same device names the island.
func TestAgentsMergeIslandNoteLeavesATeamBroadcastOut(t *testing.T) {
	env := newTestAgentsCrossEnv(t)
	world := env.world
	team := &testAgentsTeamInbox{world: world, team: true}
	team.bind(env.a, world.laptop)
	env.a.args.CurrentStore = func() StorageStoreRef { return StorageStoreRef{Mode: StorageModeIsland, Name: "Pixel"} }
	tools, err := NewAgentsTools(&AgentsToolsArgs{Client: func() (*AgentsClient, error) { return env.a, nil }})
	if err != nil {
		t.Fatal(err)
	}
	note := (&AgentsIsland{Name: "Pixel"}).Note()
	toTeam, err := tools.Broadcast(world.ctx, (&testAgentsCaller{}).caller("alice"), &AgentBroadcastToolArgs{
		Scope: AgentFindScopeTeam, Body: "check the fixtures",
	})
	if err != nil || strings.Contains(toTeam.Text, "island") {
		t.Fatalf("a Team broadcast: %q, %v", toTeam.Text, err)
	}
	mine, err := tools.Broadcast(world.ctx, (&testAgentsCaller{}).caller("alice"), &AgentBroadcastToolArgs{Body: "check the fixtures"})
	if err != nil || !strings.HasSuffix(mine.Text, note) {
		t.Fatalf("the member's broadcast: %q, %v", mine.Text, err)
	}
}
