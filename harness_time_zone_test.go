//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A network of a test that has a time zone.
type harnessTestZonedNetwork struct {
	*harnessTestNetwork
	zone *TimeZone
}

func (self *harnessTestZonedNetwork) timeZone() *TimeZone { return self.zone }

// An evening in America is the next day in UTC. The note says the network's evening, and whose zone it is.
func TestTheNoteOfAPromptHasTheNetworksTime(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil)
	world.clock.stateLock.Lock()
	world.clock.now = time.Date(2026, 12, 30, 3, 0, 0, 0, time.UTC)
	world.clock.stateLock.Unlock()
	networks := testTimeZone(t, "America/Chicago")
	devices := &TimeZone{Location: networks.Location, Name: networks.Name}
	for zone, want := range map[*TimeZone]string{
		networks:                      "Local time 2026-12-29T21:00:00-06:00, America/Chicago, the network's time zone\n",
		devices:                       "Local time 2026-12-29T21:00:00-06:00, America/Chicago, this device's own time zone\n",
		{Location: networks.Location}: "Local time 2026-12-29T21:00:00-06:00, this device's own time zone\n",
	} {
		world.harness.network = &harnessTestZonedNetwork{harnessTestNetwork: newHarnessTestNetwork(), zone: zone}
		snapshot := world.harness.situationSnapshot(t.Context(), agent.Id(), agent.Run().Id())
		if note := snapshot.render(agent.Id(), agent.Run().Id(), nil, harnessSituationTestTokens); !strings.Contains(note, "\n"+want) {
			t.Errorf("the note is %q, without %q", note, want)
		}
	}
}

// ur_bash gives its script the network's zone, and what was done before a call is told by the network's clocks.
func TestAScriptAndAnAnswerHaveTheNetworksZone(t *testing.T) {
	shell, network, _ := newTestHarnessShell()
	zone := testTimeZone(t, "America/Chicago")
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{HarnessToolUrBash: shell.spec()},
		&HarnessArgs{Network: &harnessTestZonedNetwork{harnessTestNetwork: network, zone: zone}})
	agent := world.agent(t, nil).(*harnessAgent)
	world.router.script(harnessToolsCall(shellCall("s", "cd /evs")), harnessTextCall("Done."))
	harnessPromptIdle(t, agent, "look")
	harnessAwaitIdle(t, agent)
	shell.stateLock.Lock()
	defer shell.stateLock.Unlock()
	if shell.lastScript == nil || shell.lastScript.Zone != zone {
		t.Fatalf("the script is %+v", shell.lastScript)
	}
	call := agent.newLoopCall(agent.run, &HarnessPiToolCall{Id: "c", Name: HarnessToolUrBash})
	call.noteUse(&SidecarOutcome{State: ApprovalOutcomeDone, RecordedTime: time.Date(2026, 12, 30, 3, 0, 0, 0, time.UTC)})
	if note := call.usedBeforeNote(); !strings.Contains(note, "already done at 2026-12-29T21:00:00-06:00,") {
		t.Errorf("a call that was done before says %q", note)
	}
}

// Cards and messages keep UTC. What the agents tools answer has the network's hours.
func TestTheAgentsToolsAnswerInTheNetworksTime(t *testing.T) {
	zone := testTimeZone(t, "America/Chicago")
	tools := &AgentsTools{args: &AgentsToolsArgs{
		Places: func(context.Context) *EvsPlaces { return NewEvsPlaces(&EvsPlacesArgs{}) },
		Zone:   func() *TimeZone { return zone },
	}}
	const utc, want = "2026-12-30T03:00:00Z", "2026-12-29T21:00:00-06:00"
	kept := &AgentListEntry{Started: utc, Updated: utc, Deadline: utc}
	if shown := tools.shown(t.Context(), &AgentsToolAnswer{Data: &AgentList{Agents: []*AgentListEntry{kept}}}).Data.(*AgentList).Agents[0]; shown.Started != want ||
		shown.Updated != want || shown.Deadline != want || shown.Retired != "" || kept.Started != utc {
		t.Errorf("an agent is %+v, kept as %+v", shown, kept)
	}
	inbox := &AgentInboxResult{Messages: []*AgentInboxMessage{{Created: utc}}}
	if shown := tools.shown(t.Context(), &AgentsToolAnswer{Data: inbox}).Data.(*AgentInboxResult).Messages[0]; shown.Created != want {
		t.Errorf("a message is %+v", shown)
	}
}
