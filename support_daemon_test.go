//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

// The daemon's support methods, for a person and for an agent (support_daemon.go).

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

// The support methods over a Sidecar whose support client is a test world's: called by the ur that a harness's shell
// runs, or by the one that the person's shell does.
type testSupportDaemonWorld struct {
	*testSupportWorld
	sidecar *Sidecar
	methods map[string]*DaemonMethod
}

// The processes that call the support methods, the person's ur and an agent's.
const (
	testSupportPersonPid = 50
	testSupportAgentPid  = 40
)

// The support client behind a daemon's methods, each kept by its name.
func newTestSupportDaemonWorld(t *testing.T) *testSupportDaemonWorld {
	t.Helper()
	instance, _, _ := enrolledInstance(t)
	world := &testSupportDaemonWorld{testSupportWorld: newTestSupportWorld(t), sidecar: newTestStorageSidecar(t, instance, NewId()), methods: map[string]*DaemonMethod{}}
	processes := testProcessTable{}
	processes.add(10, 1, 100, "zsh")
	processes.add(20, 10, 200, "claude")
	processes.add(30, 20, 300, "bash")
	processes.add(testSupportAgentPid, 30, 400, "ur")
	processes.add(testSupportPersonPid, 10, 500, "ur")
	world.sidecar.settings.Ingest.Processes = processes
	world.sidecar.compute.Store(&sidecarComputeComponents{entries: []*sidecarComputeEntry{
		{registration: &sidecarComputeRegistration{name: supportComponentName}, component: world.client},
	}})
	for _, method := range DaemonSupportConversationMethods() {
		world.methods[method.Name] = method
	}
	return world
}

// Calls method as the person, or as agent's harness where agent is named.
func (self *testSupportDaemonWorld) call(method string, agent string, params *DaemonSupportParams) (any, error) {
	self.t.Helper()
	encoded, err := json.Marshal(params)
	if err != nil {
		self.t.Fatal(err)
	}
	call := &DaemonCall{
		Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: testSupportPersonPid}, Params: encoded, NetworkId: testNetworkId, Sidecar: self.sidecar, Confirmed: true,
	}
	if agent != "" {
		call.Hello.PeerPid = testSupportAgentPid
		call.Agent = &SidecarAgent{Label: agent}
	}
	return self.methods[method].Handler(context.Background(), call)
}

// support.watch from an agent's harness answers that agent's items alone, however far back it asks, and reads a reply in
// the agent's name: the person's item stays unread for the person, whose own watch still hears both.
func TestSupportWatchFromAHarnessKeepsThePersonsItems(t *testing.T) {
	world := newTestSupportDaemonWorld(t)
	if err := world.client.changeState(func(state *supportState) error {
		for _, item := range []*supportItem{{Entry: "100001"}, {Entry: "100002", Agents: []string{"release-bot"}}} {
			item.Messages = []*supportItemMessage{{Seq: 1, Text: "a question"}, {Seq: 2, Text: "the reply on " + item.Entry, Reply: true}}
			state.Items = append(state.Items, item)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	world.client.notify(&SupportUpdate{Product: SupportProductUrnetwork, Entry: "100001", Seq: 2, Type: "note"})
	world.client.notify(&SupportUpdate{Product: SupportProductUrnetwork, Entry: "100002", Seq: 2, Type: "note", Agents: []string{"release-bot"}})
	unread := func(entry string, reader string) bool {
		t.Helper()
		state, err := world.client.loadState()
		if err != nil {
			t.Fatal(err)
		}
		return state.item(entry).ReadThrough[reader] < 2
	}
	watch := func(agent string) []*DaemonSupportWatchLine {
		t.Helper()
		answer, err := world.call(DaemonMethodSupportWatch, agent, &DaemonSupportParams{Revision: supportFirstRevision, Notes: true})
		if err != nil {
			t.Fatal(err)
		}
		return answer.(*DaemonSupportWatchReply).Updates
	}
	if lines := watch("release-bot"); len(lines) != 1 || lines[0].Update.Entry != "100002" || lines[0].Note != "the reply on 100002" {
		t.Fatalf("the agent's watch answered %d lines: %+v", len(lines), lines)
	}
	if !unread("100001", "") || !unread("100002", "") || unread("100002", "release-bot") {
		t.Fatal("the agent's watch read in the person's name")
	}
	if lines := watch(""); len(lines) != 2 || lines[0].Note != "the reply on 100001" || lines[1].Note != "the reply on 100002" {
		t.Fatalf("the person's watch answered %d lines: %+v", len(lines), lines)
	}
	if unread("100001", "") || unread("100002", "") {
		t.Fatal("the person's watch left the replies unread")
	}
}

// A person's vault that is slow to answer a read and takes a change.
type testSupportLatePerson struct {
	*testSupportPerson
}

// See SupportPersonSource.
func (self *testSupportLatePerson) SupportPerson(ctx context.Context) (*SupportPersonKey, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// support.set changes the switch the person named in the key their vault holds: one they turned off on another device
// stays off, though this device last read it on and the vault does not answer it now.
func TestSupportSetLeavesTheSwitchItDoesNotName(t *testing.T) {
	world := newTestSupportDaemonWorld(t)
	world.client.settings.PersonKeyWait, world.client.settings.PersonKeyTimeout = time.Millisecond, time.Minute
	world.client.clock = &testSupportDueClock{supportLogTestClock: world.clock}
	person := &testSupportPerson{key: &SupportPersonKey{Agents: false, AgentLogs: true}}
	sources := *world.client.currentSources().SupportSources
	sources.Person = &testSupportLatePerson{testSupportPerson: person}
	world.client.SetSources(&sources)
	if key, err := world.client.PersonKey(); err != nil || !key.Agents {
		t.Fatalf("this device last read %+v, %v", key, err)
	}
	answer, err := world.call(DaemonMethodSupportSet, "", &DaemonSupportParams{AgentLogs: "off"})
	if err != nil {
		t.Fatal(err)
	}
	if key := answer.(*SupportPersonKey); *key != (SupportPersonKey{}) {
		t.Fatalf("support.set answered %+v", key)
	}
	if held, err := person.SupportPerson(context.Background()); err != nil || *held != (SupportPersonKey{}) {
		t.Fatalf("the vault holds %+v, %v", held, err)
	}
	if state, err := world.client.loadState(); err != nil || *state.PersonKey != (SupportPersonKey{}) {
		t.Fatalf("this device keeps %+v, %v", state, err)
	}
	if _, err := world.call(DaemonMethodSupportSet, "", &DaemonSupportParams{Agents: "maybe"}); err == nil {
		t.Fatal("support.set took a switch that is neither on nor off")
	}
}
