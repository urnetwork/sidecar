//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"
)

// The support methods over a Sidecar whose support client is a test world's: called by a harness's process, as one with
// no readable ancestry counts, or by the person's.
type testSupportDaemonWorld struct {
	*testSupportWorld
	sidecar *Sidecar
	methods map[string]*DaemonMethod
}

func newTestSupportDaemonWorld(t *testing.T) *testSupportDaemonWorld {
	t.Helper()
	instance, _, _ := enrolledInstance(t)
	world := &testSupportDaemonWorld{testSupportWorld: newTestSupportWorld(t), sidecar: newTestStorageSidecar(t, instance, NewId()), methods: map[string]*DaemonMethod{}}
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
		Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: int64(os.Getpid())}, Params: encoded, NetworkId: testNetworkId, Sidecar: self.sidecar, Confirmed: true,
	}
	if agent != "" {
		call.Hello.PeerPid = 0
		call.Agent = &SidecarAgent{Label: agent}
	}
	return self.methods[method].Handler(context.Background(), call)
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
