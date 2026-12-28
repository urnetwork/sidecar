//go:build !js && !android && !sidecar_http && !ios_extension && !ios && !sdk_mobile_bind

// A private value given with the computer's own unlock (human_unlock.go), over a synthetic enrolled member whose device
// holds no presence key.
package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The dialog and the queue of a device with no presence key, whose computer's unlock is asked for at desk.
type testHumanUnlockWorld struct {
	*testDaemonHumanWorld
	approver *testApproverWorld
	unlock   *testPersonUnlock
	desk     *PersonUnlockDesk
	policy   *AclLocalPolicy
}

func newTestHumanUnlockWorld(t *testing.T) *testHumanUnlockWorld {
	t.Helper()
	_, approver, request := newTestHumanDevice(t)
	request.AgentName, request.DeviceName = "build-helper", "dana-laptop"
	approver.authority.stateLock.Lock()
	approver.authority.liveKeys = nil
	approver.authority.stateLock.Unlock()
	instance, _, _ := enrolledInstance(t)
	approver.sidecar.instance = instance
	world := &testHumanUnlockWorld{
		testDaemonHumanWorld: &testDaemonHumanWorld{
			t: t, sidecar: approver.sidecar, authority: approver.authority, request: request, methods: map[string]*DaemonMethod{},
		},
		approver: approver, unlock: &testPersonUnlock{prompts: make(chan *testPersonPrompt, 1)}, policy: &AclLocalPolicy{unlockDefault: true},
	}
	world.desk = NewPersonUnlockDesk(world.unlock, nil, nil)
	world.setPolicy(world.policy)
	world.inputs = NewDaemonHumanInputs(&DaemonHumanInputsArgs{Unlock: func() *PersonUnlockDesk { return world.desk }, Clock: world.sidecar.clock})
	world.sidecar.host = &testDaemonHumanHost{SidecarHost: world.sidecar.host, inputs: world.inputs}
	world.device = newDaemonHumanDevice(world.inputs, world.sidecar)
	for _, method := range DaemonHumanInputMethods(func(context.Context, *DaemonCall) bool { return world.ancestor }) {
		world.methods[method.Name] = method
	}
	return world
}

// The access policy that the device follows.
func (self *testHumanUnlockWorld) setPolicy(policy *AclLocalPolicy) {
	self.sidecar.configFollower.Store(&SidecarConfigFollower{
		sidecar: self.sidecar, state: NewMonitorValue(SidecarConfigFollowerStanding),
		aclFollower: &AclFollower{localInstalled: NewMonitorValue(policy)},
	})
}

// Submits value for shown while the person answers the unlock's prompt with answer.
func (self *testHumanUnlockWorld) submitUnlocking(shown *HumanInputRequest, value string, answer error) (*DaemonHumanSubmitted, *testPersonPrompt) {
	self.t.Helper()
	reply, done := &DaemonHumanSubmitted{}, make(chan error, 1)
	go func() {
		params := &DaemonHumanSubmitParams{Shown: *shown, Values: [][]byte{[]byte(value)}, Uses: []string{""}}
		done <- self.call(HumanInputsMethodSubmit, params, reply, nil)
	}()
	var prompt *testPersonPrompt
	select {
	case prompt = <-self.unlock.prompts:
		prompt.answer <- answer
	case err := <-done:
		self.t.Fatalf("the submit ended with no prompt: %+v, %v", reply, err)
	}
	if err := <-done; err != nil {
		self.t.Fatal(err)
	}
	return reply, prompt
}

// One answer, one unlock whose words name the value, where it goes and who asks, and a proof that is good once. The
// dialog offers no use that lasts, and an answer that asks for one is none.
func TestHumanUnlockGivesOneValueOnce(t *testing.T) {
	const value = "synthetic-unlocked-answer"
	world := newTestHumanUnlockWorld(t)
	if !world.device.HumanInputReady() {
		t.Fatal("a computer whose unlock confirms cannot ask")
	}
	results := world.prompt(t.Context())
	waiting, cursor := world.waiting("")
	shown := waiting.Shown()
	if !shown.Once || shown.CanSave(shown.Fields[0]) || shown.CanUseForRun(shown.Fields[0]) {
		t.Fatalf("the dialog offers a use that lasts: %+v", shown)
	}
	for _, use := range []string{HumanInputUseRun, HumanInputSave} {
		params := &DaemonHumanSubmitParams{Shown: *shown, Values: [][]byte{[]byte(value)}, Uses: []string{use}}
		if err := world.call(HumanInputsMethodSubmit, params, &DaemonHumanSubmitted{}, nil); !errors.Is(err, ErrHumanInputField) {
			t.Fatalf("an answer for %q: %v", use, err)
		}
	}
	reply, _ := world.submitUnlocking(shown, value, &PersonUnlockRefusal{Reason: PersonUnlockDeclined})
	if reply.Outcome != HumanInputUnverified || reply.Refused != PersonUnlockDeclined {
		t.Fatalf("a no to the unlock ended %+v", reply)
	}
	waiting, _ = world.waiting(cursor)
	reply, prompt := world.submitUnlocking(waiting.Shown(), value, nil)
	if reply.Outcome != HumanInputSubmitted || reply.Refused != "" {
		t.Fatalf("the submit ended %+v", reply)
	}
	const words = "give the private value \"test\" to https://demo.example:443, for one use, for the agent \"build-helper\" on this computer"
	if prompt.Words() != words {
		t.Fatalf("the prompt says %q", prompt.Words())
	}
	result := <-results
	if result.err != nil || !result.answer.once || string(result.answer.Values[0]) != value {
		t.Fatalf("the call was given %v, %v", result.answer, result.err)
	}
	transcript, err := world.request.Approval(result.answer.Uses)
	if err != nil {
		t.Fatal(err)
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(result.answer.Proof, signed); err != nil || signed.GetWebauthn() != nil || signed.GetBody()[0] != humanInputUnlockVersion {
		t.Fatalf("the proof is a presence key's: %v, %v", signed, err)
	}
	if err := world.device.Verify(t.Context(), result.answer.DeviceId, transcript, result.answer.Proof); err != nil {
		t.Fatal(err)
	}
	if world.device.Verify(t.Context(), result.answer.DeviceId, transcript, result.answer.Proof) == nil {
		t.Fatal("a proof verified twice")
	}
}

// What an unlock doesn't confirm: a network that takes no approval by one, a computer that has none, a device on which the
// person has a presence key, and more than one value.
func TestHumanUnlockConfirmsNothingElse(t *testing.T) {
	refused := func(name string, world *testHumanUnlockWorld) {
		t.Helper()
		select {
		case result := <-world.prompt(t.Context()):
			if !errors.Is(result.err, ErrHumanInputNotHere) {
				t.Errorf("%s: %v", name, result.err)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("%s: the person was asked", name)
		}
	}
	for name, change := range map[string]func(world *testHumanUnlockWorld){
		"a policy without unlock":  func(world *testHumanUnlockWorld) { world.setPolicy(&AclLocalPolicy{HasDocument: true}) },
		"a policy that isn't read": func(world *testHumanUnlockWorld) { world.setPolicy(nil) },
		"a rule of its own": func(world *testHumanUnlockWorld) {
			world.setPolicy(&AclLocalPolicy{HasDocument: true, Requests: []AclLocalRequest{{RuleId: NewId(), AdmitsUnlock: true}}})
		},
		"no unlock": func(world *testHumanUnlockWorld) { world.desk = nil },
		"a presence key": func(world *testHumanUnlockWorld) {
			addTestPresenceKey(t, world.authority)
			world.authority.stateLock.Lock()
			defer world.authority.stateLock.Unlock()
			world.authority.liveKeys[len(world.authority.liveKeys)-1].MemberId = world.approver.memberId.Bytes()
		},
	} {
		world := newTestHumanUnlockWorld(t)
		change(world)
		if world.device.HumanInputReady() {
			t.Errorf("%s: the computer says that it can ask", name)
		}
		if name != "a presence key" {
			refused(name, world)
		}
	}
	world := newTestHumanUnlockWorld(t)
	world.request.Fields = append(slices.Clone(world.request.Fields), HumanInputField{Kind: "text", Label: "another"})
	refused("two values", world)
}

// The policy that ends the unlock while the prompt stands, or before the call takes the value, ends the answer too.
func TestHumanUnlockEndsWithThePolicy(t *testing.T) {
	world := newTestHumanUnlockWorld(t)
	results := world.prompt(t.Context())
	waiting, _ := world.waiting("")
	done := make(chan *DaemonHumanSubmitted, 1)
	go func() {
		reply := &DaemonHumanSubmitted{}
		params := &DaemonHumanSubmitParams{Shown: *waiting.Shown(), Values: [][]byte{[]byte("synthetic")}, Uses: []string{""}}
		if err := world.call(HumanInputsMethodSubmit, params, reply, nil); err != nil {
			t.Error(err)
		}
		done <- reply
	}()
	prompt := <-world.unlock.prompts
	world.setPolicy(&AclLocalPolicy{HasDocument: true})
	prompt.answer <- nil
	if reply := <-done; reply.Outcome == HumanInputSubmitted {
		t.Fatalf("a value was sent against the policy: %+v", reply)
	}
	if result := <-results; result.err == nil {
		t.Fatal("the call has a value against the policy")
	}

	world = newTestHumanUnlockWorld(t)
	results = world.prompt(t.Context())
	waiting, _ = world.waiting("")
	world.submitUnlocking(waiting.Shown(), "synthetic", nil)
	result := <-results
	if result.err != nil {
		t.Fatal(result.err)
	}
	transcript, err := world.request.Approval(result.answer.Uses)
	if err != nil {
		t.Fatal(err)
	}
	world.setPolicy(&AclLocalPolicy{HasDocument: true})
	if world.device.Verify(t.Context(), result.answer.DeviceId, transcript, result.answer.Proof) == nil {
		t.Fatal("a proof verified against the policy")
	}
}

// A device that says of each answer whether an unlock confirmed it.
type testHumanOnceHost struct {
	*testHumanHost
	once bool
}

func (self *testHumanOnceHost) Prompt(ctx context.Context, request *HumanInputRequest) (*HumanInputAnswer, error) {
	answer, err := self.testHumanHost.Prompt(ctx, request)
	if err == nil {
		answer.once = self.once
	}
	return answer, err
}

// A run holds nothing of an answer that an unlock confirmed, a saved value's included: the next call asks again.
func TestHumanUnlockHoldsNothingForTheRun(t *testing.T) {
	destination := HumanDestination{Origin: "https://demo.example:443", ConnectionId: NewId()}
	field := HumanInputField{Label: "Registry", Saved: true}
	for _, once := range []bool{false, true} {
		host := &testHumanOnceHost{testHumanHost: &testHumanHost{}, once: once}
		settings := DefaultHumanInputSettings()
		settings.DeviceId, settings.Host = NewId(), host
		settings.Vault = &testHumanVault{destination: destination, name: field.Label, value: []byte("synthetic-saved")}
		input, err := NewHumanInput(settings)
		if err != nil {
			t.Fatal(err)
		}
		runId, asked := NewId(), 0
		for range 2 {
			values, err := input.resolve(t.Context(), HumanInputRequest{RunId: runId, Tool: "service_call", Destination: destination}, []HumanInputField{field})
			if err != nil {
				t.Fatal(err)
			}
			if string(values.byField[field]) != "synthetic-saved" {
				t.Errorf("the call was given %q", values.byField[field])
			}
			values.close()
			asked = host.calls
		}
		input.EndRun(runId)
		if once && asked != 2 || !once && asked != 1 {
			t.Errorf("confirmed for one call %v: the person was asked %d times", once, asked)
		}
	}
}
