//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// A run that goes on in the member's own enclave from a computer that runs ur (owner decision 1671; DESIGN-COMPUTE §7.10,
// §24.7): found and sent as from an app, over a link that ends with it. That the enclave starts the run is the end-to-end
// journey's (ENC-3).

package sidecar

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A device of the member's with their enclave studio, and how many links the enclave was given.
type testContinueWorld struct {
	core    *Sidecar
	devices *testSshDevices
	host    *sshEnclaveInstance
	link    *harnessContinueLink
	dials   atomic.Int32
}

func newTestContinueWorld(t *testing.T) *testContinueWorld {
	t.Helper()
	world := &testContinueWorld{}
	world.core, world.devices, world.host = newTestSshCommandCore(t)
	world.link = &harnessContinueLink{owner: world.core}
	flow := world.devices.server.flow
	world.devices.server.flow = func(ctx context.Context, conn net.Conn) (Id, AclSubject, error) {
		world.dials.Add(1)
		return flow(ctx, conn)
	}
	return world
}

// What the person confirmed of a run that is to go on in target.
func (self *testContinueWorld) plan(target SessionEnclaveTarget) SessionContinuePlan {
	return SessionContinuePlan{
		RunId: NewId(), NodeId: NewId(), EntryId: NewId(), AgentId: NewId(), WriterSidecarId: self.devices.net.sponsorDevice.sidecarId,
		Act: SessionContinueActContinue, Model: "local-gemma", NodeCount: 2, FlaggedCount: 1, Tainted: true,
		Enclave: &SessionEnclaveReview{Target: target, ConfirmationId: NewId()},
	}
}

// The links to other Harnesses that this device holds.
func (self *testContinueWorld) held(t *testing.T) int {
	t.Helper()
	component, err := sidecarComputeComponent[remoteHarnessComponent](self.core, remoteHarnessComponentName)
	if err != nil {
		t.Fatal(err)
	}
	table, ok := component.links.(*harnessManagementTable)
	if !ok {
		return 0
	}
	table.lock.Lock()
	defer table.lock.Unlock()
	return len(table.hosts)
}

// The enclave itself judges what a computer that runs ur sends it, as it judges an app's: this one is no enclave's Harness,
// so it answers with its own refusal, which no check before the link gives. The link ends with the answer, and it opened
// nothing for the computer's other callers.
func TestARunGoesOnInTheMembersEnclaveFromUr(t *testing.T) {
	for name, hosted := range map[string]bool{"an app": false, "a computer that runs ur": true} {
		t.Log(name)
		func() {
			world := newTestContinueWorld(t)
			if hosted {
				requireTestDaemonMemberScope(t, world.core, world.devices.net.member)
			}
			target, err := world.link.LocalTarget(t.Context(), "studio")
			if err != nil || target.EnclaveId != world.host.id || target.SidecarId != world.host.device || target.Name != "studio" ||
				target.Incarnation != world.host.incarnation || target.SponsorId != world.devices.net.member {
				t.Fatalf("%s: the enclave to go on in: %+v, %v", name, target, err)
			}
			if count := world.dials.Load(); count != 0 {
				t.Fatalf("%s: looking for the enclave gave it %d links", name, count)
			}
			started, err := world.link.SendContinuation(t.Context(), world.plan(target))
			if started != nil || !errors.Is(err, ErrSessionContinueRefused) {
				t.Fatalf("%s: the enclave's own answer: %+v, %v", name, started, err)
			}
			dials := world.dials.Load()
			if dials == 0 {
				t.Fatalf("%s: the enclave got no link", name)
			}
			if held := world.held(t); held != 0 {
				t.Errorf("%s: %d links are held after the answer", name, held)
			}
			if !hosted {
				return
			}
			for what, open := range map[string]func() error{
				"its management": func() error { _, err := world.core.ManageRemoteHarness(t.Context(), "enclave:studio"); return err },
				"a view of it":   func() error { _, err := world.core.OpenHarnessManagement(t.Context(), "enclave:studio"); return err },
				"a session in it": func() error {
					_, err := world.core.AttachRemoteHarness(t.Context(), "enclave:studio", NewId())
					return err
				},
			} {
				if err := open(); !errors.Is(err, ErrMemberTeamScopeRefused) {
					t.Errorf("%s from ur daemon: %v", what, err)
				}
			}
			if count := world.dials.Load(); count != dials {
				t.Errorf("the enclave got %d more links", count-dials)
			}
		}()
	}
}

// Nothing is sent to an enclave that isn't the member's, to another one than was confirmed, or from a device that was
// removed since the person confirmed.
func TestARunFromUrGoesOnInNoOtherEnclave(t *testing.T) {
	world := newTestContinueWorld(t)
	requireTestDaemonMemberScope(t, world.core, world.devices.net.member)
	if target, err := world.link.LocalTarget(t.Context(), "somebody-elses"); target != (SessionEnclaveTarget{}) || err == nil {
		t.Errorf("an enclave that the member's vault doesn't name: %+v, %v", target, err)
	}
	target, err := world.link.LocalTarget(t.Context(), "studio")
	if err != nil {
		t.Fatal(err)
	}
	refused := func(what string, target SessionEnclaveTarget) {
		t.Helper()
		if started, err := world.link.SendContinuation(t.Context(), world.plan(target)); started != nil || !errors.Is(err, ErrSessionContinueEnclave) {
			t.Errorf("%s: %+v, %v", what, started, err)
		}
	}
	for what, change := range map[string]func(*SessionEnclaveTarget){
		"another member's enclave":     func(target *SessionEnclaveTarget) { target.SponsorId = world.devices.net.ownerMemberId },
		"another device as studio":     func(target *SessionEnclaveTarget) { target.SidecarId = world.devices.desktop.sidecarId },
		"another start of the enclave": func(target *SessionEnclaveTarget) { target.Incarnation += 1 },
	} {
		other := target
		change(&other)
		refused(what, other)
	}
	network := world.devices.net
	network.mustPost(network.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		network.revocation(network.sponsorDevice, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	testFollowStatements(t, world.core, network)
	if target, err := world.link.LocalTarget(t.Context(), "studio"); target != (SessionEnclaveTarget{}) || !errors.Is(err, ErrSessionContinueEnclave) {
		t.Errorf("a removed device finds the enclave: %+v, %v", target, err)
	}
	refused("a removed device's confirmed run", target)
	if count := world.dials.Load(); count != 0 {
		t.Errorf("the enclaves got %d links", count)
	}
}

// Where the member's scope stands without a replica, the tool is still for a live run of this computer's own agents: a
// program that names none, one whose run is another's or has ended, and a run's own way past the tool send nothing.
func TestARunGoesOnFromUrForItsOwnAgentsAlone(t *testing.T) {
	world := newTestContinueWorld(t)
	requireTestDaemonMemberScope(t, world.core, world.devices.net.member)
	tool, arguments := &harnessContinueTool{owner: world.core}, []byte(`{"run":"`+NewId().String()+`","enclave":"studio"}`)
	if result, err := tool.Execute(t.Context(), "call", arguments, nil); result != nil || !errors.Is(err, ErrSessionContinueRefused) {
		t.Errorf("a program with no call: %+v, %v", result, err)
	}
	h := world.devices.agent.harness
	agent, other := testHarnessManageAgent(h, NewId(), NewId(), "planner", "fixture/example"), testHarnessManageAgent(h, NewId(), NewId(), "other", "fixture/example")
	ended := testHarnessManageAgent(h, NewId(), NewId(), "ended", "fixture/example")
	ended.closed = true
	scheduled := testHarnessManageAgent(h, NewId(), NewId(), "scheduled", "fixture/example")
	scheduled.run.scheduleRestricted = true
	for what, call := range map[string]*HarnessCall{
		"a program that names no agent":   {},
		"an agent under another's run":    {agent: agent, agentId: agent.id, run: other.run},
		"an agent that ended":             {agent: ended, agentId: ended.id, run: ended.run},
		"a scheduled run":                 {agent: scheduled, agentId: scheduled.id, run: scheduled.run},
		"a call under another agent's id": {agent: agent, agentId: other.id, run: agent.run},
	} {
		call.toolName, call.toolCallId, call.profile, call.tier = HarnessToolContinue, "call", HarnessProfileLocal, HarnessToolTierWrite
		if intent, err := tool.draft(t.Context(), call, arguments); intent != nil || !errors.Is(err, ErrSessionContinueRefused) {
			t.Errorf("%s: %+v, %v", what, intent, err)
		}
		if result, err := tool.Execute(harnessCallContext(t.Context(), call), "call", arguments, nil); result != nil || !errors.Is(err, ErrSessionEnclaveConfirm) {
			t.Errorf("%s, executed: %+v, %v", what, result, err)
		}
	}
	inRun := harnessCallContext(t.Context(), &HarnessCall{agent: agent, agentId: agent.id, run: agent.run})
	if target, err := world.link.LocalTarget(inRun, "studio"); target != (SessionEnclaveTarget{}) || !errors.Is(err, ErrSessionContinueEnclave) {
		t.Errorf("a run looks for the enclave by itself: %+v, %v", target, err)
	}
	target, err := world.link.LocalTarget(t.Context(), "studio")
	if err != nil {
		t.Fatal(err)
	}
	if started, err := world.link.SendContinuation(inRun, world.plan(target)); started != nil || !errors.Is(err, ErrSessionContinueEnclave) {
		t.Errorf("a run sends by itself: %+v, %v", started, err)
	}
	if count := world.dials.Load(); count != 0 {
		t.Errorf("the enclave got %d links", count)
	}
}
