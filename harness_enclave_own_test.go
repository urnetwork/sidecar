//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// What an app does in the person's own cloud computers beside following a session there, from a computer that runs ur
// (owner decision 1682; DESIGN-COMPUTE §7.10): the agents there are listed, an agent here starts one there, a program is
// run there, and a question that waits there is answered here. Each has an app's approvals and limits, and none opens
// another device. Whose enclaves these are not is harness_enclave_link_test.go's.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An agent of this computer's own Harness that has a helper to start. None starts: what comes to an enclave is noted and
// refused.
type testEnclavePlanner struct {
	testRemoteChildParent
	came []string
}

func (self *testEnclaveLinkWorld) newPlanner(t *testing.T) *testEnclavePlanner {
	t.Helper()
	planner := &testEnclavePlanner{}
	planner.plan(t, self.core, self.devices.net.sponsorDevice.sidecarId)
	if err := planner.client.WriteStatus(t.Context(), &AgentStatusWrite{Name: AgentName(planner.parent.name), Status: &AgentStatus{
		State: AgentStateWorking, RunId: planner.parent.run.Id(), Activity: "planning", Updated: planner.cards.now(),
	}}); err != nil {
		t.Fatal(err)
	}
	remote, err := sidecarComputeComponent[remoteHarnessComponent](self.core, remoteHarnessComponentName)
	if err != nil {
		t.Fatal(err)
	}
	remote.current().launch = func(_ context.Context, _ *harnessAgent, target RemoteHarnessTarget) (*HarnessRemoteSession, error) {
		planner.came = append(planner.came, target.Name)
		return nil, ErrHarnessRpcRefused
	}
	return planner
}

// The agent's agent_launch with where.
func (self *testEnclavePlanner) launch(t *testing.T, where string) error {
	t.Helper()
	call := &HarnessCall{run: self.parent.run, agentId: self.parent.id, toolName: HarnessToolAgentLaunch}
	started, err := self.harness.launchOnRemote(harnessCallContext(t.Context(), call), self.parent, &HarnessLaunchSpec{
		Name: "helper", Model: harnessTestModel, Instructions: "Summarize this task", Where: where, Deadline: self.wrap,
	})
	if started != nil {
		t.Errorf("%s started %+v", where, started)
	}
	return err
}

// The person's list of the enclave of that name, "" for all of their harnesses, with the agents each has now.
func (self *testEnclaveLinkWorld) listLive(t *testing.T, client *DaemonClient, enclave string) (*RemoteHarnessList, error) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"enclave": enclave, "live": true})
	if err != nil {
		t.Fatal(err)
	}
	reply := &HarnessRemoteReply{}
	err = client.Call(t.Context(), HarnessDaemonMethodRemote, &HarnessRemoteParams{
		Network: self.devices.net.networkId.String(), Operation: "list", Body: body,
	}, true, reply)
	return reply.List, err
}

// The agents of the member's enclave are listed as it has them now, to ur harness ls and to an app attached to the daemon.
// Nobody is asked, no link outlasts the list, and no other device is asked for its agents.
func TestDaemonListsTheAgentsOfTheMembersEnclave(t *testing.T) {
	world := newTestEnclaveLinkWorld(t)
	client := dialTestDaemon(t, world.started, DaemonModeControl)
	for what, read := range map[string]func() (*RemoteHarnessList, error){
		"ur harness ls --enclave=studio --live": func() (*RemoteHarnessList, error) {
			return world.core.DaemonHarnessSnapshot(t.Context(), "studio", true)
		},
		"ur harness ls --live":  func() (*RemoteHarnessList, error) { return world.core.DaemonHarnessSnapshot(t.Context(), "", true) },
		"an app, for studio":    func() (*RemoteHarnessList, error) { return world.listLive(t, client, "studio") },
		"an app, for all there": func() (*RemoteHarnessList, error) { return world.listLive(t, client, "") },
	} {
		list, err := read()
		if err != nil {
			t.Errorf("%s: %v", what, err)
			continue
		}
		studio := 0
		for _, row := range list.Harnesses {
			if row.Id != "enclave:studio" {
				if row.Live {
					t.Errorf("%s asked %s for its agents", what, row.Id)
				}
				continue
			}
			studio += 1
			if !row.Live || len(row.Agents) != 1 || row.Agents[0].Id != world.devices.agent.id {
				t.Errorf("%s says of the enclave: %+v", what, row)
			}
		}
		if studio != 1 {
			t.Errorf("%s has the enclave %d times", what, studio)
		}
	}
	if opened, _ := world.record.counts(); opened != 0 || world.person.askedCount() != 0 {
		t.Errorf("%d links were opened for the person, who was asked %d times", opened, world.person.askedCount())
	}
	component, err := sidecarComputeComponent[remoteHarnessComponent](world.core, remoteHarnessComponentName)
	if err != nil {
		t.Fatal(err)
	}
	table := component.links.(*harnessManagementTable)
	table.lock.Lock()
	defer table.lock.Unlock()
	if len(table.hosts) != 0 {
		t.Errorf("%d links outlasted the lists", len(table.hosts))
	}
}

// An agent on a computer that runs ur lists the member's own enclaves and what runs there, and is told that no other
// device is listed. None of those is named or probed, and none by its name is a target.
func TestDaemonAgentsListTheMembersEnclavesAlone(t *testing.T) {
	core, net := testRemoteHarnessController(t)
	core.settings, core.networkId = testDefaultSettings(), &net.networkId
	desktop := net.admitRemoteHarnessDevice("desktop")
	net.registerRemoteHarnessKey(desktop, "desktop", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	enclaveId, incarnation := NewEnclaveId(), net.incarnation("studio incarnation 1")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, net.member, enclaveId))
	asked := []string{}
	detach, err := core.InstallRemoteHarnessHost(RemoteHarnessHost{
		Enclaves: func(context.Context, Id) ([]RemoteHarnessEnclave, error) {
			return []RemoteHarnessEnclave{{Name: "studio", EnclaveId: enclaveId, SidecarId: incarnation.sidecarId, Incarnation: 1, State: "running"}}, nil
		},
		Observe: func(_ context.Context, target RemoteHarnessTarget) (*RemoteHarnessObservation, error) {
			asked = append(asked, target.Name)
			return &RemoteHarnessObservation{Allowed: true, Answered: true}, nil
		},
		ListAgents: func(_ context.Context, target RemoteHarnessTarget) ([]HarnessManageAgent, error) {
			asked = append(asked, target.Name)
			return []HarnessManageAgent{{Name: "builder", Id: NewId(), Model: "fixture/example", Status: AgentStateWaiting}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(detach)
	requireTestDaemonMemberScope(t, core, net.member)
	tool := &harnessListTool{sidecar: core}
	ctx := harnessCallContext(t.Context(), &HarnessCall{run: &HarnessRun{}, profile: HarnessProfileLocal, toolName: HarnessToolList})
	for arguments, whole := range map[string]bool{`{"live":true}`: true, `{"enclave":"studio","live":true}`: false} {
		result, err := tool.Execute(ctx, "list", []byte(arguments), nil)
		if err != nil || !strings.Contains(result.Text, "enclave studio") || !strings.Contains(result.Text, "name: builder") ||
			strings.Contains(result.Text, "device desktop") || strings.Contains(result.Text, "not listed on this computer") != whole {
			t.Errorf("%s: %+v, %v", arguments, result, err)
		}
	}
	if result, err := tool.Execute(ctx, "list", []byte(`{"enclave":"theirs","live":true}`), nil); result != nil || !errors.Is(err, ErrRemoteHarnessUnavailable) {
		t.Errorf("an enclave that is not the member's: %+v, %v", result, err)
	}
	if _, targets, _, err := core.remoteHarnessTargets(t.Context(), "device:"+desktop.sidecarId.String()); targets != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Errorf("a device by its name: %v, %v", targets, err)
	}
	if slices.ContainsFunc(asked, func(name string) bool { return name != "enclave:studio" }) {
		t.Errorf("asked %v", asked)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		net.revocation(net.sponsorDevice, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	if result, err := tool.Execute(ctx, "list", []byte(`{"live":true}`), nil); result != nil || err == nil {
		t.Errorf("a removed computer's agent lists %+v, %v", result, err)
	}
}

// An agent of this computer's own starts one in the member's enclave. A tainted run's start asks for the person's approval
// first, a run under a schedule, which nobody attends, has none to ask with, and neither gets round it. A connected
// harness's agent and its helper start none, and no agent starts one on another device.
func TestDaemonAgentsStartAgentsInTheMembersEnclave(t *testing.T) {
	world := newTestEnclaveLinkWorld(t)
	planner := world.newPlanner(t)
	agent := planner.parent
	refused := func(what string, where string) {
		t.Helper()
		if err := planner.launch(t, where); err == nil || len(planner.came) != 0 {
			t.Errorf("%s: %v came there, %v", what, planner.came, err)
		}
		planner.came = nil
	}
	err := planner.launch(t, "enclave:studio")
	if !slices.Equal(planner.came, []string{"enclave:studio"}) {
		t.Fatalf("%v came to the enclave, %v:\n%s", planner.came, err, planner.log.all())
	}
	planner.came = nil

	refused("another device", "device:"+world.devices.desktop.sidecarId.String())
	refused("an enclave with no name", "enclave:")
	agent.sessionElsewhere = true
	refused("a connected harness's helper", "enclave:studio")
	agent.sessionElsewhere, agent.driver = false, &testDaemonLinkDriver{}
	refused("a connected harness's own agent", "enclave:studio")
	agent.driver = nil
	func() {
		agent.stateLock.Lock()
		defer agent.stateLock.Unlock()
		agent.guests = []harnessGuest{{Agent: agent.id, LimitNanoUsd: 1}}
	}()
	refused("work for a guest", "enclave:studio")
	func() {
		agent.stateLock.Lock()
		defer agent.stateLock.Unlock()
		agent.guests = nil
	}()
	agent.run.scheduleRestricted = true
	refused("a scheduled run", "enclave:studio")
	agent.run.scheduleRestricted = false

	gate := &testAccessGate{err: ErrSidecarGateDenied}
	agent.run.gate = gate
	if err := agent.run.Taint(t.Context(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	refused("a tainted run without the person's yes", "enclave:studio")
	if len(gate.actions) == 0 || gate.actions[0].Kind != SidecarActionTaintedSend {
		t.Errorf("the start asked for %+v:\n%s", gate.actions, planner.log.all())
	}
	if world.dials.Load() != 0 {
		t.Errorf("the enclave got %d links", world.dials.Load())
	}
}

// ur program run --enclave has a link to the member's own enclave where the daemon checked who asks, for that start alone.
// Without that check there is none, and no agent has one.
func TestDaemonRunsAProgramInTheMembersEnclave(t *testing.T) {
	world := newTestEnclaveLinkWorld(t)
	args := func(host *Sidecar) *ProgramRunArgs {
		return &ProgramRunArgs{Enclave: "studio", Confirmed: true, enclaveHost: host}
	}
	if link, err := world.core.openProgramEnclave(t.Context(), args(nil)); link != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Errorf("a start that ur daemon didn't check: %+v, %v", link, err)
	}
	inRun := harnessCallContext(t.Context(), &HarnessCall{run: &HarnessRun{}})
	if link, err := world.core.openProgramEnclave(inRun, args(world.core)); link != nil || !errors.Is(err, ErrHarnessRpcRefused) {
		t.Errorf("an agent's own start: %+v, %v", link, err)
	}
	if count := world.dials.Load(); count != 0 {
		t.Fatalf("the enclave got %d links", count)
	}
	life, end := context.WithCancel(t.Context())
	defer end()
	link, err := world.core.openProgramEnclave(life, args(world.core))
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	if agents, err := link.Agents(t.Context()); err != nil || len(agents) != 1 {
		t.Fatalf("the enclave behind the link: %+v, %v", agents, err)
	}
	if other, err := world.core.OpenHarnessManagement(t.Context(), "enclave:studio"); other != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Errorf("another caller gets the start's link: %+v, %v", other, err)
	}
	end()
	awaitTestState(t, "the end of the start's link", func() bool {
		_, err := link.Agents(t.Context())
		return err != nil
	})
}

// A question that an agent in the member's enclave left is previewed and answered on a computer that runs ur, by the
// enclave's own preview. One that another device holds is left to that device.
func TestDaemonAnswersAQuestionOfTheMembersEnclave(t *testing.T) {
	world := newTestEnclaveLinkWorld(t)
	question := newHarnessQuestionThreadWorld(t)
	world.devices.server.target = question.harness
	heldBy := func(device Id) {
		log := question.store.log.(*threadTestLog)
		log.stateLock.Lock()
		defer log.stateLock.Unlock()
		for _, version := range log.versions {
			version.WriterSidecarId = device
		}
	}
	threads := &harnessSidecarThreads{sidecar: world.core, settings: question.store.Settings(), store: question.store}
	desk := &Harness{}
	desk.threads = &harnessThreads{harness: desk, store: threads}
	choice := &ThreadChoice{Verb: ThreadFinish, Id: threadReviewId(question.thread.Id), Recommended: true}

	desktop := world.devices.desktop.sidecarId
	heldBy(desktop)
	if preview, err := desk.PreviewThread(t.Context(), choice); err != nil || preview.Blocked == "" || preview.Digest != "" {
		t.Errorf("a question that another device holds: %+v, %v", preview, err)
	}
	if name := threads.threadEnclaveName(t.Context(), desktop); name != "" {
		t.Errorf("the other device is the enclave %q", name)
	}
	if count := world.dials.Load(); count != 0 {
		t.Errorf("%d links for another device's question", count)
	}

	heldBy(world.host.device)
	if name := threads.threadEnclaveName(t.Context(), world.host.device); name != "studio" {
		t.Errorf("the enclave is named %q", name)
	}
	preview, err := desk.PreviewThread(t.Context(), choice)
	if err != nil || preview.Digest == "" || !slices.Contains(preview.Lines, "Text") {
		t.Fatalf("the answer to give: %+v, %v", preview, err)
	}
	question.router.script(harnessTextCall("Sent as text."))
	if err := desk.ApplyThread(t.Context(), choice, preview.Digest, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	question.log.until(t, HarnessEventAgentSettled)
	if closed := question.close(t); closed.Close.Evidence != ThreadEvidenceAnswer || closed.Close.Text != "your answer: Text" {
		t.Errorf("closed as %+v", closed.Close)
	}
}
