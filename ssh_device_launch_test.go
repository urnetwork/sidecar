//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Synthetic devices use the real SSH and RPC paths without sockets.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
)

// The extra challenge is bound to one exchange, member, target and
// untainted run. A signed roster origin alone proves no launch access.
func TestSshDeviceLaunchProof(t *testing.T) {
	core, _, keys := newIdentityTestSidecar(t)
	expect, args := testHarnessDeviceAttachExpect(core.Identity(), NewId())
	args.Mode, args.Origin = HarnessAttachModeCarried, HarnessRunOrigin(NewId(), NewId(), false)
	statement, err := NewHarnessAttachOrigin(args)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := core.SignHarnessAttachOrigin(statement)
	if err != nil {
		t.Fatal(err)
	}
	key := keys.identityPublicKey()
	first, err := VerifyHarnessAttachOrigin(signed, key, expect)
	if err != nil {
		t.Fatal(err)
	}
	normal, err := proto.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := sshLaunchProof(args, core.SignHarnessAttachOrigin)
	if err != nil || !sshVerifyLaunchProof(proof, key, expect, first) {
		t.Fatalf("valid launch refused: %v", err)
	}
	if sshVerifyLaunchProof(normal, key, expect, first) {
		t.Fatal("ordinary origin accepted twice")
	}
	other := *expect
	other.DeviceSidecarId = NewId()
	if sshVerifyLaunchProof(proof, key, &other, first) {
		t.Fatal("retargeted proof")
	}
	other = *expect
	other.ExchangeHash = []byte("another session")
	if sshVerifyLaunchProof(proof, key, &other, first) {
		t.Fatal("replayed proof")
	}
	for _, origin := range []*HarnessOrigin{
		HarnessRunOrigin(NewId(), *args.Origin.AgentId, false), HarnessRunOrigin(*args.Origin.RunId, NewId(), false),
		HarnessRunOrigin(*args.Origin.RunId, *args.Origin.AgentId, true), HarnessPersonOrigin(), nil,
	} {
		fake := *first
		fake.Origin = origin
		if sshVerifyLaunchProof(proof, key, expect, &fake) {
			t.Fatal("rebound principal")
		}
	}
	proof[len(proof)-1] ^= 1
	if sshVerifyLaunchProof(proof, key, expect, first) {
		t.Fatal("modified proof")
	}
}

// A dedicated receipt cannot open a list, shell, file or program path.
func TestSshDeviceLaunchExclusive(t *testing.T) {
	if _, ok := sshLaunchSession(sshLaunchCommand, false); ok {
		t.Fatal("flag alone granted access")
	}
	for _, command := range []string{"ur harness rpc --manage", "ur harness rpc --session " + NewId().String(), sshLaunchCommand + " ", sshLaunchCommand + " --hosts-only", "ur harness rpc --manage --hosts-only", sshLaunchCommand + "\n", sshLaunchCommand + " --session " + NewId().String()} {
		if _, ok := sshLaunchSession(command, true); ok {
			t.Fatalf("accepted %q", command)
		}
	}
}

// Exercise signed SSH, real command codecs, the parent and child cards,
// status authentication and the child model on synthetic local stores.
// A parent on one device and an open launch link to another, whose host answers a child's one prompt.
type testSshLaunch struct {
	world          *testSshDevices
	source         *AgentsClient
	left, right    *testAgentsHarnessWorld
	parent         *harnessAgent
	wrap           time.Time
	caller, target Id
	ctx            context.Context
	done           <-chan error
	origin         *HarnessOrigin
	remote         *HarnessRemoteSession
}

// Two devices of one member with a harness each, and an agent on the first that has a deadline.
func newTestSshLaunch(t *testing.T) *testSshLaunch {
	t.Helper()
	world := newTestSshDevices(t)
	caller, target := world.local.device, world.desktop.sidecarId
	return newTestSshLaunchOver(t, world, func(ctx context.Context, conn net.Conn, parent *harnessAgent) (*HarnessRemoteSession, error) {
		origin := sshLaunchOrigin(ctx, target)
		args, err := world.local.openDeviceChannel(ctx, conn, target, Id{}, world.sign, origin, false)
		if err != nil {
			return nil, err
		}
		if sshDeviceRunList(args.Link, origin) || !sshDeviceRunLaunch(args.Link, origin) {
			t.Fatal("mixed admission")
		}
		args.Authorize = sshLaunchAuthorize(ctx, target, caller, args.Authorize)
		return newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
	})
}

// The same over world's devices, the parent's link to the target opened by open.
func newTestSshLaunchOver(t *testing.T, world *testSshDevices, open func(ctx context.Context, conn net.Conn, parent *harnessAgent) (*HarnessRemoteSession, error)) *testSshLaunch {
	t.Helper()
	caller, target := world.local.device, world.desktop.sidecarId
	cards := newTestAgentCardsWorld(t)
	for _, id := range []Id{caller, target} {
		cards.members[id] = cards.member
		cards.consented[id] = true
	}
	source, destination := cards.client(caller), cards.client(target)
	left, right := newTestAgentsHarness(t, source), newTestAgentsHarness(t, destination)
	// The member on the receiving device chose a single worker for this launch.
	right.harness.reviewSettings = harnessTestSingleWorkerSettings
	entry, err := left.harness.NewAgent(t.Context(), &HarnessAgentSpec{Name: "planner", Model: harnessTestModel})
	if err != nil {
		t.Fatal(err)
	}
	parent := entry.(*harnessAgent)
	now := left.harness.clock.Now()
	parent.startDeadline(&harnessInput{requested: now, text: "in 20 minutes", origin: HarnessPersonOrigin()})
	wrap, ok := parent.remoteChildWrapAt(now)
	if !ok || wrap.IsZero() {
		t.Fatal("no parent cutoff")
	}
	if err := source.WriteStatus(t.Context(), &AgentStatusWrite{Name: "planner", Status: &AgentStatus{
		State: AgentStateWorking, RunId: parent.run.Id(), Activity: "planning", Updated: cards.now()}}); err != nil {
		t.Fatal(err)
	}
	world.server.target = right.harness
	right.router.script(harnessTextCall("verified answer"))
	ctx, conn, done := world.connect(t)
	ctx = context.WithValue(ctx, sshLaunchAgent{}, parent)
	ctx = context.WithValue(ctx, sshLaunchTarget{}, target)
	origin := sshLaunchOrigin(ctx, target)
	if origin == nil || sshLaunchOrigin(ctx, NewId()) != nil {
		t.Fatal("unbound parent")
	}
	remote, err := open(ctx, conn, parent)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { remote.Close() })
	return &testSshLaunch{world: world, source: source, left: left, right: right, parent: parent, wrap: wrap, caller: caller, target: target,
		ctx: ctx, done: done, origin: origin, remote: remote}
}

// The launch command of a helper with the parent's own deadline.
func (self *testSshLaunch) command(t *testing.T) *HarnessRpcCommand {
	t.Helper()
	offer, err := self.left.harness.childOffer(self.ctx, self.parent, &HarnessLaunchSpec{Name: "helper", Model: harnessTestModel,
		Instructions: "Summarize this task", Tools: []string{AgentToolList}, Deadline: self.wrap})
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := offer.command()
	if err != nil {
		t.Fatal(err)
	}
	return cmd
}

// The child's end, asked for until it came.
func (self *testSshLaunch) end(t *testing.T, got *harnessChildRegistration) *harnessChildCompletion {
	t.Helper()
	for {
		cmd := NewHarnessRpcCommand(NewId().String(), HarnessRpcManageSubscribe)
		if err := cmd.SetField("agents", []string{got.Agent.String()}); err != nil {
			t.Fatal(err)
		}
		response, err := self.remote.call(self.ctx, cmd, HarnessRpcManageSubscribe)
		if err != nil {
			t.Fatal(err)
		}
		end := &harnessChildCompletion{}
		if !response.Success || json.Unmarshal(response.Data, end) != nil || end.Agent != got.Agent || end.Run != got.Run {
			t.Fatal("unbound subscription")
		}
		if end.Ended {
			return end
		}
	}
}

// An agent starts one child on another device: the link takes no other command, an offer needs a deadline and shares no
// workspace, and the host checks the parent's card before it starts anything.
func TestSshDeviceLaunchOneChild(t *testing.T) {
	launch := newTestSshLaunch(t)
	world, source, left, right, parent := launch.world, launch.source, launch.left, launch.right, launch.parent
	wrap, caller, target, ctx, origin, remote := launch.wrap, launch.caller, launch.target, launch.ctx, launch.origin, launch.remote
	for _, kind := range []string{"ur_hosts", HarnessRpcGetState, HarnessRpcListAgents, HarnessRpcContinue, "ur_file_read"} {
		if _, err := remote.call(ctx, NewHarnessRpcCommand("refused", kind), kind); !errors.Is(err, ErrHarnessRpcRefused) {
			t.Fatalf("%s: %v", kind, err)
		}
	}

	request := &HarnessLaunchSpec{Name: "helper", Model: harnessTestModel,
		Instructions: "Summarize this task", Tools: []string{AgentToolList}}
	if _, err := left.harness.childOffer(ctx, parent, request); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatal("silently omitted deadline")
	}
	request.Deadline = wrap
	request.Workspace = "shared"
	if _, err := left.harness.childOffer(ctx, parent, request); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatal("accepted workspace sharing")
	}
	request.Workspace = ""
	offer, err := left.harness.childOffer(ctx, parent, request)
	if err != nil {
		t.Fatal(err)
	}
	if !right.harness.childAncestry(ctx, offer, origin, caller) {
		t.Fatal("parent card did not verify")
	}
	cmd, err := offer.command()
	if err != nil {
		t.Fatal(err)
	}
	response, err := remote.call(ctx, cmd, HarnessRpcLaunchAgent)
	if err != nil {
		t.Fatal(err)
	}
	var got harnessChildRegistration
	if !response.Success || json.Unmarshal(response.Data, &got) != nil || !got.valid() || got.Name != "helper" {
		t.Fatal("registration did not arrive")
	}
	card, err := source.Card(ctx, AgentName(got.Name))
	if err != nil || card.Card == nil || card.Card.Parent != "planner" || card.Card.AgentId != got.Card || card.Card.SidecarId != target {
		t.Fatal("child card has wrong root or owner")
	}
	if end := launch.end(t, &got); end.Text != "verified answer" || end.Tainted == nil || *end.Tainted {
		t.Fatal("missing assistant answer, or its host doesn't say that its run is untainted")
	}
	remote.Close()
	if err := <-launch.done; err != nil {
		t.Fatal(err)
	}
	if len(world.receipts) != 2 || len(world.editor.grants) != 0 || len(right.router.made()) != 1 {
		t.Fatal("missing receipt, inherited workspace or repeated prompt")
	}
}

// DUE-20, DESIGN 7.10. A parent takes its children's ends one by one, and a tainted one's taints its run. The link to
// another device was signed for the run before that. It still brings the child's end, and starts nothing more.
func TestSshDeviceLaunchFollowsATaintedParent(t *testing.T) {
	newTestSshLaunch(t).followTaintedParent(t)
}

// The channel that a parent's launch opens on its own device holds its link to the same rule.
func TestSshDeviceLaunchChannelFollowsATaintedParent(t *testing.T) {
	world := newTestSshDevices(t)
	core, _, _ := testPageHarnessClient(t, world)
	// the channel asks of the scope only whether it stands
	_, _, _, scope := newTestMemberTeamScope(t)
	target := world.desktop.sidecarId
	launch := newTestSshLaunchOver(t, world, func(ctx context.Context, conn net.Conn, parent *harnessAgent) (*HarnessRemoteSession, error) {
		return core.launchChannel(ctx, parent, RemoteHarnessTarget{
			Name: "device:" + target.String(), CallerId: world.local.device, NetworkId: world.net.networkId, DeviceId: target,
			writer: target, scope: scope, scopeLock: new(sync.Mutex),
		}, func(ctx context.Context, networkId Id, deviceId Id) (net.Conn, error) { return conn, nil }, nil)
	})
	launch.followTaintedParent(t)
}

// Launches a child, taints its parent and takes the child's answer; the link launches no other.
func (self *testSshLaunch) followTaintedParent(t *testing.T) {
	t.Helper()
	response, err := self.remote.call(self.ctx, self.command(t), HarnessRpcLaunchAgent)
	if err != nil {
		t.Fatal(err)
	}
	var got harnessChildRegistration
	if !response.Success || json.Unmarshal(response.Data, &got) != nil || !got.valid() {
		t.Fatal("registration did not arrive")
	}
	again := self.command(t)
	if err := self.parent.run.Taint(self.ctx, RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	if end := self.end(t, &got); end.Text != "verified answer" {
		t.Fatalf("the child's end is %+v", end)
	}
	if _, err := self.remote.call(self.ctx, again, HarnessRpcLaunchAgent); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatalf("a second launch on the link: %v", err)
	}
	self.remote.Close()
	<-self.done
	if made := len(self.right.router.made()); made != 1 {
		t.Fatalf("the host made %d model calls", made)
	}
}

// A run that was tainted after its link was signed launches nothing on it: the host would take the child for untainted.
func TestSshDeviceLaunchRefusesATaintedParent(t *testing.T) {
	launch := newTestSshLaunch(t)
	cmd := launch.command(t)
	if err := launch.parent.run.Taint(launch.ctx, RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	if _, err := launch.remote.call(launch.ctx, cmd, HarnessRpcLaunchAgent); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatalf("a launch for a run tainted since: %v", err)
	}
	launch.remote.Close()
	<-launch.done
	if made := len(launch.right.router.made()); made != 0 {
		t.Fatalf("the host made %d model calls", made)
	}
}
