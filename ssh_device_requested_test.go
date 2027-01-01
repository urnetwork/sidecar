//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"math"
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The other member registers a real synthetic SSH key. Issue one grant
// under the concrete desktop's member and sign the actual exchange.
func testSshRequested(t *testing.T) (*testSshDevices, *ConfigState, func(*protocol.HarnessAttachOrigin) (*bridge.Signed, error)) {
	t.Helper()
	world := newTestSshDevices(t)
	sign := testSshOtherMember(t, world)
	prior, at := world.local.registry.current()
	state, _ := testHarnessActivated(t, world.net, world.desktop.sidecarId, time.UnixMilli(at))
	world.net.log.state.Store(state)
	return world, prior, sign
}

// The device that connects to world's desktop is the owner's, another member's than the desktop's. The answer signs the
// exchange as that person.
func testSshOtherMember(t *testing.T, world *testSshDevices) func(*protocol.HarnessAttachOrigin) (*bridge.Signed, error) {
	t.Helper()
	owner := world.net.owner
	key := testConfigDeviceKey("other member registered client")
	testFileSshKey(world.net, owner, testConfigId("other client key"), key.Public().(ed25519.PublicKey))
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	world.local.signer, world.local.device = signer, owner.sidecarId
	world.server.flow = func(context.Context, net.Conn) (Id, AclSubject, error) {
		return world.net.networkId, AclSidecarSubject(owner.sidecarId), nil
	}
	return func(origin *protocol.HarnessAttachOrigin) (*bridge.Signed, error) {
		body, err := proto.MarshalOptions{Deterministic: true}.Marshal(origin)
		if err != nil {
			return nil, err
		}
		return &bridge.Signed{Body: body, SignerId: owner.sidecarId.Bytes(), Type: uint32(bridge.SignedType_SIGNED_ATTACH_ORIGIN), Signature: owner.signingKey().Sign(HarnessAttachOriginPurpose, bridge.SignedType_SIGNED_ATTACH_ORIGIN, body)}, nil
	}
}

// Management is separate from session, launch, host and file rights.
// Removing the grant before the next command invalidates this very link.
func TestSshRequestedHarnessOnlyManagement(t *testing.T) {
	world, prior, sign := testSshRequested(t)
	ctx, conn, done := world.connect(t)
	args, err := world.local.openSession(ctx, conn, world.desktop.sidecarId, Id{}, sign)
	if err != nil {
		t.Fatal(err)
	}
	session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	rows, err := session.listAgents(ctx)
	if err != nil || len(rows) != 1 || rows[0].Id != world.agent.id || rows[0].Name != "" || rows[0].Run != (Id{}) || rows[0].Model != "" || rows[0].Parent != nil {
		t.Fatalf("management projection = %+v, %v", rows, err)
	}
	row, err := session.ManageAgent(ctx, world.agent.id, HarnessRpcGetState, "")
	if err != nil || row == nil || *row != rows[0] {
		t.Fatalf("requested state = %+v, %v", row, err)
	}
	for _, denied := range []string{HarnessRpcLaunchAgent, HarnessRpcGetMessages, HarnessRpcFollowUp, HarnessRpcContinue, HarnessRpcManageSubscribe, "ur_hosts", "ur_file_read"} {
		if _, err := session.ManageAgent(ctx, world.agent.id, denied, ""); !errors.Is(err, ErrHarnessRpcRefused) {
			t.Fatalf("requested %s = %v", denied, err)
		}
	}
	world.net.log.state.Store(prior)
	if _, err := session.listAgents(ctx); err == nil {
		t.Fatal("a removed grant continued to list agents")
	}
	session.Close()
	<-done
	if len(world.receipts) != 2 {
		t.Fatalf("receipts = %d", len(world.receipts))
	}
}

// BOT-5. The device that files its grant knows of it before the one it is for. So that one, signed in to, first takes in
// the configuration that the caller signed in under, and opens. Where that doesn't come within the config wait it
// refuses, and one that knows as much as the caller refuses at once: here the grant was taken back there.
func TestSshRequestedHarnessOnItsWay(t *testing.T) {
	for _, c := range []struct {
		name string
		// what the desktop has as the other member signs in, and what comes while it waits, each past the grant's or before it
		behind, comes, opens bool
	}{
		{name: "the grant comes", behind: true, comes: true, opens: true},
		{name: "nothing comes", behind: true},
		{name: "the grant was taken back"},
	} {
		synctest.Test(t, func(t *testing.T) {
			world := newTestSshDevices(t)
			sign := testSshOtherMember(t, world)
			prior, at := world.local.registry.current()
			granted, _ := testHarnessActivated(t, world.net, world.desktop.sidecarId, time.UnixMilli(at))
			granted.n = prior.n + 1
			caller := newTestSshConfigClient(t, world.net)
			log := world.net.newReader()
			log.state.Store(granted)
			caller.configLog.Store(log)
			world.local.registry = NewSshKeyRegistry(caller)
			if !c.behind {
				over := configCopyState(prior)
				over.n = granted.n + 1
				world.net.log.state.Store(over)
			}
			client := world.server.local.registry.client
			client.position = NewMonitorValue(world.net.log.State().n)
			client.stopped = NewMonitorValue[*ConfigForkError](nil)
			lines := []string{}
			world.server.target.log = &testToldLog{told: func(line string) { lines = append(lines, line) }}

			ctx, conn, done := world.connect(t)
			begun := time.Now()
			type answer struct {
				args *HarnessRemoteSessionArgs
				err  error
			}
			answered := make(chan answer, 1)
			go func() {
				args, err := world.local.openSession(ctx, conn, world.desktop.sidecarId, Id{}, sign)
				answered <- answer{args: args, err: err}
			}()
			synctest.Wait()
			if c.behind {
				select {
				case got := <-answered:
					t.Fatalf("%s: the desktop answered under a configuration older than the caller's: %v, %q", c.name, got.err, lines)
				default:
				}
			}
			if c.comes {
				world.net.log.state.Store(granted)
				client.position.Set(granted.n)
			}
			got := <-answered
			bound := time.Duration(0)
			if c.behind && !c.comes {
				bound = world.server.local.settings.ConfigWaitTimeout
			}
			if took := time.Since(begun); took != bound {
				t.Errorf("%s: the answer took %s, want %s", c.name, took, bound)
			}
			if !c.opens {
				<-done
				if got.err == nil || !strings.Contains(got.err.Error(), sshUnauthenticatedText) || len(world.receipts) != 0 {
					t.Errorf("%s: %v, %d receipts", c.name, got.err, len(world.receipts))
				}
				if len(lines) != 1 || !strings.Contains(lines[0], world.local.device.String()+" is refused here") || strings.Contains(lines[0], "did not come") != c.behind {
					t.Errorf("%s: the desktop's log says %q", c.name, lines)
				}
				return
			}
			if got.err != nil {
				t.Fatalf("%s: %v, %q", c.name, got.err, lines)
			}
			session, err := newHarnessRemoteEndpoint(ctx, got.args, HarnessRpcCaller, HarnessRpcModeManage)
			if err != nil {
				t.Fatal(err)
			}
			if rows, err := session.listAgents(ctx); err != nil || len(rows) != 1 || rows[0].Id != world.agent.id || len(lines) != 0 {
				t.Errorf("%s: %+v, %v, %q", c.name, rows, err, lines)
			}
			session.Close()
			<-done
		})
	}
}

// A version line names a position in one form alone, and any other line none.
func TestSshConfigNamed(t *testing.T) {
	for line, want := range map[string]uint64{
		sshConfigVersionLine + "57": 57, sshConfigVersionLine + "18446744073709551615": math.MaxUint64,
		sshConfigVersionLine + "18446744073709551616": 0, sshConfigVersionLine + "-1": 0, sshConfigVersionLine: 0,
		"SSH-2.0-Go": 0, "SSH-2.0-OpenSSH_9.9": 0, "": 0,
	} {
		if named := sshConfigNamed([]byte(line)); named != want {
			t.Errorf("%q names %d", line, named)
		}
	}
}

// A request granting management cannot select a session or its editor.
func TestSshRequestedHarnessSessionRefused(t *testing.T) {
	world, _, sign := testSshRequested(t)
	ctx, conn, done := world.connect(t)
	if _, err := world.local.openSession(ctx, conn, world.desktop.sidecarId, world.agent.run.Id(), sign); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatalf("requested session = %v", err)
	}
	<-done
	if len(world.receipts) != 0 {
		t.Fatal("a refused session recorded a successful opening")
	}
}

// A desktop with two agents, of which the other member was given one, at level.
func testSshOneAgent(t *testing.T, level protocol.AclAgentLevel, agentId Id, endMs func(at int64) int64) (*testSshDevices, *ConfigState, func(*protocol.HarnessAttachOrigin) (*bridge.Signed, error)) {
	t.Helper()
	testAgentRequestsImplemented(t)
	world := newTestSshDevices(t)
	testAgentRequestsOn(t, world.net)
	sign := testSshOtherMember(t, world)
	prior, at := world.local.registry.current()
	target := world.desktop.sidecarId
	rows, request := testHarnessRequestRows(t, world.net, target)
	grant := testAgentGrant(t, world.net, request, target, agentId, level, endMs(at))
	folded, err := testAgentGrantFolded(t, world.net, rows, grant, time.UnixMilli(at))
	if err != nil {
		t.Fatal(err)
	}
	state := configCopyState(prior)
	state.aclRows = folded
	world.net.log.state.Store(state)
	return world, prior, sign
}

// The other member sees the one agent they were given and whether it works, and nothing says that another is there. They
// can stop it only where they may prompt it, and the end of the grant counts at the next use.
func TestSshRequestedOneAgent(t *testing.T) {
	for _, level := range testAgentLevels {
		world, prior, sign := testSshOneAgent(t, level, Id{2}, func(at int64) int64 { return at + time.Hour.Milliseconds() })
		if world.agent.id != (Id{2}) {
			t.Fatalf("the desktop's agent is %s", world.agent.id)
		}
		other := testHarnessManageAgent(world.server.target, Id{3}, Id{12}, "private", "fixture/example")
		world.server.target.agents[other.id] = other
		ctx, conn, done := world.connect(t)
		args, err := world.local.openSession(ctx, conn, world.desktop.sidecarId, Id{}, sign)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(args.Link.(*sshDeviceLink).grant.requested, aclGrantsOfSingleAgents) {
			t.Fatal("the link is under a grant of every agent")
		}
		session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := session.listAgents(ctx)
		if err != nil || len(rows) != 1 || rows[0] != (HarnessManageAgent{Id: world.agent.id, Status: rows[0].Status}) {
			t.Fatalf("level %d sees %+v, %v", level, rows, err)
		}
		if row, err := session.ManageAgent(ctx, world.agent.id, HarnessRpcGetState, ""); err != nil || row == nil || *row != rows[0] {
			t.Errorf("level %d: the state %+v, %v", level, row, err)
		}
		for _, operation := range []string{HarnessRpcGetState, HarnessRpcAbort} {
			if _, err := session.ManageAgent(ctx, other.id, operation, ""); !errors.Is(err, ErrHarnessRpcRefused) {
				t.Errorf("level %d: %s of another agent there: %v", level, operation, err)
			}
		}
		refused := []string{HarnessRpcLaunchAgent, HarnessRpcGetMessages, HarnessRpcFollowUp, HarnessRpcContinue, HarnessRpcManageSubscribe, "ur_hosts", "ur_file_read"}
		if level == testAgentLevels[0] {
			refused = append(refused, HarnessRpcAbort)
		}
		for _, denied := range refused {
			if _, err := session.ManageAgent(ctx, world.agent.id, denied, ""); !errors.Is(err, ErrHarnessRpcRefused) {
				t.Errorf("level %d: %s = %v", level, denied, err)
			}
		}
		if _, ok := sshRequestedAgent(args.Link, world.agent.id, true); ok != (level == testAgentLevels[1]) {
			t.Errorf("level %d may instruct: %v", level, ok)
		}
		world.net.log.state.Store(prior)
		if _, err := session.ManageAgent(ctx, world.agent.id, HarnessRpcGetState, ""); err == nil {
			t.Errorf("level %d: a removed grant still answers", level)
		}
		session.Close()
		<-done
	}
}

// Text for the one agent reaches it as another person's, never as its own person's, and only at the prompt level. Text for
// an agent they weren't given is not taken, also where it lies in that agent's inbox already.
func TestSshRequestedOneAgentText(t *testing.T) {
	for name, each := range map[string]struct {
		level protocol.AclAgentLevel
		other bool
		taken bool
	}{
		"to prompt":     {level: testAgentLevels[1], taken: true},
		"to look":       {level: testAgentLevels[0]},
		"another agent": {level: testAgentLevels[1], other: true},
	} {
		// the agent's id is known only once the desktop has registered it, so its grant follows
		testAgentRequestsImplemented(t)
		world := newTestSshDevices(t)
		testAgentRequestsOn(t, world.net)
		sign := testSshOtherMember(t, world)
		cards, _, _, registration := testHarnessManagementHost(t, world, true)
		testHarnessAtWork(world.agent)
		agentId := registration.AgentId
		if each.other {
			agentId = NewId()
		}
		priorState, at := world.local.registry.current()
		target := world.desktop.sidecarId
		rows, request := testHarnessRequestRows(t, world.net, target)
		folded, err := testAgentGrantFolded(t, world.net, rows, testAgentGrant(t, world.net, request, target, agentId, each.level, at+time.Hour.Milliseconds()), time.UnixMilli(at))
		if err != nil {
			t.Fatal(err)
		}
		state := configCopyState(priorState)
		state.aclRows = folded
		world.net.log.state.Store(state)
		ctx, conn, done := world.connect(t)
		args, err := world.local.openSession(ctx, conn, target, Id{}, sign)
		if err != nil {
			t.Fatal(err)
		}
		session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
		if err != nil {
			t.Fatal(err)
		}
		address := AgentAddress{MemberId: cards.member, Name: "fix", RepoId: registration.InboxRepoId}
		err = session.ManageAddressedAgent(ctx, registration.AgentId, world.agent.Run().Id(), address, HarnessRpcSteer, "check this")
		if (err == nil) != each.taken {
			t.Errorf("%s: %v", name, err)
		}
		if got := len(world.agent.steering); (got == 1) != each.taken || got > 1 {
			t.Errorf("%s: %d texts", name, got)
		} else if each.taken && (world.agent.steering[0].origin.Trusted() || !world.agent.Run().Tainted()) {
			t.Errorf("%s: another person's text is trusted", name)
		}
		if each.taken && len(world.agent.steering) == 1 {
			// what it costs counts against the limit that the grant names
			if work := world.agent.steering[0].origin.work; work == nil || len(work.guests) != 1 || work.guests[0].LimitNanoUsd != 2_500_000_000 {
				t.Errorf("%s: the text spends %+v", name, work)
			} else {
				// and it stands on that very grant: not on another device, not at its end, and not once it is taken back
				acl, err := state.Acl()
				if err != nil {
					t.Fatal(err)
				}
				bare, err := priorState.Acl()
				if err != nil {
					t.Fatal(err)
				}
				guest, now := work.guests[0], time.UnixMilli(at)
				if !acl.guestStands(guest, target, now) || acl.guestStands(guest, NewId(), now) ||
					acl.guestStands(guest, target, time.UnixMilli(guest.EndsMs)) || bare.guestStands(guest, target, now) {
					t.Errorf("%s: the grant of %+v", name, guest)
				}
			}
		}
		session.Close()
		<-done
	}
}

// A network that keeps what its sessions answer guests, and nothing else.
type testGuestAnswerNetwork struct {
	harnessDesignNetwork
	answers *harnessGuestAnswers
}

func (self *testGuestAnswerNetwork) GuestAnswers() (*harnessGuestAnswers, error) {
	return self.answers, nil
}

// The way of an answer over the encrypted link: the teammate reads that it waits, then the text once it was sent, also
// while the session is closed. They stop their own work and nobody else's.
func TestSshRequestedOneAgentAnswer(t *testing.T) {
	testAgentRequestsImplemented(t)
	world := newTestSshDevices(t)
	testAgentRequestsOn(t, world.net)
	sign := testSshOtherMember(t, world)
	cards, _, _, registration := testHarnessManagementHost(t, world, true)
	testHarnessAtWork(world.agent)
	target, agentId := world.desktop.sidecarId, registration.AgentId
	priorState, at := world.local.registry.current()
	rows, request := testHarnessRequestRows(t, world.net, target)
	folded, err := testAgentGrantFolded(t, world.net, rows, testAgentGrant(t, world.net, request, target, agentId, testAgentLevels[1], at+time.Hour.Milliseconds()), time.UnixMilli(at))
	if err != nil {
		t.Fatal(err)
	}
	state := configCopyState(priorState)
	state.aclRows = folded
	world.net.log.state.Store(state)
	answers, err := world.server.local.core.guestAnswers()
	if err != nil {
		t.Fatal(err)
	}
	clock := newHarnessTestClock()
	clock.now = time.UnixMilli(at)
	answers.clock = clock
	ctx, conn, done := world.connect(t)
	args, err := world.local.openSession(ctx, conn, target, Id{}, sign)
	if err != nil {
		t.Fatal(err)
	}
	session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		session.Close()
		<-done
	}()
	told := func() *HarnessGuestState {
		t.Helper()
		row, err := session.ManageAgent(ctx, agentId, HarnessRpcGetState, "")
		if err != nil || row == nil || row.Guest == nil {
			t.Fatalf("the state is %+v, %v", row, err)
		}
		return row.Guest
	}
	if got := told(); got.Ready || got.State != "" {
		t.Errorf("while the session works for its person the guest is told %+v", got)
	}
	if _, err := session.ManageAgent(ctx, agentId, HarnessRpcAbort, ""); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Errorf("the guest stopped the person's own work: %v", err)
	}
	address := AgentAddress{MemberId: cards.member, Name: "fix", RepoId: registration.InboxRepoId}
	runId := world.agent.Run().Id()
	if err := session.ManageAddressedAgent(ctx, agentId, runId, address, HarnessRpcSteer, "check\u200b this"); err != nil {
		t.Fatal(err)
	}
	if len(world.agent.steering) != 1 {
		t.Fatalf("%d texts came", len(world.agent.steering))
	}
	origin := world.agent.steering[0].origin
	world.agent.takeWork(origin, true)
	if got := told(); got.Ready || got.State != TeamAgentAnswerWorking || got.Text != "" {
		t.Errorf("while it works for them the guest is told %+v", got)
	}

	// the turn ends: its last message is kept, and only its person reads it
	world.server.target.network = &testGuestAnswerNetwork{answers: answers}
	func() {
		world.agent.stateLock.Lock()
		defer world.agent.stateLock.Unlock()
		world.agent.lastMessage = NewHarnessPiAssistantMessage(&HarnessPiAssistant{Content: []*HarnessPiBlock{NewHarnessPiTextBlock("it is fine")}})
	}()
	world.agent.keepGuestAnswer(HarnessStopEnded)
	func() {
		world.agent.stateLock.Lock()
		defer world.agent.stateLock.Unlock()
		world.agent.running, world.agent.steering = false, nil
	}()
	if got := told(); got.Ready || got.State != TeamAgentAnswerWaiting || got.Text != "" {
		t.Fatalf("before the person's word the guest is told %+v", got)
	}
	if err := session.ManageAddressedAgent(ctx, agentId, runId, address, HarnessRpcSteer, "and this"); err == nil || len(world.agent.steering) != 0 {
		t.Errorf("a second task came while the first answer waits: %v", err)
	}
	waiting, err := answers.waiting()
	if err != nil || len(waiting) != 1 || waiting[0].Text != "it is fine" || waiting[0].Task != "check this" {
		t.Fatalf("the person reads %+v, %v", waiting, err)
	}
	if err := answers.decide(waiting[0].Id, true, waiting[0].digest()); err != nil {
		t.Fatal(err)
	}
	if got := told(); got.State != TeamAgentAnswerSent || got.Text != "it is fine" || !got.Ready || got.Name != "fix" || got.Run != runId || got.Inbox != registration.InboxRepoId {
		t.Errorf("once it was sent the guest is told %+v", got)
	}
	delete(world.server.target.agents, agentId)
	if row, err := session.ManageAgent(ctx, agentId, HarnessRpcGetState, ""); err != nil || row.Status != AgentStateOffline || row.Name != "" || row.Guest == nil ||
		row.Guest.Text != "it is fine" || row.Guest.Ready {
		t.Errorf("once the session is closed its state is %+v, %v", row, err)
	}
	world.net.log.state.Store(priorState)
	if _, err := session.ManageAgent(ctx, agentId, HarnessRpcGetState, ""); err == nil {
		t.Error("the answer still comes after the access ended")
	}
}
